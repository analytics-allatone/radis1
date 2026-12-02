#!/usr/bin/env bash
# v9.35.3 - compile the RADIS server to native .so so the deployed image carries no readable Python source for
# the modules that CAN be compiled. A FastAPI/Pydantic app cannot be fully compiled: route modules (Depends)
# and Pydantic models rely on runtime introspection Cython changes, so they compile but crash at import. So:
#   1. compile every module to .so, keeping the .py for now
#   2. import the whole app and, for any compiled module that breaks, drop its .so (the .py takes over)
#   3. strip the .py of every module that kept a working .so
# The result imports cleanly: the logic modules are native .so, the web/schema glue stays as readable source.
#
#   tools/build-compiled.sh <src-dir> <out-dir>
#
# CYTHON_JOBS caps parallelism (default: min(nproc,4)). The import-validation (step 2) needs the app's
# dependencies importable - the Docker compile stage installs requirements.txt for this.
set -uo pipefail
SRC="${1:?usage: build-compiled.sh <src-dir> <out-dir>}"
OUT="${2:?usage: build-compiled.sh <src-dir> <out-dir>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
command -v cythonize >/dev/null 2>&1 || { echo "cythonize not found - pip install cython"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "gcc not found - install build-essential (a C compiler is required)"; exit 1; }
python3 -c 'import sysconfig,os;open(os.path.join(sysconfig.get_path("include"),"Python.h"))' 2>/dev/null \
  || { echo "Python.h not found for $(python3 -V 2>&1) - install the matching python dev headers"; exit 1; }
# Python 3.12 removed distutils (PEP 632); Cython still imports it. setuptools provides the shim.
python3 -c 'from distutils.extension import Extension' 2>/dev/null \
  || { echo "distutils is missing ($(python3 -V 2>&1) removed it) - Cython cannot run. Fix: pip install setuptools"; exit 1; }

CPUS="$(nproc 2>/dev/null || echo 2)"
JOBS="${CYTHON_JOBS:-$CPUS}"; [ "$JOBS" -ge 1 ] 2>/dev/null || JOBS=1   # use all CPUs by default (set CYTHON_JOBS=N on a small/low-RAM VM)
# -O0 compiles the Cython-generated C ~4x faster than the default -O2, and the runtime difference is negligible
# for this web/glue code. -pipe skips temp files. Override by setting CFLAGS before running.
export CFLAGS="${CFLAGS:--O0 -pipe}"

rm -rf "$OUT"; mkdir -p "$OUT"
OUT_ABS="$(cd "$OUT" && pwd)"          # absolute, so it is still correct after we cd into it
( cd "$SRC" && tar --exclude='tests' --exclude='__pycache__' --exclude='*.pyc' --exclude='*.so' --exclude='*.c' -cf - . ) | ( cd "$OUT_ABS" && tar -xf - )
cd "$OUT_ABS"

# ── 1. compile every module to .so, keep the .py ────────────────────────────
mapfile -t PYS < <(find . -name '*.py' | sort)
echo ">> compiling ${#PYS[@]} modules with Cython ($JOBS parallel job(s); ${CPUS} cpu(s); CFLAGS=$CFLAGS)..."
echo ">> (this is the long step - a few minutes; no per-module output, it is not stuck)"
: > compile-errors.log
printf '%s\0' "${PYS[@]}" | xargs -0 -P "$JOBS" -I{} sh -c \
  'cythonize -3 -q -i "{}" >>compile-errors.log 2>&1 || echo "FAILED {}" >>compile-errors.log'
find . -name '*.c' -delete
find . -type d -name build -prune -exec rm -rf {} + 2>/dev/null || true
compiled_now="$(find . -name '*.so' | wc -l)"
echo ">> compiled to .so: $compiled_now module(s)"
: > kept-as-source.txt
if [ "$compiled_now" -eq 0 ]; then
    echo ">> ERROR: NOT ONE module compiled - the image would be all readable source." >&2
    grep -v '^FAILED ' compile-errors.log 2>/dev/null | head -25 | sed 's/^/     /' >&2
    echo ">> Usual causes: no C compiler / missing Python dev headers, or out of memory (CYTHON_JOBS=1)." >&2
    exit 1
fi

# cython couldn't even parse these - they keep their .py
for py in "${PYS[@]}"; do base="${py%.py}"; set -- "${base}".*.so; [ -e "$1" ] || echo "$py" | sed 's#^\./##' >> kept-as-source.txt; done

# ── 2. import the app; drop the .so of any compiled module that fails to import ──
echo ">> validating the compiled app imports (reverting modules that don't survive compilation)..."
python3 "$HERE/compile-validate.py" "$OUT_ABS" || { echo ">> import-validation failed - see above" >&2; exit 1; }

# ── 3. strip the .py of every module that still has a working .so ────────────
stripped=0; kept=0
for py in "${PYS[@]}"; do
    base="${py%.py}"; set -- "${base}".*.so
    if [ -e "$1" ]; then rm -f "$py"; stripped=$((stripped+1)); else kept=$((kept+1)); fi
done
rm -f compile-errors.log
sort -u kept-as-source.txt -o kept-as-source.txt 2>/dev/null || true
echo ">> compiled & stripped: $stripped   kept as readable source: $kept"
echo ">> (kept = FastAPI routers + Pydantic models that cannot be Cython-compiled; the logic modules are .so)"
echo ">> done. The compiled app imports; stripped modules have no .py."
