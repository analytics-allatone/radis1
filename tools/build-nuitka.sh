#!/usr/bin/env bash
# Compile the RADIS application into a NATIVE binary with Nuitka, so the shipped image contains no readable
# Python source of the business logic. Run inside the build container (see Dockerfile.nuitka), from the repo root.
#
#   SRC=src tools/build-nuitka.sh <output-dir>
#
# Produces <output-dir>/radis_main.dist/ : a self-contained folder with `radis_main.bin` (the entry point) and
# every app + dependency module as native code. There are NO .py of the app's own packages in it.
#
# Notes:
#   * This is CPU- and RAM-heavy and slow (tens of minutes). It is the price of a fully compiled binary.
#   * Data that stays readable on purpose (agent binaries, install scripts, the built UI, DB migrations) is NOT
#     compiled - it is copied into the runtime image by Dockerfile.nuitka and found via RADIS_SRC_DIR/RADIS_APP_ROOT.
set -euo pipefail
OUT="${1:?usage: build-nuitka.sh <output-dir>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${SRC:-src}"
cd "$HERE/$SRC"
OUT_ABS="$(mkdir -p "$OUT" && cd "$OUT" && pwd)"

command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }
python3 -c "import nuitka" 2>/dev/null || { echo "Nuitka is not installed (pip install nuitka)" >&2; exit 1; }

# every importable package under src/ becomes an explicit include, so modules reached only by string/importlib are
# compiled in too. Only pure-data dirs (agent binaries, 3rd-party downloads) and tests are skipped. `scripts` IS
# compiled because it holds importable modules (e.g. apm_ingest_check); its served .sh/.ps1 are shipped as data by
# Dockerfile.nuitka.
SKIP_RE='^(tests|__pycache__|binaries|downloadables)$'
INCLUDES=()
for d in */; do
    name="${d%/}"
    [[ "$name" =~ $SKIP_RE ]] && continue
    # include as a package when it has sources (namespace packages included: Nuitka handles the missing __init__)
    if ls "$name"/*.py >/dev/null 2>&1 || [ -f "$name/__init__.py" ]; then
        INCLUDES+=( "--include-package=$name" )
        # bundle the package's own data files (e.g. rule_based/sigma_rules/*.yml) so __file__-relative reads work
        INCLUDES+=( "--include-package-data=$name" )
    fi
done
# top-level modules that live directly under src/ (main.py etc.), excluding the entry point itself
for f in *.py; do
    [ "$f" = "radis_main.py" ] && continue
    INCLUDES+=( "--include-module=${f%.py}" )
done

# third-party packages that are commonly pulled in only dynamically, so Nuitka would otherwise miss them
DYN=( uvicorn sqlalchemy asyncpg passlib jose email_validator dateutil multipart anyio httptools websockets
      watchfiles click h11 greenlet )
for p in "${DYN[@]}"; do python3 -c "import $p" 2>/dev/null && INCLUDES+=( "--include-package=$p" ) || true; done

JOBS="${NUITKA_JOBS:-$(nproc)}"
echo ">> Nuitka: compiling radis_main.py (+ $(printf '%s\n' "${INCLUDES[@]}" | grep -c include-package) packages) with $JOBS jobs..."
echo ">> This is slow and memory-hungry; let it run."

exec python3 -m nuitka \
    --standalone \
    --assume-yes-for-downloads \
    --no-pyi-file \
    --remove-output \
    --follow-imports \
    --nofollow-import-to="*.tests" \
    --nofollow-import-to="pytest" \
    --python-flag=-O \
    --jobs="$JOBS" \
    "${INCLUDES[@]}" \
    --output-dir="$OUT_ABS" \
    radis_main.py
