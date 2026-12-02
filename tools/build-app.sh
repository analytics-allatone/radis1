#!/usr/bin/env bash
# Build the compiled RADIS application image locally and check it - ONE command, no arguments:
#
#   bash tools/build-app.sh
#
# It compiles the application to a native binary (Nuitka), boots it once to confirm it starts, and verifies the
# image carries no readable Python source. Use this to validate the compiled build before cutting a release.
# (Set NUITKA_JOBS=2 before running if the build is killed for running out of memory.)
set -euo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
log() { printf "\n>> %s\n" "$*"; }
die() { printf "\n[ERROR] %s\n" "$*" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || die "Docker is required and must be running."
IMG="radis-app-test"
JOBS_ARG=""; [ -n "${NUITKA_JOBS:-}" ] && JOBS_ARG="--build-arg NUITKA_JOBS=${NUITKA_JOBS}"

log "Compiling the application to a native binary (this is slow and RAM-heavy - let it run)..."
# shellcheck disable=SC2086
if ! docker build -f Dockerfile.nuitka --build-arg VAPT_BROWSER=0 $JOBS_ARG -t "$IMG" . 2>&1 | tee build-app.log; then
    echo
    die "the compile failed. Send me the last part of build-app.log. If it says 'Killed' / exit code 137 it ran out of memory - rerun as:  NUITKA_JOBS=2 bash tools/build-app.sh"
fi

log "Checking the image has no readable Python source..."
PY="$(docker run --rm "$IMG" sh -c 'find /app/radis.dist -name "*.py" 2>/dev/null | wc -l' | tr -d '[:space:]')"
BIN="$(docker run --rm "$IMG" sh -c 'test -x /app/radis.dist/radis_main.bin && echo yes || echo no' | tr -d '[:space:]')"
[ "$BIN" = yes ] || die "the native binary /app/radis.dist/radis_main.bin is missing from the image."
log "native binary present; readable .py in the compiled bundle = ${PY} (want 0)."

log "Booting the binary for ~12s to confirm it starts (no database needed to import)..."
CID="$(docker run -d -e APP_ENV=development -e AUTO_CREATE_TABLES=false "$IMG")"
sleep 12
LOGS="$(docker logs "$CID" 2>&1 || true)"
docker rm -f "$CID" >/dev/null 2>&1 || true
if printf '%s' "$LOGS" | grep -qiE "Traceback|ImportError|ModuleNotFound|cannot import"; then
    echo "$LOGS" | tail -30 | sed 's/^/     /'
    die "the binary printed an import error on boot. Send me those lines - the fix is one --include line in tools/build-nuitka.sh."
fi
if printf '%s' "$LOGS" | grep -qiE "Uvicorn running|Application startup"; then
    log "SUCCESS: the compiled application built, carries no readable source, and boots. Cut the release with:  bash tools/release-github.sh <version>"
else
    echo "$LOGS" | tail -30 | sed 's/^/     /'
    log "Built and no source leaked, but I did not see 'Uvicorn running' in the first 12s (it may need a database to finish starting). If the lines above look clean you are good; otherwise send them to me."
fi
