#!/usr/bin/env bash
# v9.32.1 - prove the RUNNING RADIS container carries no readable Python source: the whole point of the
# compiled image. Counts .py vs .so under /app/src inside the container and tries to read a known source file.
#
#   bash verify-no-source.sh              # checks the 'sentinel' container
#   CONTAINER=sentinel bash verify-no-source.sh
#
# Exit 0 = protected (no .py). Exit 2 = source is readable (you built from source, not the compiled image).
set -uo pipefail
C="${CONTAINER:-radis}"
command -v docker >/dev/null 2>&1 || { echo "docker not found"; exit 1; }

# wait for the container to be running (up to ~90s: the first compiled build can take a while)
for _ in $(seq 1 45); do
    st="$(docker inspect -f '{{.State.Running}}' "$C" 2>/dev/null || echo missing)"
    [ "$st" = "true" ] && break
    sleep 2
done
[ "$(docker inspect -f '{{.State.Running}}' "$C" 2>/dev/null || echo x)" = "true" ] || {
    echo "[verify] container '$C' is not running yet - start the stack first (docker compose up -d), then re-run."; exit 1; }

py="$(docker exec "$C" sh -c 'find /app/src -name "*.py" 2>/dev/null | wc -l' | tr -d '[:space:]')"
so="$(docker exec "$C" sh -c 'find /app/src -name "*.so" 2>/dev/null | wc -l' | tr -d '[:space:]')"
peek="$(docker exec "$C" sh -c 'cat /app/src/main.py 2>&1 | head -1' 2>/dev/null)"

echo "------------------------------------------------------------"
echo " container : $C"
echo " .py files : ${py:-?}   (readable Python source)"
echo " .so files : ${so:-?}   (compiled, unreadable native modules)"
echo " cat main.py -> ${peek:-<none>}"
echo "------------------------------------------------------------"
if [ "${py:-1}" = "0" ]; then
    echo "✓ PROTECTED - no readable .py in the running container; the server runs from compiled .so only."
    echo "  Anyone doing 'docker exec $C cat <file>.py' finds nothing to read."
    exit 0
else
    echo "✗ SOURCE IS READABLE - $py .py files are inside the container."
    echo "  You built from source. Rebuild the COMPILED image:  docker compose build --no-cache sentinel-api && docker compose up -d"
    echo "  (the default build is the compiled one; a source build only happens if RADIS_DOCKERFILE=Dockerfile is set)"
    docker exec "$C" sh -c 'find /app/src -name "*.py" 2>/dev/null | head -5'
    exit 2
fi
