#!/usr/bin/env bash
# Build a RADIS release: the server image + a runtime bundle + a client installer. Run ONCE per release on a
# machine with Docker. Simple: just pass the version.
#
#   tools/make-release.sh <version> [base-url] [--out DIR] [--fast] [--nuitka|--compiled]
#
#   <version>    e.g. 9.36.0
#   [base-url]   where the files will be downloaded from. OPTIONAL - if omitted it is derived from this repo's
#                GitHub 'origin' remote: https://github.com/<owner>/<repo>/releases/download/v<version>
#   --fast       skip the ~300MB headless Chromium (VAPT screenshots off) for the quickest build
#   (default)    FULLY compile the app to a native binary (no readable source in the image). Slow, RAM-heavy.
#   --source     plain source image instead - fast, but code is readable inside the container
#   --compiled   Cython .so image (partial: ~90 router/Pydantic files stay readable). Slow.
#
# Produces in dist/:
#   radis-api-<version>.tar.gz       the server image (docker save | gzip)
#   radis-runtime-<version>.tar.gz   docker-compose.yml, infra configs, agent binaries, ops scripts (no source)
#   install.sh                       the one-liner clients run (download URL + version baked in)
#
# Then just upload the three dist/ files to a GitHub Release tagged v<version> and publish. Clients install with:
#   curl -fsSL <base-url>/install.sh | sudo bash -s -- <domain-or-ip>
set -euo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
log() { printf ">> %s\n" "$*"; }
V="${1:?usage: make-release.sh <version> [base-url] [--fast]}"; shift
OUT="dist"; FAST="${RADIS_FAST:-0}"; BASE=""
while [ $# -gt 0 ]; do case "$1" in
    --out) OUT="$2"; shift 2;;
    --fast) FAST=1; shift;;                      # fastest build - skip the ~300MB headless Chromium
    --nuitka) RADIS_DOCKERFILE="Dockerfile.nuitka"; shift;;     # (default) fully compiled native binary
    --source) RADIS_DOCKERFILE="Dockerfile"; shift;;            # escape hatch: fast, readable-code image
    --compiled) RADIS_DOCKERFILE="Dockerfile.compiled"; shift;; # Cython .so image (partial source hiding)
    --*) echo "unknown option $1" >&2; exit 1;;
    *) [ -z "$BASE" ] && BASE="$1" || { echo "unexpected argument $1" >&2; exit 1; }; shift;;
  esac; done
export RADIS_DOCKERFILE

# base-url optional: derive it from the GitHub 'origin' remote + the version tag when not given
if [ -z "$BASE" ]; then
    origin="$(git remote get-url origin 2>/dev/null || true)"
    repo="$(printf '%s' "$origin" | sed -E 's#(git@github.com:|https://github.com/)##; s#\.git$##')"
    [ -n "$repo" ] || { echo "no base-url given and no git 'origin' remote to derive it from - pass the base-url, e.g. https://github.com/<owner>/<repo>/releases/download/v$V" >&2; exit 1; }
    BASE="https://github.com/$repo/releases/download/v$V"
    log "Download URL (from origin): $BASE"
fi
command -v docker >/dev/null 2>&1 || { echo "Docker is required on the build machine" >&2; exit 1; }

rm -rf "$OUT"; mkdir -p "$OUT"
export DOCKER_BUILDKIT="${DOCKER_BUILDKIT:-1}"   # BuildKit caches layers between builds = much faster rebuilds

# v9.38.2: the application is COMPILED to a native binary (no readable source in the image) by DEFAULT.
# Override with RADIS_DOCKERFILE=Dockerfile for the fast readable-source image, or =Dockerfile.compiled for the
# Cython image.
DOCKERFILE="${RADIS_DOCKERFILE:-Dockerfile.nuitka}"
[ -f "$DOCKERFILE" ] || { echo "RADIS_DOCKERFILE=$DOCKERFILE not found" >&2; exit 1; }
# v9.35.9: VAPT uses a bundled headless Chromium (~300MB, the slowest part of the build). --fast (or
# VAPT_BROWSER=0) leaves it out: VAPT reports then show text snapshots only. Default keeps it.
VAPT_BROWSER="${VAPT_BROWSER:-1}"; [ "$FAST" = 1 ] && VAPT_BROWSER=0
[ "$VAPT_BROWSER" = 0 ] && log "FAST build: skipping headless Chromium (VAPT screenshots off)."
log "Building the image from $DOCKERFILE ..."
# NUITKA_JOBS (optional): cap the compiler's parallelism on low-RAM builders (CI, Docker Desktop) to avoid OOM.
# When unset the Dockerfile uses all cores. Only added as a build-arg when set, so default behaviour is unchanged.
JOBS_ARG=(); [ -n "${NUITKA_JOBS:-}" ] && JOBS_ARG=(--build-arg "NUITKA_JOBS=$NUITKA_JOBS")
docker build -f "$DOCKERFILE" --build-arg RADIS_LICENSE_PUBKEY="${RADIS_LICENSE_PUBKEY:-}" \
    --build-arg VAPT_BROWSER="$VAPT_BROWSER" --build-arg BUILD_FRONTEND=1 "${JOBS_ARG[@]}" \
    -t "sentinel-application:$V" -t sentinel-application:latest .

if [ "$DOCKERFILE" = "Dockerfile.nuitka" ]; then
    # app compiled to native .so in place - verify NO readable backend .py and that the compiled app imports
    log "Checking the compiled image..."
    apppy="$(docker run --rm "sentinel-application:$V" sh -c 'find /app/src -name "*.py" 2>/dev/null | wc -l' 2>/dev/null | tr -d '[:space:]')"
    so="$(docker run --rm "sentinel-application:$V" sh -c 'find /app/src -name "*.so" 2>/dev/null | wc -l' 2>/dev/null | tr -d '[:space:]')"
    log "Image: ${so:-?} app modules compiled to native .so; readable backend .py under src = ${apppy:-?} (want 0)."
    [ "${apppy:-1}" = 0 ] || { echo "REFUSING: ${apppy} readable backend .py found under /app/src - the code is not fully protected." >&2; exit 1; }
    log "Smoke-testing that the compiled app imports..."
    if ! docker run --rm -e APP_ENV=development "sentinel-application:$V" python -c "import main" > "$OUT/.import-smoke.log" 2>&1; then
        echo "REFUSING: the compiled app fails to import:" >&2
        tail -25 "$OUT/.import-smoke.log" | sed 's/^/     /' >&2
        exit 1
    fi
    rm -f "$OUT/.import-smoke.log"
    log "Compiled app imports cleanly."
elif [ "$DOCKERFILE" = "Dockerfile.compiled" ]; then
    # Cython .so image (partial): report the compiled vs source split and REFUSE one that does not import
    log "Checking the compiled image..."
    so="$(docker run --rm "sentinel-application:$V" sh -c 'find /app/src -name "*.so" 2>/dev/null | wc -l' 2>/dev/null | tr -d '[:space:]')"
    py="$(docker run --rm "sentinel-application:$V" sh -c 'find /app/src -name "*.py" 2>/dev/null | wc -l' 2>/dev/null | tr -d '[:space:]')"
    log "Image: ${so:-?} modules compiled to native .so, ${py:-?} kept as source (routers / Pydantic models)."
    log "Smoke-testing that the compiled server imports..."
    if ! docker run --rm -e APP_ENV=development "sentinel-application:$V" python -c "import main" > "$OUT/.import-smoke.log" 2>&1; then
        echo "REFUSING: the compiled image fails to import:" >&2
        tail -20 "$OUT/.import-smoke.log" | sed 's/^/     /' >&2
        exit 1
    fi
    rm -f "$OUT/.import-smoke.log"
    log "Compiled server imports cleanly."
else
    log "NOTE: built the plain SOURCE image ($DOCKERFILE) - fast, but the code is readable inside the container."
fi

log "Saving the image to $OUT/radis-api-$V.tar.gz ..."
docker save "sentinel-application:$V" sentinel-application:latest | gzip > "$OUT/radis-api-$V.tar.gz"

log "Assembling the runtime bundle (no source code)..."
RT="$(mktemp -d)/radis"; mkdir -p "$RT/tools" "$RT/src/infra" "$RT/src/binaries" "$RT/gateway/geoip" "$RT/vpn"
# compose, with ONLY sentinel-api's `build:` block removed (single- or multi-line) so clients never need
# source to start - the pre-built compiled image is loaded instead. Other services keep their build.
awk '
  /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { insvc = ($0 ~ /^  sentinel-api:[[:space:]]*$/) }
  {
    if (insvc && skip) { if ($0 ~ /^      /) next; else skip=0 }
    if (insvc && $0 ~ /^    build:[[:space:]]*$/) { skip=1; next }
    if (insvc && $0 ~ /^    build:[[:space:]]*\.[[:space:]]*$/) next
    print
  }
' docker-compose.yml > "$RT/docker-compose.yml"
# infra config files the containers bind-mount (NOT the Python source); ship an EMPTY certs dir (no private keys)
cp -r src/infra/postgres src/infra/mosquitto "$RT/src/infra/"
mkdir -p "$RT/src/infra/certs"
# ALL agent binaries (what agent installs download) - compiled, not source: linux_agent, the Windows exe,
# and every uploaded build under releases/. These make agent installs work the moment the server is up.
cp -r src/binaries/. "$RT/src/binaries/" 2>/dev/null || true
find "$RT/src/binaries" -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
[ -f "$RT/src/binaries/linux_agent" ] || echo "   ! WARNING: src/binaries/linux_agent is missing - Linux agent installs will not work until it is built."
WEXE="$RT/src/binaries/window_agent.exe"
if [ ! -f "$WEXE" ] || [ "$(stat -c%s "$WEXE" 2>/dev/null || echo 0)" -lt 1000000 ]; then
    echo "   ! WARNING: src/binaries/window_agent.exe is missing or a placeholder. Windows agent installs need the"
    echo "   !          real exe: build it once on a Windows box (see WINDOWS.md), copy it to src/binaries/window_agent.exe,"
    echo "   !          then re-run make-release - or upload it later in the console (Administration -> Agent updates)."
fi
# ops scripts + the example env + the prod bring-up
cp .env.example update.sh agent-tls.sh set-address.sh ddns-update.sh verify-no-source.sh Caddyfile "$RT/"
cp tools/prod-setup.sh "$RT/tools/"
# v9.32.2: ship the helper that makes src/binaries writable by the API container, so agent uploads work on a
# release install too (prod-setup.sh runs it)
cp tools/fix-binaries-perms.sh "$RT/tools/" 2>/dev/null || true
# v9.32.0 licensing: the host fingerprint helper the operator runs to bind a license to this machine, and a
# writable license dir the compose bind-mount expects
mkdir -p "$RT/scripts" "$RT/license" "$RT/agent-store"; chmod 777 "$RT/license" "$RT/agent-store"
cp scripts/radis-machine-id.sh "$RT/scripts/" 2>/dev/null || echo "   ! WARNING: scripts/radis-machine-id.sh missing - the host fingerprint helper will not ship."
( cd "$(dirname "$RT")" && tar czf - radis ) > "$OUT/radis-runtime-$V.tar.gz"
rm -rf "$(dirname "$RT")"

log "Writing the client installer..."
sed -e "s|@VERSION@|$V|g" -e "s|@BASEURL@|${BASE%/}|g" tools/client-install.sh.tmpl > "$OUT/install.sh"
chmod +x "$OUT/install.sh"

# safety: make sure no Python source leaked into the runtime bundle
if tar tzf "$OUT/radis-runtime-$V.tar.gz" | grep -q '\.py$'; then
    echo "REFUSING: the runtime bundle contains .py files - source would leak" >&2; exit 1
fi

cat <<EOF

Done. Upload these to ${BASE%/}/ :
   $OUT/radis-api-$V.tar.gz
   $OUT/radis-runtime-$V.tar.gz
   $OUT/install.sh

Then the one-command install on ANY machine is:
   curl -fsSL ${BASE%/}/install.sh | sudo bash -s -- <your-domain-or-ip>
EOF
