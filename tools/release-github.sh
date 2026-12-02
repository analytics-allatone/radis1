#!/usr/bin/env bash
# Build RADIS and publish it as a GitHub Release in ONE command. The application is COMPILED to a native binary
# (no readable source in the image) by default - nothing to remember:
#
#   tools/release-github.sh <version>
#
#   <version>      e.g. 9.38.1  (the git tag published is v<version>)
#   --source       escape hatch: build the fast, readable-code image instead of the compiled binary
#   --repo O/R     GitHub repo to release into (default: the repo's origin remote, else ashish-allatone/radis)
#   --draft        create the release as a draft (publish it yourself in the GitHub UI)
#   --prerelease   mark the release as a pre-release (used for development-branch / source builds)
#   --fast         skip the ~300MB headless Chromium (VAPT screenshots off) to build quicker
#
# No host of your own: the installer downloads the artifacts straight from the release, so clients install with a
# single curl | bash. Needs on THIS build machine: docker (running), bash, and the GitHub CLI `gh`
# (authenticated: `gh auth login`).
set -euo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
log()  { printf ">> %s\n" "$*"; }
die()  { printf "\n[ERROR] %s\n" "$*" >&2; exit 1; }

# The application is compiled to a native binary by DEFAULT (no readable source in the image). Nothing to
# remember - just: tools/release-github.sh <version>. --source is the escape hatch for a quick readable build.
V=""; FAST=""; REPO=""; BUILD_KIND="nuitka"; DRAFT=""; PRE=""
while [ $# -gt 0 ]; do case "$1" in
    --fast) FAST="--fast"; shift;;
    --source) BUILD_KIND="source"; shift;;       # escape hatch: fast, readable-code image
    --nuitka) BUILD_KIND="nuitka"; shift;;       # (default) fully compiled native binary, no readable source
    --compiled) BUILD_KIND="compiled"; shift;;   # Cython .so image (partial source hiding)
    --draft) DRAFT="--draft"; shift;;
    --prerelease|--pre) PRE="--prerelease"; shift;;   # mark as a pre-release (development / source builds)
    --repo) REPO="${2:?--repo needs owner/repo}"; shift 2;;
    --*) die "unknown option $1";;
    *) [ -z "$V" ] && V="$1" || die "unexpected argument $1"; shift;;
  esac; done
[ -n "$V" ] || die "usage: tools/release-github.sh <version> [--fast] [--repo owner/repo]"

command -v docker >/dev/null 2>&1 || die "Docker is required on the build machine"
command -v gh >/dev/null 2>&1 || die "GitHub CLI 'gh' is required. Install it and run: gh auth login"
gh auth status >/dev/null 2>&1 || die "GitHub CLI is not logged in. Run: gh auth login"

# work out the target repo: --repo wins, else the origin remote, else the documented default
if [ -z "$REPO" ]; then
    origin="$(git remote get-url origin 2>/dev/null || true)"
    REPO="$(printf '%s' "$origin" | sed -E 's#(git@github.com:|https://github.com/)##; s#\.git$##')"
    [ -n "$REPO" ] || REPO="ashish-allatone/radis"
fi
case "$REPO" in */*) :;; *) die "repo must look like owner/repo (got '$REPO')";; esac

TAG="v$V"
BASE="https://github.com/$REPO/releases/download/$TAG"
log "Repo:     $REPO"
log "Tag:      $TAG"
case "$BUILD_KIND" in
    nuitka)   BUILD_DESC="fully compiled native binary (no readable source)";;
    compiled) BUILD_DESC="Cython .so (partial source hiding)";;
    *)        BUILD_DESC="source (fast)";;
esac
log "Build:    ${BUILD_DESC}${FAST:+  + --fast (no Chromium)}"

# 1. build the artifacts, with the GitHub release download URL baked into install.sh
case "$BUILD_KIND" in
    nuitka)   export RADIS_DOCKERFILE=Dockerfile.nuitka;;
    compiled) export RADIS_DOCKERFILE=Dockerfile.compiled;;
    *)        export RADIS_DOCKERFILE=Dockerfile;;
esac
log "Building artifacts..."
# shellcheck disable=SC2086
bash tools/make-release.sh "$V" "$BASE" $FAST

ASSETS=( "dist/radis-api-$V.tar.gz" "dist/radis-runtime-$V.tar.gz" "dist/install.sh" )
for a in "${ASSETS[@]}"; do [ -f "$a" ] || die "expected build output $a is missing"; done

# notes: use the version's UPGRADE note if present
NOTES_ARG=(--notes "RADIS $V installer. One-command install:
curl -fsSL $BASE/install.sh | sudo bash -s -- <your-domain-or-ip>")
[ -f "UPGRADE-$TAG.md" ] && NOTES_ARG=(--notes-file "UPGRADE-$TAG.md")

# 2. create the release (or update assets if it already exists)
if gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then
    log "Release $TAG already exists - uploading/replacing its assets..."
    gh release upload "$TAG" "${ASSETS[@]}" --repo "$REPO" --clobber
    [ -n "$PRE" ] && gh release edit "$TAG" --repo "$REPO" --prerelease >/dev/null || true
else
    log "Creating GitHub release $TAG and uploading assets (the API image is large - this can take a while)..."
    # shellcheck disable=SC2086
    gh release create "$TAG" "${ASSETS[@]}" --repo "$REPO" --title "RADIS $V" $DRAFT $PRE "${NOTES_ARG[@]}"
fi

cat <<EOF

Done. Released $TAG to https://github.com/$REPO/releases/tag/$TAG

Install on any fresh server (run inside tmux so an SSH drop can't kill it):
   curl -fsSL $BASE/install.sh | sudo bash -s -- <your-domain-or-ip>

Update a server already running RADIS (keeps the database + MQTT, updates only the app):
   curl -fsSL $BASE/install.sh | sudo bash -s -- <same-address>
EOF
