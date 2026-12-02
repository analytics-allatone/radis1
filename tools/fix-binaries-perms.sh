#!/usr/bin/env bash
# RADIS v9.3.1 - give the API container (user uid 10001) write access to src/binaries, where agent builds
# uploaded under Administration -> Agent updates are stored. Run on the server, in the RADIS folder:
#   Linux - bash:  bash tools/fix-binaries-perms.sh
# Safe to run again. Prefers ACLs (your own user keeps owning the files); falls back to running chown inside the
# container when setfacl is not available. ASCII only.
set -u
cd "$(dirname "$0")/.." || exit 1
UID_C=10001
DIR=src/binaries
mkdir -p "$DIR/releases"
if command -v setfacl >/dev/null 2>&1 && setfacl -R -m "u:$UID_C:rwX" -m "d:u:$UID_C:rwX" "$DIR" 2>/dev/null; then
  echo "  [ok] $DIR: write access for uid $UID_C granted with ACLs (setfacl)"
  exit 0
fi
if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null && sudo setfacl -R -m "u:$UID_C:rwX" -m "d:u:$UID_C:rwX" "$DIR" 2>/dev/null; then
  echo "  [ok] $DIR: write access for uid $UID_C granted with ACLs (sudo setfacl)"
  exit 0
fi
# no ACL support: make the container user own the releases folder, group-writable for the server's own user
if docker compose run --rm --no-deps -T --user root --entrypoint sh sentinel-api -c \
     "chown -R $UID_C /app/src/binaries/releases && chmod -R ug+rwX /app/src/binaries && chown $UID_C /app/src/binaries /app/src/binaries/linux_agent /app/src/binaries/window_agent.exe 2>/dev/null; true" >/dev/null 2>&1; then
  echo "  [ok] $DIR: owned by uid $UID_C inside the container (no setfacl on this server)"
  exit 0
fi
echo "  [!!] could not give uid $UID_C write access to $DIR. Run as root:  setfacl -R -m u:$UID_C:rwX -m d:u:$UID_C:rwX $PWD/$DIR"
exit 1
