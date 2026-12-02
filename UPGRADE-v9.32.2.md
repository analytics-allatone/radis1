# RADIS 9.32.2 — Fix: agent uploads failed on fresh installs (store not writable)

A small bug fix. No server/console/agent behaviour change. 9.32.2 contains 9.32.1.

## The problem

Uploading an agent build (Administration → Agent updates) — e.g. the **Windows agent** — failed on a **fresh or
release-based install** with `507 — store not writable`. The agent-release folder `src/binaries` is bind-mounted
from the host, and the API container runs as uid 10001; on a fresh install nothing gave uid 10001 write access
to it. Only `update.sh` fixed this, not `install.sh` or the release one-liner.

## The fix

`install.sh` (via `src/infra/I_setup.sh`) and the release installer (`tools/prod-setup.sh`) now run
`tools/fix-binaries-perms.sh` after the stack is up, and `make-release` ships that helper in the runtime
bundle. New installs can upload agents straight away.

## Fix an already-running server (no reinstall)

```bash
docker exec -u 0 sentinel sh -c 'chown -R 10001 /app/src/binaries && chmod -R u+rwX /app/src/binaries'
```
Then retry the upload. (Or, in the RADIS folder: `bash tools/fix-binaries-perms.sh`.)

## About the Windows agent file

The `window_agent.exe` bundled in the repo is a small **placeholder**. The upload must be a real Windows PE
(`MZ`) binary — build it once on a Windows box (see `WINDOWS.md`), then upload it in the console. Max upload is
200 MB.

## Installing the update

```bash
bash update.sh ~/radis-v9.32.2.zip --yes
```
