# RADIS v9.37.0 — agent builds saved to a host location; src/binaries no longer blocks uploads

## What changed

Uploaded agent builds (the Windows `.exe`, the Linux agent, and the release history) are **saved to and served
from the agent store on the host** — and that store can now be a dedicated OS location such as **`/u01/agent`**.
A read-only or non-writable `src/binaries` **no longer blocks agent uploads**.

### Choose the save location

```bash
# release install (one-liner): add --agent-store
curl -fsSL .../install.sh | sudo bash -s -- radis.allatone.tech --agent-store /u01/agent

# or re-run the installer on an existing server with the flag to move to /u01/agent
```

The installer creates the folder, gives it to the container user (uid 10001), and records `AGENT_STORE_DIR` in
`.env`; `docker-compose.yml` bind-mounts it at `/app/data/agent-releases`. If you don't pass `--agent-store`, it
stays at `./agent-store` (i.e. `/opt/radis/agent-store`) as before.

### Why the permission error went away

- Uploads are saved under the **store** (`AGENT_STORE_DIR`, e.g. `/u01/agent`) and the console download serves
  them from there (the current release's recorded path), so `src/binaries` is **only a convenience mirror**.
- The upload's writability check now requires **only the store** to be writable. `src/binaries` is written
  best-effort; if it's read-only you get a one-line warning, not a failed upload.

So the earlier message — *"src/binaries is not writable by the RADIS server (Permission denied)"* — no longer
stops you uploading a Windows agent build. (`tools/fix-binaries-perms.sh` still exists if you want the mirror
writable too, but it's no longer required.)

### Manual move of an existing server to /u01/agent

```bash
cd /opt/radis
sudo mkdir -p /u01/agent && sudo chown -R 10001:10001 /u01/agent
# copy any builds already uploaded, if you have them under ./agent-store
sudo cp -a agent-store/. /u01/agent/ 2>/dev/null || true
grep -q '^AGENT_STORE_DIR=' .env && sudo sed -i 's|^AGENT_STORE_DIR=.*|AGENT_STORE_DIR=/u01/agent|' .env || echo 'AGENT_STORE_DIR=/u01/agent' | sudo tee -a .env
docker compose up -d --no-deps --force-recreate sentinel-api
```

Then upload your Windows build again under **Administration → Agent updates** if needed, and confirm it downloads
from `https://radis.allatone.tech/api/v1/binaries/window_agent.exe`.
