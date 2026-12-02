# RADIS v9.35.9 — install/update only touches the application; the database is never reset

## What changed

Re-running the installer (or the one-command release install) on a server that already has RADIS now
**updates only the RADIS application container** and leaves everything else exactly as it is:

- **PostgreSQL is left running and untouched** when it is already up. Its data lives in the named
  `postgres-data` volume, which survives every install/update — **no new database is ever created, and your
  data is never reset.**
- **MQTT (Mosquitto) is left running and untouched** when it is already up.
- Only the `radis` application container is recreated from the new image.
- Your `.env` is preserved (it already was): the DB password and all secrets stay the same, so the app keeps
  talking to the existing database.

This also permanently fixes the **`Conflict. The container name "/sentinel-mqtt-init" is already in use`**
error on re-install: the one-shot MQTT init container is cleared before bring-up and is not recreated when the
broker is already running.

## Behaviour

| Situation | What the installer does |
|---|---|
| Fresh server (no PostgreSQL/MQTT yet) | Brings up the full stack: PostgreSQL + MQTT + RADIS |
| Re-install / update (PostgreSQL + MQTT already running) | Recreates **only** the `radis` app container; DB + broker left as-is; **database preserved** |

## Makes sure everything is up

After bringing up the app, the installer now **waits for the RADIS app container to report healthy**
(via its `/api/health` check) and ensures the database + broker are running, then prints the final
`docker compose ps`. If the app does not come healthy in time it shows the last log lines and tells you the
database/broker were left untouched, so you can fix the app and re-run — a retry only touches the app.

## Faster release builds

`tools/make-release.sh` now:

- Defaults to the **plain source image** (fast, ~5 min) — this is the build to use for installation.
- Enables **Docker BuildKit** so repeat builds reuse cached layers.
- Adds a **`--fast`** flag (or `VAPT_BROWSER=0`) that skips the ~300 MB headless Chromium — the single
  slowest step. VAPT reports then show text snapshots only; everything else is identical.

Cut a release for installation — just the version (the GitHub download URL is derived from your `origin` remote):

```bash
bash tools/make-release.sh 9.35.9          # add --fast to skip Chromium for the quickest build
```

That produces `radis-api-9.35.9.tar.gz`, `radis-runtime-9.35.9.tar.gz` and `install.sh` in `dist/`. Upload those
three files to a GitHub Release tagged `v9.35.9` and publish. Clients then install with:

```bash
curl -fsSL https://github.com/<owner>/<repo>/releases/download/v9.35.9/install.sh | sudo bash -s -- <your-domain-or-ip>
```

(Optional one-command build+publish if you have the GitHub CLI: `bash tools/release-github.sh 9.35.9`.)

Paths updated: `tools/prod-setup.sh` (release install), `src/infra/I_setup.sh` (build-on-server install),
`update.sh` (dedicated updater), `tools/make-release.sh` (fast build), `install.sh` (header/notes).

## How to apply

Nothing special — just install/update the same way you always do. On an existing box it will say:

```
>> PostgreSQL and MQTT are already running - updating ONLY the RADIS app container (database + broker left untouched).
```

## If you were hit by the earlier conflict / can't log in

If an earlier (pre-9.35.9) install left the stack half-up, clear it once and bring it back:

```bash
cd /opt/radis
docker compose down --remove-orphans
docker rm -f sentinel-mqtt-init 2>/dev/null
docker compose up -d && docker compose ps
```

Your `postgres-data` volume (and therefore your accounts and data) survives this — `down` without `-v` never
removes volumes. If the database is genuinely empty (first install), create the first super admin at
`http://<your-address>:8000/app/register` (or `https://<your-domain>/app/register` with `--https`).
