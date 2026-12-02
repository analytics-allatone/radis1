# RADIS 9.33.0 — Agent store on a host shared folder, and the image is now 100% compiled

Two things: the **agent binaries now live in a real folder on the host** (so they stop disappearing across
releases), and the **last two modules that wouldn't compile are fixed**, so the image carries **zero readable
server source**. 9.33.0 contains 9.32.2.

## 1. Agent store is a host folder now (no more lost binaries)

### Why they were being lost
Agent builds were kept two ways: uploads went to a **Docker-managed volume** (these survived), but the *current*
download file lived in `src/binaries/` inside the code folder — and `update.sh` copies the new package over
that folder, and every package ships a 4 KB **placeholder** `window_agent.exe`. So a binary you **placed by
hand** or **baked into the package** was overwritten on each release, and a Docker volume is invisible and is
wiped by `docker compose down -v`.

### What changed
The agent store (uploaded builds **and** release history) now lives in a plain folder on the host,
**`/opt/radis/agent-store`**, bind-mounted into the container at `/app/data/agent-releases`:

```yaml
# docker-compose.yml → sentinel-api
- ./agent-store:/app/data/agent-releases
```

So the binaries are **visible on disk, writable, easy to back up, and they survive updates AND
`docker compose down -v`**. At startup the server re-publishes the current build from this folder into
`src/binaries/`, so downloads keep working even right after an update overwrote the code folder.

### Migration (automatic)
`update.sh` copies your existing uploads out of the old Docker volume into `./agent-store` **once**, before it
swaps the mount. Nothing to do by hand. (If you ever need it manually, while the old container is up:
`docker cp sentinel:/app/data/agent-releases/. ./agent-store/`.)

### How to keep an agent permanently
**Upload it once in the console** (Administration → Agent updates → set current). It is stored in
`agent-store/` and re-applied on every future update — you never re-add it per release. You can also drop a
build straight into `agent-store/` on the host.

## 2. Image is now 100% compiled (zero readable source)

The full-tree compile confirmed only **two** of the 481 server modules still shipped as readable source —
`compliance/report.py` and `identity/queries.py` (both had a generator inside a dict-subscript key, which
crashes Cython). Both are fixed by hoisting the key into a local, so **every** server module now compiles to
native `.so`. `docker exec … cat` finds no server source at all.

## Permissions

The agent-upload "store not writable" error (`507`) is handled on every install path now (9.32.2 +
`agent-store` is created world-writable at setup). To fix a server that's already running without reinstalling:
```bash
docker exec -u 0 sentinel sh -c 'chown -R 10001 /app/src/binaries /app/data/agent-releases && chmod -R u+rwX /app/src/binaries /app/data/agent-releases'
```

## Installing the update

```bash
bash update.sh ~/radis-v9.33.0.zip --yes
```
Your `.env`, database, license and now your agent builds are all kept.
