# RADIS v9.38.1 — simple release: compiled application by default

The release command now **compiles the application to a native binary by default** (no readable source in the
image) — no flags to remember. Install, Caddy, PostgreSQL and MQTT behaviour are unchanged.

## Two commands to release

```bash
# 1. (first time / after big changes) build the compiled app locally and check it
bash tools/build-app.sh

# 2. build + publish the GitHub release — one command, compiled by default
bash tools/release-github.sh 9.38.1
```

- `build-app.sh` takes **no arguments**: it compiles the app, boots it once, and verifies the image has no
  readable `.py`. If it errors, send me the output. If it's `Killed` (out of memory): `NUITKA_JOBS=2 bash tools/build-app.sh`.
- `release-github.sh <version>` compiles, builds the image, and creates the GitHub release with everything
  attached. Repo comes from your `origin` remote.
- Escape hatch if you ever need a quick readable build: `bash tools/release-github.sh <version> --source`.

## Install — unchanged, still one line

```bash
curl -fsSL https://github.com/ashish-allatone/radis/releases/download/v9.38.1/install.sh | sudo bash -s -- radis.allatone.tech --agent-store /u01/agent
```

A domain turns on HTTPS (Caddy) automatically; PostgreSQL, MQTT and Caddy are created if missing and left alone
if already running; only the `radis` application container is updated and the database is never reset.

## Note

The compiled (Nuitka) build still needs its first successful run on your Docker machine to shake out any
dynamic-import/data-file includes — that's exactly what `build-app.sh` is for. Once it passes, every release is
just `release-github.sh <version>`.
