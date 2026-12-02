# RADIS 9.35.8 — Simple fast build is the default again (code hiding optional)

Reverts to the straightforward, fast flow: `make-release` and `install.sh` build the plain source image by
default (~5 min, 3 files in dist/), with HTTPS via Caddy. Code hiding is now opt-in. 9.35.8 contains 9.35.7.

## The simple flow (what you asked for)

Build (your machine, Docker running):
```bash
unzip radis-v9.35.8.zip && cd sentinel-agent-main
bash tools/make-release.sh 9.35.8 https://github.com/<your-repo>/radis/releases/download/v9.35.8
```
→ three files in `dist/`: `radis-api-9.35.8.tar.gz`, `radis-runtime-9.35.8.tar.gz`, `install.sh`.

Publish them to a GitHub Release tagged `v9.35.8`, then on the server:
```bash
curl -fsSL https://github.com/<your-repo>/radis/releases/download/v9.35.8/install.sh | sudo bash -s -- radis.allatone.tech --https
```
`--https` starts the built-in **Caddy** reverse proxy, which fetches a Let's Encrypt cert and serves the console
on 443. No code compilation; builds and deploys fast.

## Code hiding later (optional)

When you want it, add one env var - everything else stays the same:
```bash
RADIS_DOCKERFILE=Dockerfile.compiled bash tools/make-release.sh <ver> <url>
```
(or `RADIS_DOCKERFILE=Dockerfile.compiled` in the server's .env). The compiled build is fixed and working as of
9.35.6; or switch to PyArmor for full, fast obfuscation.
