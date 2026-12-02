# RADIS 9.34.0 — Container renamed to `radis`, and the release binary is verified source-free

Two changes, both about the "ship a binary, not readable code" goal. 9.34.0 contains 9.33.0.

## 1. The API container is now `radis` (was `sentinel`)

`docker-compose.yml` names the main container **`radis`**. Every command and script now targets it:
```
docker logs radis
docker exec radis ...
bash verify-no-source.sh        # checks the 'radis' container
```
The other containers keep their names (`sentinelpg`, `sentinelmqtt`, `sentinel-waf`, …) and the **service**
name stays `sentinel-api` (used for inter-container networking). On update, the old `sentinel` container is
replaced by `radis` automatically.

## 2. The release now proves the binary has no readable code

This is the flow you want: **`make-release` builds a compiled image (native `.so`, no source) → that binary
goes to the GitHub release → the one-liner loads it on the server.** The source never reaches the server or the
container — only the binary does.

New in 9.34.0: right after it builds the image, `make-release` **inspects the image itself** and counts readable
`.py` under `/app/src` (the 483 server modules). If even one is readable, **the release is rejected**. So a
release can only be produced when the core server is fully compiled:
```
>> Image core is source-free (/app/src has 0 readable .py).
```

### What is and isn't in the binary
- **Your 483 core server modules** → native `.so`. `docker exec radis cat /app/src/main.py` → nothing to read.
- DB migrations (`/app/alembic/*.py`) → stay source: they are schema definitions and alembic must import them
  by file at runtime. No business logic.
- The WAF-node package (`/app/gateway/*.py`) → stays source: the server hands this folder to WAF gateway nodes,
  which run it as Python. It is the WAF node's own code, not your SIEM core, and it is distributed by design.

So the application logic is compiled; the only readable `.py` are schema and the separately-distributed WAF
package.

## The build → release → install flow (zero manual steps on the server)

On your build machine (Docker running):
```
unzip radis-v9.34.0.zip && cd sentinel-agent-main
bash tools/make-release.sh 9.34.0 https://github.com/ashish-allatone/radis/releases/download/v9.34.0
```
Upload the 3 files from `dist/` to a GitHub Release tagged `v9.34.0`. Then, on the server, the only command:
```
curl -fsSL https://github.com/ashish-allatone/radis/releases/download/v9.34.0/install.sh | sudo bash -s -- radis.allatone.tech
```
It downloads the **binary** image, loads it, starts everything, and prints the source-free verification. If you
still see code, you deployed the source zip + build, not this binary flow — use the one-liner above.

## Installing the update (existing server)

```
bash update.sh ~/radis-v9.34.0.zip --yes
```
Rebuilds as the compiled image, renames the container to `radis`, keeps `.env`, database, license and agent-store.
