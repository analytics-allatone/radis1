# RADIS 9.32.1 — One-command build/deploy that proves the code is hidden

A small follow-up to 9.32.0. No behaviour change in the server, console or agents. 9.32.1 contains 9.32.0
(licensing + the compiled image as the default build).

## What's new

- **`verify-no-source.sh`** — checks the **running** container and reports how many readable `.py` vs compiled
  `.so` files it holds, and that `cat …/main.py` finds nothing. Exit 0 = protected, exit 2 = source is readable
  (you built from source instead of the compiled image). Run it any time:
  ```bash
  bash verify-no-source.sh
  ```
- **`install.sh`, `update.sh`, and the client installer now run that check automatically** at the end, so every
  deploy ends by proving there is no readable code inside Docker.

## The one command (what you asked for)

Unzip this package on the server and run **one** command — it installs Docker, builds the **compiled**
(source-free) image, starts PostgreSQL + MQTT + RADIS, opens the firewall, and verifies no code is readable:

```bash
unzip radis-v9.32.1.zip && cd sentinel-agent-main
sudo bash install.sh ashish-radis.duckdns.org
```

The first build Cython-compiles every module, so it takes ~15–20 minutes (one-time). When it finishes you'll
see `✓ PROTECTED — no readable .py in the running container`.

To make a hostable release for other machines instead (compiled image + one-line installer):

```bash
bash tools/make-release.sh 9.32.1 https://github.com/ashish-allatone/radis/releases/download/v9.32.1
```

## Prove it yourself

```bash
docker exec sentinel sh -c 'find /app/src -name "*.py" | wc -l'   # 0
docker exec sentinel sh -c 'cat /app/src/main.py'                 # No such file — nothing to read
```

**Honest limit (unchanged):** this hides the source and makes the licence hard to patch out. Someone with
**root on the host** can still tamper with a running container — it is not DRM.
