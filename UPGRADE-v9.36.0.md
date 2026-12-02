# RADIS v9.36.0 — HTTPS (Caddy) is part of the one-command install

## What changed

**Caddy HTTPS is now set up automatically by the installer** — no separate `--https` step, no manual commands.
Give a **domain** and a single install command brings up the whole stack *and* serves the console over HTTPS on
443 behind a built-in Caddy reverse proxy, with a free Let's Encrypt certificate that auto-renews.

```bash
curl -fsSL https://github.com/<owner>/<repo>/releases/download/v9.36.0/install.sh | sudo bash -s -- radis.allatone.tech
```

- Console is then at **`https://radis.allatone.tech`** (no `:8000`). HTTP is redirected to HTTPS.
- Ports **80 and 443 are opened for you** (still open 80+443 in your cloud security list / ingress rules).
- Give a bare **IP**, or add **`--http`**, to stay on plain HTTP `:8000` (Let's Encrypt can't certify an IP).

## Each service is "leave it if running, create it if not" — only the app always updates

On install/update the installer treats every supporting service the same way, so re-running is always safe:

| Service | On re-install |
|---|---|
| PostgreSQL (`sentinelpg`) | left running and untouched if already up; **data never reset** |
| MQTT (`sentinelmqtt`) | left running and untouched if already up |
| **Caddy (`radis-caddy`)** | **left running and untouched if already up; created if HTTPS is on and it isn't** |
| RADIS app (`radis`) | **always** recreated from the new image, then waited on until healthy |

So one command sets up (or updates) everything: Postgres, MQTT and Caddy come up once and are then left alone,
while the application is refreshed every time. Caddy starts only after the app is healthy, so its backend is ready.

## Switching an existing HTTP server to HTTPS

Just re-run the install one-liner with your **domain** (HTTPS is now the default for a domain):
```bash
curl -fsSL .../install.sh | sudo bash -s -- radis.allatone.tech
```
It keeps your database and accounts, enables the Caddy profile, starts `radis-caddy`, and moves the console to
`https://radis.allatone.tech`. Verify the certificate with `docker logs radis-caddy` (look for
`certificate obtained`). A cert failure almost always means port **80 isn't reachable from the internet** — open
it in the cloud security list.

## Build & release unchanged (simple)

```bash
bash tools/make-release.sh 9.36.0        # one command; GitHub URL derived from your origin remote
```
Then upload the three `dist/` files to a GitHub Release tagged `v9.36.0` and publish. Clients install with the
one-liner above.

Paths updated: `tools/prod-setup.sh`, `src/infra/I_setup.sh`, `install.sh` (auto-HTTPS default + Caddy
leave-if-running), `set-address.sh` (stale-init cleanup).
