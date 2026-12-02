# RADIS 9.35.0 — Built-in HTTPS on 443 (one flag, automatic certificate)

Adds a one-command HTTPS option: a **Caddy** reverse proxy that automatically gets and renews a Let's Encrypt
certificate for your domain and serves the console on **443**. No nginx, no certbot, no manual cert. 9.35.0
contains 9.34.0.

## Turn it on with `--https`

**Fresh install (build on server):**
```bash
sudo bash install.sh radis.allatone.tech --https
```
**Binary one-liner (from the GitHub release):**
```bash
curl -fsSL https://github.com/ashish-allatone/radis/releases/download/v9.35.0/install.sh | sudo bash -s -- radis.allatone.tech --https
```
**Server already running — switch it on:**
```bash
cd /opt/radis && bash set-address.sh radis.allatone.tech --https
```

That's all. Caddy starts, fetches the certificate (~10–30s), and the console is at
**`https://radis.allatone.tech`** — padlock, no port number. HTTP (80) redirects to HTTPS automatically.

## Requirements

- **A domain** (not a bare IP) — Let's Encrypt can't certify an IP. `--https` is rejected with an IP.
- The domain's **DNS points at this server** (your static IP, or DuckDNS/DDNS).
- **Ports 80 and 443 open to the internet** — the OS firewall is opened for you; also add 80 and 443 as
  Ingress rules in your **Oracle Cloud Security List**. 80 is needed for the certificate check and the redirect.
- Don't run this on the same host as the WAF gateway — both want 80/443.

## How it works

`docker-compose.yml` gains a `caddy` service under the **`https`** profile. `--https` writes
`COMPOSE_PROFILES=https` into `.env`, so the proxy starts (and keeps starting on every `docker compose up`).
Caddy reads the domain from `SERVER_ADDRESS` and proxies to the API container over the internal network; the
API already runs with `--proxy-headers`, so it sees the real HTTPS origin. Certificates live in the
`caddy-data` volume and renew automatically.

Turn it back off with `bash set-address.sh radis.allatone.tech --http` (stops Caddy, console back on `:8000`).

## Ports recap

| Port | Purpose |
|------|---------|
| 443  | Console / API over HTTPS (Caddy) |
| 80   | HTTP → HTTPS redirect + Let's Encrypt check |
| 8000 | Console / API direct HTTP (you can restrict this in the cloud firewall once 443 works) |
| 1883 / 8883 | Agents — MQTT plaintext / TLS |

## Installing the update

```bash
cd /opt/radis && bash update.sh ~/radis-v9.35.0.zip --yes
# then enable HTTPS:
bash set-address.sh radis.allatone.tech --https
```
