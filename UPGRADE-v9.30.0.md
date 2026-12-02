# RADIS 9.30.0 — Server address can be a domain; dynamic public IP handled

A **server-tooling** release: the installer and two new scripts. No server, console or agent code changed, and
no database change. Gateways are unchanged. 9.30.0 contains 9.29.0.

## Why

RADIS wrote the server's **IP** into `.env` at install (`PUBLIC_BASE_URL`, `MQTT_PUBLIC_HOST`, `CORS_ORIGINS`),
and the installer defaulted to the box's **private** IP. If the public IP changed, agents pointed at it stopped
connecting; on a cloud box the default address was wrong to begin with.

## What is new

### 1. Install against a domain or a detected public IP

```bash
sudo ./src/infra/I_setup.sh radis.example.com      # a DOMAIN (best when the public IP changes)
sudo ./src/infra/I_setup.sh 137.23.38.11           # a fixed public IP
sudo ./src/infra/I_setup.sh                         # auto-detect this server's public IP
sudo ./src/infra/I_setup.sh radis.example.com --https   # console over HTTPS (reverse proxy; see README)
```

The address is **how agents and the console reach the server**, not what the box binds (always `0.0.0.0`). The
installer validates it, stores it as `SERVER_ADDRESS` / `SERVER_ADDRESS_KIND`, builds `PUBLIC_BASE_URL`
(`--https` drops the `:8000`), and strips a scheme or port you paste. With no address it queries a public-IP
service; it warns when it falls back to the host's own (possibly private) address, and when you give a fixed IP
that a change would break.

### 2. Change the address after install

```bash
bash set-address.sh radis.example.com        # switch to a domain (asks first; --yes to skip)
bash set-address.sh 137.23.38.11 --https
bash set-address.sh --show                   # what agents and the console use now
```

Rewrites the three `.env` keys, keeps a timestamped backup, and runs `docker compose up -d`. It reminds you to
add the new name to the agent certificate (`agent-tls.sh enable <new>`), and that agents installed against an
old **IP** may need re-pointing — which a **domain** avoids, because agents follow DNS.

### 3. Dynamic public IP: keep the domain pointed at the box

```bash
# in .env: DDNS_DOMAIN, DDNS_PROVIDER=generic|cloudflare, and the provider's details
sudo bash ddns-update.sh install        # update DNS now and every 5 minutes (systemd timer, or cron)
bash ddns-update.sh run                 # one update (what the timer runs)
bash ddns-update.sh status
bash ddns-update.sh uninstall
```

- **generic**: paste the update URL your provider gives (No-IP, DuckDNS, Dynu, …); `{ip}` in it is replaced
  with the detected IP (most providers read the caller's IP and need no `{ip}`).
- **cloudflare**: an API token, the zone ID and the record name; RADIS finds the A record and updates it.

It detects the public IP from several services, updates only when the IP changed, and records the last result.
It changes **DNS only** — not RADIS, the firewall or the certificate. The agents must already use the domain
(install with it, or `set-address.sh`).

**Why this solves a dynamic IP:** agents and the console use the domain; the updater keeps the domain's DNS on
the current IP; so a new public IP changes nothing agents can see.

## Installing

```bash
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.30.0.zip --yes
```

The update adds `SERVER_ADDRESS`, `DDNS_*` and related keys to `.env.example`; your existing `.env` is left as
is. To start using a domain on an existing install: `bash set-address.sh radis.example.com`.

## Tested

- **For real on the build machine:** all three scripts run in a temporary RADIS folder with `docker`,
  `systemctl`, `crontab` and `curl` as recording stand-ins.
  - Install with a domain, a fixed IP, `--https` (with and without a port), a pasted URL, auto-detected public
    IP, and an existing `.env` left untouched; junk addresses refused; secrets generated; `.env` is `chmod 600`.
  - `set-address.sh` switches domain/IP, writes HTTPS URLs, keeps a backup, restarts the stack, refuses junk,
    and cancels on "no".
  - `ddns-update.sh` updates generic (with `{ip}` substitution) and Cloudflare (PUTs the found record), updates
    only when the IP changed (`--force` overrides), reports a missing public IP and missing configuration, and
    installs/removes a systemd timer.
  - The generated `.env` was loaded by the real server settings: `advertised_mqtt_host` is the domain, so agents
    are told the domain.

**Not tested:** against a real dynamic-DNS provider or Cloudflare (the build machine has no outbound access to
them) — the request shapes follow each provider's documented form, so the first real update is the first real
test; the `systemd`/`cron` install writes real unit/cron entries only on your server (in tests the target was a
temporary directory). The installer's Docker install and `docker compose` steps were stubbed.

## Still to build from the earlier request

1. Database execution plans: all child cursors, best plan, time per execution, stale statistics with a
   confirmed **Gather statistics**.
2. A **Blocked** menu under Access control showing every block with its scope.
3. Oracle Cloud tenancy / compartment restrictions.

## Separately requested: compiling the server so the code is not readable in Docker

Not in this release — it needs a decision first. An "exe" (PyInstaller) does **not** hide Python: the binary
unpacks and the bytecode decompiles. Real hiding means compiling the modules to native code (Nuitka or Cython →
`.so`), which is a large, well-tested change to a big FastAPI/SQLAlchemy app, and it still does **not** stop
someone with **root on the host** (they read process memory, `.env`, the DB key). On your own server, where you
have root, it raises the bar; it does not lock the door.
