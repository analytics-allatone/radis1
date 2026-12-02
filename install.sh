#!/usr/bin/env bash
# RADIS 9.36.0 - one-command install for a fresh Linux server. Installs Docker, builds the image (plain source
# image by default, ~5 min), brings up the whole stack (PostgreSQL + MQTT + RADIS + Caddy HTTPS), opens the
# firewall. For the compiled, source-hidden image set RADIS_DOCKERFILE=Dockerfile.compiled (slower).
#
# HTTPS is automatic: give a DOMAIN and the console is served over HTTPS on 443 by a built-in Caddy reverse proxy
# (free Let's Encrypt certificate, auto-renewed) - no :8000, nothing to configure. Give a bare IP, or add --http,
# to stay on plain HTTP :8000. Ports 80+443 are opened for you when HTTPS is on.
#
# Re-running on an existing server is safe: it keeps your .env and the PostgreSQL data volume, leaves a running
# database, MQTT broker and Caddy untouched, and updates ONLY the RADIS application container. It never creates a
# new database or resets your data.
#
#   sudo bash install.sh radis.example.com        # a DOMAIN (best when the public IP changes)
#   sudo bash install.sh 137.23.38.11             # a fixed public IP
#   sudo bash install.sh                           # auto-detect this server's public IP
#   sudo bash install.sh radis.example.com --https # console over HTTPS (you add a reverse proxy + cert)
#
# Options are passed through to src/infra/I_setup.sh (--domain, --ip, --https, --port, --detect). Nothing to set
# up by hand: PostgreSQL and Mosquitto run as their own containers, so this is the only command you run.
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || exit 1
log()  { printf ">> %s\n" "$*"; }
warn() { printf "   !  %s\n" "$*"; }
die()  { printf "\n[ERROR] %s\n" "$*" >&2; exit 1; }
[ -f src/infra/I_setup.sh ] || die "run this from inside the unpacked RADIS folder (sentinel-agent-main)"
[[ ${EUID:-$(id -u)} -eq 0 || ${RADIS_ALLOW_NONROOT:-0} == 1 ]] || die "run with sudo: sudo bash install.sh <domain-or-ip>"

# which ports to open: console, plain agents, encrypted agents
PORTS_TCP="8000 1883 8883"
# v9.35.0 / v9.36.0: Caddy serves the console on 443 (and needs 80 for the Let's Encrypt check + redirect) whenever
# HTTPS is on - which is the DEFAULT when a DOMAIN is given, as well as with an explicit --https. Open 80+443 then.
WANT_HTTPS=0
case " $* " in *" --https "*) WANT_HTTPS=1;; esac
case " $* " in *" --http "*) :;; *)
    for a in "$@"; do case "$a" in
        --*) ;;
        *) printf '%s' "$a" | grep -qE '^([A-Za-z0-9](-?[A-Za-z0-9])*\.)+[A-Za-z]{2,}$' && WANT_HTTPS=1;;  # a domain -> auto HTTPS
    esac; done;;
esac
[ "$WANT_HTTPS" = 1 ] && PORTS_TCP="$PORTS_TCP 80 443"

open_firewall() {
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        log "Opening the firewall (firewalld): $PORTS_TCP"
        for p in $PORTS_TCP; do firewall-cmd --permanent --add-port="$p"/tcp >/dev/null; done
        firewall-cmd --reload >/dev/null
    elif command -v ufw >/dev/null 2>&1 && ufw status >/dev/null 2>&1; then
        log "Opening the firewall (ufw): $PORTS_TCP"
        for p in $PORTS_TCP; do ufw allow "$p"/tcp >/dev/null; done
    elif command -v iptables >/dev/null 2>&1; then
        log "Opening the firewall (iptables): $PORTS_TCP"
        for p in $PORTS_TCP; do iptables -C INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport "$p" -m conntrack --ctstate NEW -j ACCEPT; done
        command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || \
          { [ -d /etc/sysconfig ] && iptables-save > /etc/sysconfig/iptables 2>/dev/null; } || true
    else
        warn "No firewall tool found - open TCP $PORTS_TCP yourself (and in the cloud security list)."
    fi
}

log "RADIS install starting. This brings up PostgreSQL, MQTT and RADIS together - the only command you run."
# the installer handles Docker, .env (fresh secrets) and 'docker compose up' (which starts PG + MQTT + the app)
bash src/infra/I_setup.sh "$@" || die "the stack did not come up - see the output above"
open_firewall

# v9.35.8: only check for "no readable source" when the COMPILED image was built (the source image is readable
# on purpose, so the check would just warn and confuse).
if [ "${RADIS_DOCKERFILE:-Dockerfile}" = "Dockerfile.compiled" ] && [ -f verify-no-source.sh ]; then
    log "Verifying the running container carries no readable code..."
    bash verify-no-source.sh || warn "the code-protection check did not pass - see the message above"
fi

ADDR="$(grep -E '^SERVER_ADDRESS=' .env | cut -d= -f2- | tr -d '\r')"
KIND="$(grep -E '^SERVER_ADDRESS_KIND=' .env | cut -d= -f2- | tr -d '\r')"
BASE="$(grep -E '^PUBLIC_BASE_URL=' .env | cut -d= -f2- | tr -d '\r')"
echo
log "RADIS is installed."
echo "   1. Open ${BASE}/app/register and create the first super admin."
echo "   2. Encrypted agent connections:  bash agent-tls.sh enable ${ADDR}"
if [ "$KIND" = domain ]; then
    echo "   3. Point DNS for ${ADDR} at this server; for a dynamic IP:  sudo bash ddns-update.sh install"
else
    echo "   3. A dynamic public IP is easier with a domain:  bash set-address.sh <your-domain>"
fi
echo "   Update later:  bash update.sh ~/radis-vX.Y.Z.zip --yes"
