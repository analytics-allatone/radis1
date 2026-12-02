#!/usr/bin/env bash
# RADIS 9.30.0 - keep a domain pointed at this server's current public IP, so a dynamic IP never breaks agents.
#
#   bash ddns-update.sh run         # detect the public IP and update DNS if it changed (what the timer runs)
#   bash ddns-update.sh install     # run it now and every 5 minutes (systemd timer, or cron as a fallback)
#   bash ddns-update.sh status      # the domain, provider, last IP and last result
#   bash ddns-update.sh uninstall   # stop and remove the timer / cron entry
#
# Configure in .env (written by I_setup.sh, edited by you):
#   DDNS_DOMAIN=radis.example.com
#   DDNS_PROVIDER=generic      with DDNS_UPDATE_URL  (copy the update URL from your provider - No-IP, DuckDNS,
#                              Dynu, ...). {ip} in the URL is replaced with the detected IP; most providers read
#                              the caller's IP and need no {ip}.
#   DDNS_PROVIDER=cloudflare   with DDNS_CF_API_TOKEN, DDNS_CF_ZONE_ID, DDNS_CF_RECORD_NAME.
#
# This only updates DNS. It does not change RADIS, the firewall, or the certificate. The agents must already use
# the domain (install with it, or: bash set-address.sh <domain>).
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || exit 1
STATE=".ddns-state"
SERVICE="radis-ddns"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
log()  { printf ">> %s\n" "$*"; }
warn() { printf "   !  %s\n" "$*"; }
die()  { printf "\nERROR: %s\n" "$*" >&2; exit 1; }
[ -f .env ] || die "no .env in $(pwd) - run this in the RADIS folder"
get() { grep -E "^$1=" .env | tail -1 | cut -d= -f2- | tr -d '\r' | sed -e 's/^["'"'"']//' -e 's/["'"'"']$//'; }

DOMAIN="$(get DDNS_DOMAIN)"; PROVIDER="$(get DDNS_PROVIDER)"

detect_public_ip() {
    local ip
    for u in https://api.ipify.org https://ifconfig.me/ip https://checkip.amazonaws.com https://ipinfo.io/ip; do
        ip="$(curl -fsS --max-time 8 "$u" 2>/dev/null | tr -d '[:space:]')" || true
        if [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then printf '%s' "$ip"; return 0; fi
    done
    return 1
}

update_generic() {   # update_generic <ip> ; echoes a one-line result, returns non-zero on failure
    local ip="$1" url; url="$(get DDNS_UPDATE_URL)"
    [ -n "$url" ] || { echo "DDNS_UPDATE_URL is empty"; return 1; }
    url="${url//\{ip\}/$ip}"
    local out; out="$(curl -fsS --max-time 15 "$url" 2>&1)" || { echo "provider request failed: ${out:0:200}"; return 1; }
    echo "provider replied: ${out:0:200}"
}

update_cloudflare() {   # update_cloudflare <ip>
    local ip="$1" tok zone rec; tok="$(get DDNS_CF_API_TOKEN)"; zone="$(get DDNS_CF_ZONE_ID)"; rec="$(get DDNS_CF_RECORD_NAME)"
    [ -n "$tok" ] && [ -n "$zone" ] && [ -n "$rec" ] || { echo "DDNS_CF_API_TOKEN / DDNS_CF_ZONE_ID / DDNS_CF_RECORD_NAME must all be set"; return 1; }
    local api="https://api.cloudflare.com/client/v4/zones/$zone/dns_records"
    local list; list="$(curl -fsS --max-time 15 -H "Authorization: Bearer $tok" "$api?type=A&name=$rec" 2>&1)" || { echo "Cloudflare list failed: ${list:0:200}"; return 1; }
    local id; id="$(printf '%s' "$list" | sed -n 's/.*"id":"\([a-f0-9]\{32\}\)".*/\1/p' | head -1)"
    local body="{\"type\":\"A\",\"name\":\"$rec\",\"content\":\"$ip\",\"ttl\":120,\"proxied\":false}"
    local out
    if [ -n "$id" ]; then
        out="$(curl -fsS --max-time 15 -X PUT -H "Authorization: Bearer $tok" -H "Content-Type: application/json" -d "$body" "$api/$id" 2>&1)" || { echo "Cloudflare update failed: ${out:0:200}"; return 1; }
        echo "Cloudflare record updated"
    else
        out="$(curl -fsS --max-time 15 -X POST -H "Authorization: Bearer $tok" -H "Content-Type: application/json" -d "$body" "$api" 2>&1)" || { echo "Cloudflare create failed: ${out:0:200}"; return 1; }
        echo "Cloudflare record created"
    fi
    case "$out" in *'"success":true'*) return 0;; *) echo "Cloudflare: ${out:0:200}"; return 1;; esac
}

do_run() {
    [ -n "$DOMAIN" ] || die "DDNS_DOMAIN is empty in .env - set it to the server's domain first"
    case "$PROVIDER" in
        generic|cloudflare) ;;
        "") die "DDNS_PROVIDER is empty in .env - set it to 'generic' or 'cloudflare'";;
        *) die "DDNS_PROVIDER '$PROVIDER' is not supported (use generic or cloudflare)";;
    esac
    local ip; ip="$(detect_public_ip)" || die "could not detect the public IP (no outbound access to the IP-check services?)"
    local last=""; [ -f "$STATE" ] && last="$(sed -n 's/^ip=//p' "$STATE" | tail -1)"
    if [ "$ip" = "$last" ] && [ "${1:-}" != "--force" ]; then
        printf 'ip=%s\nat=%s\nresult=unchanged\n' "$ip" "$(date -u +%FT%TZ)" > "$STATE"
        log "public IP unchanged ($ip) - nothing to do"
        return 0
    fi
    log "public IP is $ip (was ${last:-unknown}) - updating $DOMAIN via $PROVIDER"
    local msg rc=0
    if [ "$PROVIDER" = cloudflare ]; then msg="$(update_cloudflare "$ip")" || rc=1; else msg="$(update_generic "$ip")" || rc=1; fi
    printf 'ip=%s\nat=%s\nresult=%s\nmessage=%s\n' "$ip" "$(date -u +%FT%TZ)" "$([ $rc = 0 ] && echo ok || echo failed)" "$msg" > "$STATE"
    if [ $rc = 0 ]; then log "updated: $msg"; else die "update failed: $msg"; fi
}

install_timer() {
    [ "${EUID:-$(id -u)}" -eq 0 ] || die "run install with sudo"
    local dir; dir="$(pwd)"
    if command -v systemctl >/dev/null 2>&1 && [ -d "$SYSTEMD_DIR" ]; then
        cat > "$SYSTEMD_DIR/$SERVICE.service" <<EOF
[Unit]
Description=RADIS dynamic DNS update
After=network-online.target
[Service]
Type=oneshot
WorkingDirectory=$dir
ExecStart=/usr/bin/env bash $dir/ddns-update.sh run
EOF
        cat > "$SYSTEMD_DIR/$SERVICE.timer" <<EOF
[Unit]
Description=RADIS dynamic DNS update every 5 minutes
[Timer]
OnBootSec=1min
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
EOF
        systemctl daemon-reload
        systemctl enable --now $SERVICE.timer
        log "systemd timer $SERVICE.timer installed (runs every 5 minutes)"
        bash "$dir/ddns-update.sh" run || warn "the first update failed - fix the DDNS_* settings and run: bash ddns-update.sh run"
    else
        local line="*/5 * * * * cd $dir && /usr/bin/env bash ddns-update.sh run >> $dir/.ddns.log 2>&1"
        ( crontab -l 2>/dev/null | grep -v "ddns-update.sh run"; echo "$line" ) | crontab -
        log "cron entry installed (every 5 minutes); log: $dir/.ddns.log"
        do_run || true
    fi
}

uninstall_timer() {
    if command -v systemctl >/dev/null 2>&1 && [ -f "$SYSTEMD_DIR/$SERVICE.timer" ]; then
        systemctl disable --now $SERVICE.timer 2>/dev/null || true
        rm -f "$SYSTEMD_DIR/$SERVICE.timer" "$SYSTEMD_DIR/$SERVICE.service"
        systemctl daemon-reload
        log "systemd timer removed"
    fi
    if crontab -l 2>/dev/null | grep -q "ddns-update.sh run"; then
        crontab -l 2>/dev/null | grep -v "ddns-update.sh run" | crontab -
        log "cron entry removed"
    fi
}

case "${1:-run}" in
    run)       shift || true; do_run "${1:-}";;
    install)   install_timer;;
    uninstall) uninstall_timer;;
    status)
        echo "domain:   ${DOMAIN:-<unset>}"
        echo "provider: ${PROVIDER:-<unset>}"
        if [ -f "$STATE" ]; then echo "--- last run ---"; cat "$STATE"; else echo "no run yet"; fi
        if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled $SERVICE.timer >/dev/null 2>&1; then echo "timer:    enabled"; fi
        true;;
    -h|--help) sed -n '2,20p' "$0";;
    *) die "unknown command '${1}' (use run | install | status | uninstall)";;
esac
