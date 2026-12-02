#!/usr/bin/env bash
# diagnose-waf.sh — "the WAF is not blocking": find out where the request stops.
#
#   sudo bash diagnose-waf.sh                      # run on the GATEWAY machine
#   sudo bash diagnose-waf.sh https://site.example.in   # also fire a test attack at one site
#
# Read-only except for the optional test request. Works with 8.7 and 8.8 gateways.
set -u
C=${WAF_CONTAINER:-sentinel-waf}
SITE=${1:-}
if command -v podman >/dev/null && { ! command -v docker >/dev/null || docker --version 2>/dev/null | grep -qi podman; }; then CT=podman; else CT=docker; fi
ok()   { printf '  \033[32m[ok]\033[0m %s\n' "$*"; }
bad()  { printf '  \033[31m[!!]\033[0m %s\n' "$*"; }
info() { printf '  [..] %s\n' "$*"; }
hdr()  { printf '\n== %s\n' "$*"; }
inc()  { $CT exec "$C" sh -c "$1" 2>/dev/null; }

hdr "1. Gateway container"
if ! $CT ps --format '{{.Names}}' | grep -qx "$C"; then
  bad "container '$C' is not running:"; $CT ps -a --format '  {{.Names}}  {{.Status}}' | grep -i waf || true
  echo "     -> cd gateway && $CT compose --profile waf up -d   (or bash update-gateway.sh)"; exit 1
fi
ok "$C is running ($($CT ps --filter name=$C --format '{{.Status}}'))"
inc 'cat /opt/sentinel-gateway/VERSION 2>/dev/null || cat /app/VERSION 2>/dev/null' | sed 's/^/  gateway package: /' || true
inc 'nginx -v' 2>&1 | sed 's/^/  /'

hdr "2. Ports 80/443 — who answers on this machine"
for p in 80 443; do
  who=$(ss -ltnp "sport = :$p" 2>/dev/null | awk 'NR>1{print $NF}' | head -1)
  if [ -z "$who" ]; then bad "nothing listens on :$p"; else
    case "$who" in *docker*|*containerd*) ok ":$p -> docker (the gateway)";; *) bad ":$p is taken by $who — the gateway is NOT serving this port";; esac; fi
done

hdr "2b. Host firewall (FORWARD rules for the container)"
if iptables -S 2>/dev/null | grep -q -- "--comment sentinel-waf"; then ok "waf-firewall.sh rules present ($(iptables -S | grep -c -- '--comment sentinel-waf') rules)"
else bad "no sentinel-waf FORWARD/INPUT rules — on Podman/firewalld hosts traffic never reaches the container: sudo bash waf-firewall.sh install"; fi
pol=$(iptables -S FORWARD 2>/dev/null | head -1); info "FORWARD policy: ${pol:-?}"
systemctl is-active firewalld >/dev/null 2>&1 && info "firewalld is active: $(firewall-cmd --list-ports 2>/dev/null)"

hdr "3. Configuration the gateway is RUNNING"
inc 'nginx -T 2>/dev/null' > /tmp/waf-running.conf || true
if [ ! -s /tmp/waf-running.conf ]; then bad "could not read the running config (nginx -T failed)"; else
  nsites=$(grep -c 'server_name ' /tmp/waf-running.conf); ok "$nsites server block(s) loaded"
  grep -o 'server_name [^;]*' /tmp/waf-running.conf | sort -u | sed 's/^/    /'
  eng=$(grep -ho 'SecRuleEngine [A-Za-z]*' /tmp/waf-running.conf | sort | uniq -c | sed 's/^ *//' | tr '\n' ' ')
  info "SecRuleEngine across the loaded configuration: ${eng:-none}"
  if inc 'cat /etc/nginx/sentinel/modsec/site-*.conf /etc/nginx/sentinel/sites/*.conf 2>/dev/null' | grep -q 'SecRuleEngine On'; then ok "ModSecurity engine: On for at least one site"; else bad "no site has SecRuleEngine On (all Monitor/DetectionOnly or Off) — set the site to ENFORCE in WAF -> Sites"; fi
  inc 'for f in /etc/nginx/sentinel/modsec/site-*.conf; do printf "    %s: " $f; grep -o "SecRuleEngine [A-Za-z]*" $f | head -1; done' || true
fi

hdr "4. Last sync results (gateway log)"
$CT logs --tail 400 "$C" 2>&1 | grep -E 'applied configuration|configuration rejected|kept previous|warning:|error' | tail -12 | sed 's/^/  /'
if $CT logs --tail 400 "$C" 2>&1 | grep -q 'configuration rejected'; then
  bad "configurations are being REJECTED — the gateway keeps an old config. Upgrade the RADIS server to 8.8 (fixes \$s5_custom_hit0), then the gateway."
fi
last=$($CT logs --tail 2000 "$C" 2>&1 | grep -E 'applied configuration' | tail -1)
[ -n "$last" ] && ok "last applied: ${last#*] }" || bad "no 'applied configuration' line in the recent log — the gateway never loaded a config from RADIS"

hdr "5. Does RADIS answer this gateway?"
url=$(inc 'printf "%s" "${GUARDLYNX_URL:-$CONTROL_URL}"'); tok=$(inc 'printf "%s" "$GATEWAY_TOKEN"')
if [ -n "$url" ] && [ -n "$tok" ]; then
  code=$($CT exec "$C" sh -c "curl -s -o /dev/null -w '%{http_code}' -H 'X-Gateway-Token: $tok' '$url/api/v1/waf-gateway/bundle?have=x'" 2>/dev/null)
  case "$code" in 200|304) ok "bundle endpoint $url -> HTTP $code";; 401) bad "HTTP 401: the gateway token is wrong/rotated — re-register under WAF -> Gateways";; 500) bad "HTTP 500: RADIS cannot generate the config — see WAF -> Logs on the console";; *) bad "HTTP $code from $url — network/firewall between gateway and RADIS?";; esac
else info "could not read SENTINEL_URL / token from the container env (older image) — skip"; fi

hdr "5b. Outbound from the container (container → RADIS)"
# v9.0: the host reaching RADIS proves nothing — the container's traffic is forwarded and
# NATed by the host, and a firewalld reload removes exactly those rules (production 8.9: 19 h)
dev_of() { awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'; }
if [ -z "$url" ]; then info "GUARDLYNX_URL not readable from the container — skipped"; else
  hp=${url#*://}; hp=${hp%%/*}; glh=${hp%%:*}; glp=${hp##*:}
  if [ "$glp" = "$hp" ]; then case "$url" in https://*) glp=443;; *) glp=80;; esac; fi
  if timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$glh" "$glp" 2>/dev/null; then hreach=1; ok "this host reaches $glh:$glp"
  else hreach=0; bad "this host cannot reach $glh:$glp either — cloud security list / NSG, the RADIS server's firewall, or RADIS is down"; fi
  cres=$($CT exec "$C" python3 -c 'import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close(); print("ok")
except Exception as e:
    print("%s: %s" % (e.__class__.__name__, e)); sys.exit(1)' "$glh" "$glp" 2>&1 | tail -1)
  if [ "$cres" = ok ]; then creach=1; ok "the container reaches $glh:$glp"; else creach=0; bad "the container cannot reach $glh:$glp ($cres)"; fi
  cip=$($CT inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$C" 2>/dev/null | awk '{print $1}')
  br=$(ip -o route get "$cip" 2>/dev/null | dev_of)
  sub=$($CT network inspect -f '{{range .Subnets}}{{.Subnet}} {{end}}' sentinel-waf-net 2>/dev/null | awk '{print $1}')
  [ -n "$sub" ] || sub=$($CT network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' sentinel-waf-net 2>/dev/null | awk '{print $1}')
  info "container ${cip:-?} on bridge ${br:-?}, network ${sub:-?}"
  if command -v iptables >/dev/null; then
    info "FORWARD policy: $(iptables -S FORWARD 2>/dev/null | head -1)"
    if [ -n "$sub" ] && iptables -S FORWARD 2>/dev/null | grep -- "-s $sub" | grep -q -- "--comment sentinel-waf"; then ok "egress FORWARD rules for $sub present (waf-firewall.sh)"
    else bad "no waf-firewall.sh egress FORWARD rule for ${sub:-the container network}"; fi
    if [ -n "$sub" ] && iptables -t nat -S POSTROUTING 2>/dev/null | grep -q -- "-s $sub"; then ok "NAT (MASQUERADE) for $sub present"
    elif command -v nft >/dev/null && nft list table inet netavark 2>/dev/null | grep -q masquerade; then ok "NAT (MASQUERADE) present in Podman's nftables table"
    else bad "no MASQUERADE for ${sub:-the container network} — the container's packets leave with a private source address"; fi
  fi
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1 && [ -n "$br" ]; then
    z=$(firewall-cmd --get-zone-of-interface="$br" 2>/dev/null)
    case "$z" in trusted|docker) ok "firewalld: $br is in zone $z";;
      *) bad "firewalld: $br is in zone '${z:-none}' — firewalld's FORWARD chain rejects the container (errno 113)";; esac
  fi
  if [ "$creach" = 0 ]; then
    if [ "$hreach" = 1 ]; then echo "     -> the HOST firewall drops the container's outbound traffic: sudo bash waf-firewall.sh apply   (install keeps it after every firewall reload)"
    else echo "     -> open TCP $glp from this gateway to RADIS (OCI security list / NSG, RADIS server firewall), check the URL"; fi
  fi
fi

hdr "6. Recent traffic the gateway actually saw"
n=$(inc 'tail -2000 /var/log/sentinel-waf/access.json 2>/dev/null | wc -l'); info "last ${n:-0} access-log lines"
inc 'tail -2000 /var/log/sentinel-waf/access.json 2>/dev/null' | python3 -c '
import sys,json,collections
hosts=collections.Counter(); hits=collections.Counter(); st=collections.Counter()
for l in sys.stdin:
    try: j=json.loads(l)
    except Exception: continue
    hosts[j.get("host","?")]+=1; st[str(j.get("status"))]+=1
    if j.get("hit"): hits[(j.get("hit"),j.get("hit_action"))]+=1
print("  by host:", dict(hosts.most_common(6)))
print("  by status:", dict(st.most_common(6)))
print("  rule hits (kind, action):", dict(hits.most_common(6)) or "NONE — no request matched any rule")
' 2>/dev/null
if [ "${n:-0}" = "0" ]; then bad "no requests reached the gateway at all — DNS for your sites does not point here, or the Proxy record is DNS-only"; fi

hdr "7. ModSecurity audit (blocked/alerted requests)"
m=$(inc 'tail -c 200000 /var/log/sentinel-waf/modsec_audit.json 2>/dev/null | grep -c messages'); info "${m:-0} audited transactions in the tail of the audit log"

if [ -n "$SITE" ]; then
  hdr "8. Test attack against $SITE (through THIS gateway, Host header set)"
  host=${SITE#http://}; host=${host#https://}; host=${host%%/*}
  scheme=http; port=80
  case "$SITE" in https://*) scheme=https; port=443;; esac
  sqli="/?id=1%27%20OR%201%3D1--"
  xss="/?q=%3Cscript%3Ealert%281%29%3C/script%3E"
  lfi="/?file=../../../../etc/passwd"
  for u in "$sqli" "$xss" "$lfi"; do
    code=$(curl -sk -o /dev/null -w '%{http_code}' --resolve "$host:$port:127.0.0.1" "$scheme://$host$u" -A 'Mozilla/5.0 GuardLynx-test')
    case "$code" in
      403) ok "$u -> 403 (blocked)";;
      000) bad "$u -> no answer on 127.0.0.1:$port";;
      *)   bad "$u -> $code (NOT blocked)";;
    esac
  done
  echo "  If these say 403 but users are not blocked, their requests are not coming through the gateway:"
  echo "    dig +short $host    # must be this gateway's public IP"
fi
echo
