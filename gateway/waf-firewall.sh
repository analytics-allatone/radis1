#!/usr/bin/env bash
# waf-firewall.sh — host firewall for the RADIS WAF gateway container.
#
#   inbound   internet → container on the published ports (80/443)
#   outbound  container → RADIS (and the origins): forwarding out of the host + NAT   (v9.0)
#
# Why the outbound part (v9.0): on Oracle Linux / RHEL with Podman (netavark) and firewalld a
# firewall reload removes Podman's forwarding / NAT rules, and firewalld's own FORWARD chain
# rejects the container's packets (icmp-host-prohibited → "[Errno 113] No route to host", or a
# silent drop → "timed out"). The HOST still reaches RADIS (telnet works), the container
# does not: the gateway keeps serving its last configuration but never receives a new one.
# This script therefore
#   * puts the container network's bridge in firewalld's `trusted` zone (runtime + permanent),
#   * adds tagged iptables rules: FORWARD out of the host for NEW connections from the container
#     network, the ESTABLISHED,RELATED return path, and a nat POSTROUTING MASQUERADE for the
#     container subnet when none exists,
#   * runs `podman network reload` when Podman's own rules are gone,
#   * never runs `firewall-cmd --reload` itself (that is what wipes Podman's rules),
# and `install` adds sentinel-waf-firewall-watch.service, which re-applies within seconds after
# ANY reload (`firewall-cmd --reload` is a D-Bus call: PartOf=firewalld.service does not see it).
#
#   sudo bash waf-firewall.sh apply      [--external-if enp0s5] [--ports 80,443]
#   sudo bash waf-firewall.sh install    # systemd units (boot, firewalld restart, watcher) + apply
#   sudo bash waf-firewall.sh status     # rules, zones, NAT — and a TCP test to RADIS from INSIDE the container
#   sudo bash waf-firewall.sh remove     # remove the tagged rules and the trusted-zone binding
#   (ensure | watch | remove-rules: used by the systemd units)
#
# Settings come from /etc/sentinel-waf/gateway.env (written by setup-waf.sh: URL, WAF_IP,
# NET_SUBNET, WAF_EXTERNAL_IF, HTTP/HTTPS, CT); environment variables WAF_IP, WAF_PORTS,
# WAF_EXTERNAL_IF, NET_SUBNET, GUARDLYNX_URL override them. Every rule carries the comment
# "sentinel-waf", so it is never duplicated (safe to run any number of times) and is removable.
set -u
CONF=${WAF_CONF:-/etc/sentinel-waf/gateway.env}
UNIT_DIR=${WAF_FW_UNIT_DIR:-/etc/systemd/system}
SBIN=${WAF_FW_SBIN:-/usr/local/sbin}
TRUST_MARK=${WAF_FW_TRUST_MARK:-/etc/sentinel-waf/firewall-trusted-if}
WATCH_SECONDS=${WAF_FW_WATCH_SECONDS:-10}
TAG="sentinel-waf"
CPORTS="80,443"                  # the ports INSIDE the container (what FORWARD sees after DNAT)
CMD=${1:-apply}; shift || true
OPT_EXT_IF="" OPT_PORTS="" OPT_CONTAINER=""
while [ $# -gt 0 ]; do
  case "$1" in
    --external-if) OPT_EXT_IF=${2:-}; shift 2;;
    --ports) OPT_PORTS=${2:-}; shift 2;;
    --container) OPT_CONTAINER=${2:-}; shift 2;;
    *) echo "unknown option $1"; exit 2;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }

# the caller's environment wins over the saved settings
E_WAF_IP=${WAF_IP:-} E_PORTS=${WAF_PORTS:-} E_EXT_IF=${WAF_EXTERNAL_IF:-} E_SUBNET=${NET_SUBNET:-}
E_URL=${GUARDLYNX_URL:-} E_CT=${WAF_RUNTIME:-}
URL="" HTTP="" HTTPS="" CT="" WAF_IP="" WAF_EXTERNAL_IF="" NET_SUBNET=""
# shellcheck disable=SC1090
[ -r "$CONF" ] && { . "$CONF" 2>/dev/null || true; }
WAF_IP=${E_WAF_IP:-${WAF_IP:-}}
EXT_IF=${OPT_EXT_IF:-${E_EXT_IF:-${WAF_EXTERNAL_IF:-}}}
PORTS=${OPT_PORTS:-${E_PORTS:-}}
[ -n "$PORTS" ] || PORTS="${HTTP:-80},${HTTPS:-443}"
SUBNET=${E_SUBNET:-${NET_SUBNET:-}}
GL_URL=${E_URL:-${URL:-}}
CONTAINER=${OPT_CONTAINER:-${WAF_CONTAINER:-sentinel-waf}}
NET_NAME=${WAF_NET_NAME:-sentinel-waf-net}
printf '%s' "$PORTS" | grep -Eq '^[0-9]{1,5}(,[0-9]{1,5})*$' || { echo "invalid --ports '$PORTS' (e.g. 80,443)"; exit 2; }

rt() { # container runtime: podman or docker
  local want=${E_CT:-${CT:-}}
  if [ -n "$want" ] && command -v "$want" >/dev/null; then echo "$want"; return; fi
  if command -v podman >/dev/null && podman info >/dev/null 2>&1 && podman inspect "$CONTAINER" >/dev/null 2>&1; then echo podman
  elif command -v docker >/dev/null && docker info >/dev/null 2>&1; then echo docker
  elif command -v podman >/dev/null; then echo podman
  else echo docker; fi
}
RUNTIME=$(rt)
IPT=""; command -v iptables >/dev/null && IPT=iptables

dev_of() { awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'; }
net_of() { # 10.89.250.1/24 → 10.89.250.0/24 (iptables -S prints the network form)
  local ip=${1%/*} p a b c d n
  p=${1#*/}; [ "$p" = "$1" ] && p=32
  IFS=. read -r a b c d <<<"$ip"
  n=$(( ((a << 24) | (b << 16) | (c << 8) | d) & ((0xffffffff << (32 - p)) & 0xffffffff) ))
  echo "$(( (n >> 24) & 255 )).$(( (n >> 16) & 255 )).$(( (n >> 8) & 255 )).$(( n & 255 ))/$p"
}
container_ip() {
  $RUNTIME inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$CONTAINER" 2>/dev/null | awk '{print $1}'
}
container_running() { [ "$($RUNTIME inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" = true ]; }
network_subnet() {
  local s
  s=$($RUNTIME network inspect -f '{{range .Subnets}}{{.Subnet}} {{end}}' "$NET_NAME" 2>/dev/null | awk '{print $1}')
  [ -n "$s" ] || s=$($RUNTIME network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$NET_NAME" 2>/dev/null | awk '{print $1}')
  printf '%s' "$s"
}
parse_url() { # GL_URL → GL_HOST, GL_PORT
  local hp
  GL_HOST="" GL_PORT=""
  [ -n "$GL_URL" ] || GL_URL=$($RUNTIME exec "$CONTAINER" printenv GUARDLYNX_URL 2>/dev/null | head -1)
  [ -n "$GL_URL" ] || return 0
  hp=${GL_URL#*://}; hp=${hp%%/*}; hp=${hp##*@}
  case "$hp" in
    \[*\]:*) GL_HOST=${hp%%]*}; GL_HOST=${GL_HOST#[}; GL_PORT=${hp##*]:};;
    \[*\]) GL_HOST=${hp#[}; GL_HOST=${GL_HOST%]};;
    *:*) GL_HOST=${hp%%:*}; GL_PORT=${hp##*:};;
    *) GL_HOST=$hp;;
  esac
  if [ -z "$GL_PORT" ]; then case "$GL_URL" in https://*) GL_PORT=443;; *) GL_PORT=80;; esac; fi
}

QUIET=0
say() { [ "$QUIET" = 1 ] || echo "$@"; }

resolve() {
  if [ -z "$WAF_IP" ]; then
    local i
    for i in $(seq 1 "${WAF_FW_WAIT:-30}"); do WAF_IP=$(container_ip); [ -n "$WAF_IP" ] && break; [ "$i" -lt "${WAF_FW_WAIT:-30}" ] && sleep 2; done
  fi
  [ -n "$WAF_IP" ] || { echo "ERROR: cannot find the IP of container $CONTAINER (not running? set WAF_IP in $CONF)"; return 1; }
  BR_IF=$(ip -o route get "$WAF_IP" 2>/dev/null | dev_of)
  [ -n "$BR_IF" ] || { echo "ERROR: no route to $WAF_IP — is the container network up?"; return 1; }
  [ -n "$EXT_IF" ] || EXT_IF=$(ip -o route show default 2>/dev/null | dev_of)
  [ -n "$EXT_IF" ] || { echo "ERROR: cannot detect the external interface — pass --external-if <name>"; return 1; }
  [ -n "$SUBNET" ] || SUBNET=$(network_subnet)
  [ -n "$SUBNET" ] || SUBNET=$(ip -o -4 addr show dev "$BR_IF" 2>/dev/null | awk '{print $4; exit}')
  [ -n "$SUBNET" ] || SUBNET="$WAF_IP/32"
  SUBNET=$(net_of "$SUBNET")
  parse_url
  GL_IP="" GL_IF=""
  if [ -n "$GL_HOST" ]; then
    if printf '%s' "$GL_HOST" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then GL_IP=$GL_HOST
    else GL_IP=$(getent ahostsv4 "$GL_HOST" 2>/dev/null | awk 'NR==1{print $1}'); fi
    [ -n "$GL_IP" ] && GL_IF=$(ip -o route get "$GL_IP" 2>/dev/null | dev_of)
  fi
  EGRESS_IFS=$EXT_IF
  if [ -n "$GL_IF" ] && [ "$GL_IF" != "$EXT_IF" ] && [ "$GL_IF" != "$BR_IF" ] && [ "$GL_IF" != lo ]; then
    EGRESS_IFS="$EXT_IF $GL_IF"                     # RADIS is reached through another NIC
  fi
  say "container $CONTAINER ($RUNTIME): $WAF_IP on $SUBNET via $BR_IF; external interface $EXT_IF; published ports $PORTS;" \
      "RADIS ${GL_HOST:-?}:${GL_PORT:-?}${GL_IF:+ via $GL_IF}"
}

# ── iptables rules (tagged) ─────────────────────────────────────────────────
RULES=()   # "CHAIN match…" — inserted at the top of the chain in this order, each with the tag and -j ACCEPT
build_rules() {
  local IF
  RULES=("FORWARD -i $EXT_IF -o $BR_IF -d $WAF_IP -p tcp -m multiport --dports $CPORTS -m conntrack --ctstate NEW,ESTABLISHED"
         "FORWARD -i $BR_IF -o $EXT_IF -s $WAF_IP -p tcp -m multiport --sports $CPORTS -m conntrack --ctstate ESTABLISHED,RELATED"
         "INPUT -i $EXT_IF -p tcp -m multiport --dports $PORTS -m conntrack --ctstate NEW,ESTABLISHED")
  for IF in $EGRESS_IFS; do   # v9.0: the container's own connections (RADIS, origins, OCSP …)
    RULES+=("FORWARD -i $BR_IF -o $IF -s $SUBNET -m conntrack --ctstate NEW,ESTABLISHED,RELATED"
            "FORWARD -i $IF -o $BR_IF -d $SUBNET -m conntrack --ctstate ESTABLISHED,RELATED")
  done
  if [ "$GL_IF" = lo ] && [ -n "$GL_PORT" ]; then   # RADIS on this very host (pilot): container → host
    RULES+=("INPUT -i $BR_IF -s $SUBNET -p tcp --dport $GL_PORT -m conntrack --ctstate NEW,ESTABLISHED")
  fi
}

tagged() { # the tagged rules of one table, as `iptables -S` prints them
  [ -n "$IPT" ] || return 0
  $IPT -t "$1" -S 2>/dev/null | grep -- "--comment $TAG" || true
}

drop_tagged() { # every rule carrying our comment, in filter and nat, however many copies
  [ -n "$IPT" ] || return 0
  local t spec n
  for t in filter nat; do
    n=0
    while spec=$(tagged "$t" | head -1) && [ -n "$spec" ] && [ "$n" -lt 200 ]; do
      # shellcheck disable=SC2086
      $IPT -t "$t" -D ${spec#-A } 2>/dev/null || break
      n=$((n + 1))
    done
  done
}

masq_present() { # a MASQUERADE for the container subnet (Podman's / Docker's own, or ours)
  local chain
  if [ -n "$IPT" ]; then
    $IPT -t nat -S POSTROUTING 2>/dev/null | grep -- "-s $SUBNET" | grep -q -- "-j MASQUERADE" && return 0
    for chain in $($IPT -t nat -S POSTROUTING 2>/dev/null | grep -- "-s $SUBNET" | sed -n 's/.* -j \([A-Za-z0-9_-]*\).*/\1/p'); do
      $IPT -t nat -S "$chain" 2>/dev/null | grep -q -- "-j MASQUERADE" && return 0
    done
  fi
  if command -v nft >/dev/null && nft list table inet netavark >/dev/null 2>&1; then
    nft list table inet netavark 2>/dev/null | grep -q "${SUBNET%/*}" && nft list table inet netavark 2>/dev/null | grep -q masquerade && return 0
  fi
  return 1
}

netavark_ok() { # Podman's own forwarding / DNAT rules for the running container are in place
  [ "$RUNTIME" = podman ] || return 0
  container_running || return 0
  if command -v nft >/dev/null && nft list table inet netavark >/dev/null 2>&1; then
    nft list table inet netavark 2>/dev/null | grep -q "$WAF_IP" && return 0
  fi
  [ -n "$IPT" ] && $IPT -t nat -S 2>/dev/null | grep -v -- "--comment $TAG" | grep -q -- "$WAF_IP" && return 0
  return 1
}

# ── firewalld ───────────────────────────────────────────────────────────────
fw_active() { command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; }
fw_zone() { firewall-cmd "$@" --get-zone-of-interface="$BR_IF" 2>/dev/null | head -1; }
zone_ok() { case "$1" in trusted|docker) return 0;; esac; return 1; }   # docker: Docker's own zone, target ACCEPT

fw_apply() {
  fw_active || return 0
  local p z pz
  # runtime AND permanent, so no `firewall-cmd --reload` is needed (a reload wipes Podman's rules)
  for p in ${PORTS//,/ }; do
    firewall-cmd -q --add-port="$p/tcp" 2>/dev/null || true
    firewall-cmd -q --permanent --add-port="$p/tcp" 2>/dev/null || true
  done
  firewall-cmd -q --add-masquerade 2>/dev/null || true
  firewall-cmd -q --permanent --add-masquerade 2>/dev/null || true
  # the container network in the trusted zone: firewalld's FORWARD chain no longer rejects
  # the container's traffic with icmp-host-prohibited (errno 113 inside the container)
  z=$(fw_zone)
  if [ "$z" = docker ]; then                      # Docker keeps its bridges in its own zone (target ACCEPT)
    say "firewalld: ports $PORTS open, masquerade on, $BR_IF in Docker's zone docker"
    return 0
  fi
  if [ "$z" != trusted ]; then
    if [ -n "$z" ] && [ "$z" != "no zone" ]; then firewall-cmd -q --zone=trusted --change-interface="$BR_IF" 2>/dev/null || true
    else firewall-cmd -q --zone=trusted --add-interface="$BR_IF" 2>/dev/null || true; fi
  fi
  pz=$(fw_zone --permanent)
  if [ "$pz" != trusted ]; then
    [ -n "$pz" ] && [ "$pz" != "no zone" ] && { firewall-cmd -q --permanent --zone="$pz" --remove-interface="$BR_IF" 2>/dev/null || true; }
    firewall-cmd -q --permanent --zone=trusted --add-interface="$BR_IF" 2>/dev/null || true
  fi
  mkdir -p "$(dirname "$TRUST_MARK")" 2>/dev/null && printf '%s\n' "$BR_IF" > "$TRUST_MARK" 2>/dev/null
  say "firewalld: ports $PORTS open, masquerade on, $BR_IF in zone trusted (runtime + permanent; no reload needed)"
}

fw_remove() {
  fw_active || return 0
  local i
  i=$(cat "$TRUST_MARK" 2>/dev/null)
  [ -n "$i" ] || return 0
  firewall-cmd -q --zone=trusted --remove-interface="$i" 2>/dev/null || true
  firewall-cmd -q --permanent --zone=trusted --remove-interface="$i" 2>/dev/null || true
  rm -f "$TRUST_MARK"
  echo "firewalld: $i removed from zone trusted"
}

rules_ok() { # quiet check used by `ensure` / the watcher
  local n
  if [ -n "$IPT" ]; then
    build_rules
    n=$(tagged filter | wc -l)
    [ "$n" -ge "${#RULES[@]}" ] || return 1
    masq_present || return 1
  fi
  netavark_ok || return 1
  if fw_active; then zone_ok "$(fw_zone)" || return 1; fi
  return 0
}

apply() {
  resolve || return 1
  local r chain pos_f=0 pos_i=0 pos
  if [ "$RUNTIME" = podman ] && ! netavark_ok; then
    $RUNTIME network reload "$CONTAINER" >/dev/null 2>&1 || $RUNTIME network reload --all >/dev/null 2>&1 || true
    say "podman network reload: Podman's forwarding / NAT rules for $CONTAINER restored"
  fi
  fw_apply
  if [ -z "$IPT" ]; then
    say "iptables is not installed — relying on firewalld / the runtime's own rules"
  else
    build_rules
    drop_tagged
    for r in "${RULES[@]}"; do
      chain=${r%% *}
      if [ "$chain" = FORWARD ]; then pos_f=$((pos_f + 1)); pos=$pos_f; else pos_i=$((pos_i + 1)); pos=$pos_i; fi
      # shellcheck disable=SC2086
      $IPT -I "$chain" "$pos" ${r#* } -m comment --comment "$TAG" -j ACCEPT || echo "WARNING: could not add: $r"
    done
    if masq_present; then
      say "NAT: the container subnet $SUBNET is masqueraded"
    else
      $IPT -t nat -A POSTROUTING -s "$SUBNET" ! -d "$SUBNET" -m comment --comment "$TAG" -j MASQUERADE \
        && say "NAT: added MASQUERADE for $SUBNET (none existed)"
    fi
  fi
  say "WAF firewall rules applied (inbound $PORTS, container egress via $EGRESS_IFS)"
}

# ── egress test from inside the container ──────────────────────────────────
container_probe() { # → "ok" or the error; rc 0 = reachable
  $RUNTIME exec "$CONTAINER" python3 -c 'import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close()
    print("ok")
except Exception as e:
    print("%s: %s" % (e.__class__.__name__, e)); sys.exit(1)' "$GL_HOST" "$GL_PORT" 2>&1 | tail -1
  return "${PIPESTATUS[0]}"
}
# shellcheck disable=SC2016   # $1/$2 expand in the inner bash
host_probe() { timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$GL_HOST" "$GL_PORT" 2>/dev/null; }

egress_report() { # rc 0 = the container reaches RADIS
  local c hc=1
  if [ -z "$GL_HOST" ]; then echo "  egress test skipped: RADIS URL unknown (URL in $CONF)"; return 0; fi
  if ! container_running; then echo "  egress test skipped: container $CONTAINER is not running"; return 1; fi
  host_probe && hc=0
  c=$(container_probe); local cc=$?
  echo "  from the host:      ${GL_HOST}:${GL_PORT} $([ $hc = 0 ] && echo reachable || echo NOT reachable)"
  echo "  from the container: ${GL_HOST}:${GL_PORT} $([ $cc = 0 ] && echo reachable || echo "NOT reachable ($c)")"
  [ "$cc" = 0 ] && return 0
  if [ "$hc" = 0 ]; then
    echo "  CAUSE: the host reaches RADIS but the container cannot — the host firewall drops the container's"
    echo "         outbound traffic (a firewalld reload removes Podman's forwarding / NAT rules)."
    echo "  FIX:   sudo bash $(readlink -f "$0") apply   (and 'install' so it is re-applied after every reload)"
  else
    echo "  CAUSE: neither the host nor the container reach ${GL_HOST}:${GL_PORT}."
    echo "  FIX:   allow TCP ${GL_PORT} from this gateway in the cloud security list / NSG (OCI: VCN → Security Lists)"
    echo "         and in the RADIS server's firewall (firewall-cmd --permanent --add-port=${GL_PORT}/tcp; --reload),"
    echo "         and check that RADIS runs (docker compose ps) and the URL ($GL_URL) is right."
  fi
  return 1
}

status() {
  local rc=0 n m pol
  resolve || return 1
  if [ -n "$IPT" ]; then
    build_rules
    n=$(tagged filter | wc -l); m=$(tagged nat | wc -l)
    echo "tagged rules present: $n (expected ${#RULES[@]})${m:+, nat: $m}"
    tagged filter | sed 's/^/  /'; tagged nat | sed 's/^/  /'
    [ "$n" -ge "${#RULES[@]}" ] || rc=1
    pol=$($IPT -S FORWARD 2>/dev/null | head -1); echo "FORWARD policy: ${pol:-?}"
    if masq_present; then echo "NAT: $SUBNET is masqueraded"; else echo "NAT: NO masquerade for $SUBNET"; rc=1; fi
  else
    echo "iptables not installed (firewalld / the runtime manage the rules)"
  fi
  if [ "$RUNTIME" = podman ]; then
    if netavark_ok; then echo "Podman (netavark) rules for $WAF_IP: present"; else echo "Podman (netavark) rules for $WAF_IP: MISSING"; rc=1; fi
  fi
  if fw_active; then
    local z; z=$(fw_zone)
    echo "firewalld: active; $BR_IF in zone ${z:-none} (permanent: $(fw_zone --permanent))"
    zone_ok "$z" || rc=1
  elif command -v ufw >/dev/null; then
    echo "ufw: $(ufw status 2>/dev/null | head -1)"
  fi
  if command -v systemctl >/dev/null; then
    echo "units: sentinel-waf-firewall.service $(systemctl is-enabled sentinel-waf-firewall.service 2>/dev/null || echo not-installed)," \
         "sentinel-waf-firewall-watch.service $(systemctl is-active sentinel-waf-firewall-watch.service 2>/dev/null || echo inactive)"
  fi
  echo "outbound from the container to RADIS:"
  egress_report || rc=1
  [ "$rc" = 0 ] || echo "problems found — fix: sudo bash $(readlink -f "$0") apply"
  return "$rc"
}

ensure() { # apply only when something is missing (watcher)
  QUIET=1
  resolve >/dev/null || return 1
  if rules_ok; then return 0; fi
  QUIET=0
  echo "$(date -u +%FT%TZ) firewall rules for the WAF container are missing (firewall reload?) — re-applying"
  apply
}

watch_loop() {
  echo "watching the WAF container's firewall rules every ${WATCH_SECONDS}s"
  while true; do
    ensure || true
    sleep "$WATCH_SECONDS"
  done
}

install_unit() {
  resolve || return 1
  local podman_bin="" pre=""
  mkdir -p "$(dirname "$CONF")"
  touch "$CONF" && chmod 600 "$CONF"
  grep -q "^WAF_EXTERNAL_IF=." "$CONF" 2>/dev/null || echo "WAF_EXTERNAL_IF=$EXT_IF" >> "$CONF"
  grep -q "^WAF_IP=." "$CONF" 2>/dev/null || echo "WAF_IP=$WAF_IP" >> "$CONF"
  grep -q "^NET_SUBNET=." "$CONF" 2>/dev/null || echo "NET_SUBNET=$SUBNET" >> "$CONF"
  mkdir -p "$SBIN" "$UNIT_DIR"
  [ "$(readlink -f "$0")" = "$(readlink -f "$SBIN/waf-firewall.sh")" ] || install -m 755 "$(readlink -f "$0")" "$SBIN/waf-firewall.sh"
  if [ "$RUNTIME" = podman ]; then
    podman_bin=$(command -v podman)
    pre="ExecStartPre=-$podman_bin network reload --all"
  fi
  cat > "$UNIT_DIR/sentinel-waf-firewall.service" <<EOF
# RADIS WAF gateway — host firewall for the container (installed by waf-firewall.sh install)
[Unit]
Description=RADIS WAF gateway firewall (inbound ports $PORTS, container egress)
After=network-online.target $RUNTIME.service firewalld.service container-sentinel-waf.service
Wants=network-online.target
# stop/restart with firewalld, re-apply on "systemctl reload firewalld"; "firewall-cmd --reload"
# is a D-Bus call systemd never sees — sentinel-waf-firewall-watch.service covers that
PartOf=firewalld.service
ReloadPropagatedFrom=firewalld.service

[Service]
Type=oneshot
RemainAfterExit=yes
$pre
ExecStart=$SBIN/waf-firewall.sh apply
ExecReload=$SBIN/waf-firewall.sh apply
ExecStop=$SBIN/waf-firewall.sh remove-rules

[Install]
WantedBy=multi-user.target firewalld.service
EOF
  cat > "$UNIT_DIR/sentinel-waf-firewall-watch.service" <<EOF
# RADIS WAF gateway — re-applies the container's firewall rules within ${WATCH_SECONDS}s whenever a
# firewall reload (firewall-cmd --reload, iptables-restore, podman network reload …) removed them
[Unit]
Description=RADIS WAF gateway firewall watcher
After=sentinel-waf-firewall.service

[Service]
Type=simple
Environment=WAF_FW_WATCH_SECONDS=$WATCH_SECONDS
ExecStart=$SBIN/waf-firewall.sh watch
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  if command -v systemctl >/dev/null; then
    systemctl daemon-reload
    systemctl enable sentinel-waf-firewall.service sentinel-waf-firewall-watch.service >/dev/null 2>&1
    systemctl reload-or-restart sentinel-waf-firewall.service    # active: re-applies (ExecReload), no gap
    systemctl restart sentinel-waf-firewall-watch.service
    echo "installed sentinel-waf-firewall.service (boot, firewalld restart) and sentinel-waf-firewall-watch.service" \
         "(re-applies within ${WATCH_SECONDS}s after any firewall reload)"
  else
    echo "systemctl not found — rules applied once; re-run '$SBIN/waf-firewall.sh apply' after every firewall reload"
  fi
  apply
}

case "$CMD" in
  apply) apply;;
  install) install_unit;;
  status) status;;
  ensure) ensure;;
  watch) watch_loop;;
  remove-rules) drop_tagged; echo "WAF firewall rules removed";;
  remove) drop_tagged; fw_remove; echo "WAF firewall rules removed";;
  *) echo "usage: $0 apply|install|status|remove [--external-if IF] [--ports 80,443]"; exit 2;;
esac
