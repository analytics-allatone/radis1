#!/usr/bin/env bash
# RADIS v9.1 — prepare the server for the VPN sidecar and start it.
#
#   sudo bash vpn/setup-vpn.sh                      # from the RADIS folder (where docker-compose.yml is)
#   sudo bash vpn/setup-vpn.sh --check              # only report, change nothing
#   sudo bash vpn/setup-vpn.sh --server [--port N]  # v9.1.x: also prepare the remote-access SERVER (RADIS as
#                                                   # OpenVPN / WireGuard server): publishes UDP N on sentinel-api +
#                                                   # ip_forward through vpn/docker-compose.vpn-server.yml (COMPOSE_FILE
#                                                   # in .env), opens the port on firewalld / ufw, prints the public
#                                                   # endpoint and the OCI security-list rule to add
#
# What it does:
#   1. makes sure /dev/net/tun exists (modprobe tun) and stays after reboot
#   2. tries to load the kernel WireGuard module (Oracle Linux 8/9 UEK and RHEL 9 have it; RHEL 8
#      needs the ELRepo kmod-wireguard package). Without it the sidecar image falls back to
#      wireguard-go (userspace) automatically — it works, it is just slower.
#   3. writes VPN_CONTROL_TOKEN into .env when missing (shared secret between the API and the sidecar)
#   4. starts the sidecar: docker compose --profile vpn up -d --build   (or podman-compose)
#   5. prints how to check it: the control daemon's /health through the API container
set -euo pipefail

CHECK=0
SERVER=0
SPORT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --check) CHECK=1 ;;
    --server) SERVER=1 ;;
    --port) SPORT="${2:-}"; shift ;;
    *) echo "unknown argument: $1 (use --check, --server, --port N)"; exit 2 ;;
  esac
  shift
done
if [ -n "$SPORT" ] && ! [[ "$SPORT" =~ ^[0-9]{1,5}$ && "$SPORT" -ge 1 && "$SPORT" -le 65535 ]]; then
  echo "[setup-vpn] --port must be 1-65535"; exit 2
fi
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"
say() { echo "[setup-vpn] $*"; }
need_root() { [ "$(id -u)" = "0" ] || { say "run as root (sudo) — it loads kernel modules and edits .env"; exit 1; }; }

[ -f docker-compose.yml ] || { say "docker-compose.yml not found in $HERE — run this from the RADIS folder"; exit 1; }
[ "$CHECK" = 1 ] || need_root

# ── compose command ────────────────────────────────────────────────────────
COMPOSE=""
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then COMPOSE="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then COMPOSE="docker-compose"
elif command -v podman-compose >/dev/null 2>&1; then COMPOSE="podman-compose"
elif command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then COMPOSE="podman compose"
fi
[ -n "$COMPOSE" ] || { say "neither docker compose nor podman-compose found"; exit 1; }
say "compose: $COMPOSE"

# ── 1. /dev/net/tun ────────────────────────────────────────────────────────
if [ -c /dev/net/tun ]; then
  say "/dev/net/tun: present"
else
  say "/dev/net/tun: missing"
  if [ "$CHECK" = 0 ]; then
    modprobe tun && say "loaded the tun module" || say "WARNING: modprobe tun failed — the VPN container cannot create tunnels"
    echo tun > /etc/modules-load.d/guardlynx-vpn-tun.conf 2>/dev/null || true
  fi
fi

# ── 2. WireGuard kernel module ─────────────────────────────────────────────
if modinfo wireguard >/dev/null 2>&1 || grep -q wireguard /proc/modules 2>/dev/null || [ -d /sys/module/wireguard ]; then
  if [ "$CHECK" = 0 ]; then modprobe wireguard 2>/dev/null || true; echo wireguard > /etc/modules-load.d/guardlynx-vpn-wireguard.conf 2>/dev/null || true; fi
  say "WireGuard: kernel module available ($(uname -r))"
else
  say "WireGuard: no kernel module on $(uname -r) — the sidecar will use wireguard-go (userspace fallback)."
  if [ -r /etc/os-release ]; then . /etc/os-release; fi
  case "${ID:-}${VERSION_ID:-}" in
    ol8*|rhel8*|rocky8*|almalinux8*|centos8*)
      say "  to get the kernel module on ${PRETTY_NAME:-this OS}: dnf install -y https://www.elrepo.org/elrepo-release-8.el8.elrepo.noarch.rpm && dnf install -y kmod-wireguard"
      say "  (Oracle Linux: boot the UEK kernel — it ships WireGuard — or install kmod-wireguard from ELRepo)";;
    ol9*|rhel9*|rocky9*|almalinux9*)
      say "  kernel 5.14+ on ${PRETTY_NAME:-this OS} includes WireGuard: modprobe wireguard — if that fails, update the kernel (dnf update kernel) and reboot";;
    ubuntu*|debian*)
      say "  apt install -y wireguard  (kernels 5.6+ include the module)";;
    *) say "  install your distribution's wireguard kernel module, or keep the userspace fallback";;
  esac
fi

# ── 3. shared control token ────────────────────────────────────────────────
if [ -f .env ] && grep -q '^VPN_CONTROL_TOKEN=.\+' .env; then
  say "VPN_CONTROL_TOKEN: set in .env"
else
  if [ "$CHECK" = 1 ]; then
    say "VPN_CONTROL_TOKEN: missing in .env (would be generated)"
  else
    TOK="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    sed -i '/^VPN_CONTROL_TOKEN=/d' .env 2>/dev/null || true
    printf '\n# v9.1 VPN sidecar: shared secret between sentinel-api and sentinel-vpn (loopback control endpoint)\nVPN_CONTROL_TOKEN=%s\n' "$TOK" >> .env
    say "VPN_CONTROL_TOKEN: generated and written to .env (restart the API so it picks it up: $COMPOSE up -d sentinel-api)"
  fi
fi

# ── 3b. remote-access server (v9.1.x): UDP port + ip_forward on sentinel-api, firewall, endpoint ──
OVERRIDE="vpn/docker-compose.vpn-server.yml"
if [ "$SERVER" = 1 ]; then
  [ -f "$OVERRIDE" ] || { say "$OVERRIDE not found — is this a v9.1.x checkout?"; exit 1; }
  CUR_PORT="$(grep -E '^VPN_SERVER_PORT=[0-9]+' .env 2>/dev/null | tail -1 | cut -d= -f2 || true)"
  PORT="${SPORT:-${CUR_PORT:-1194}}"
  if [ "$CHECK" = 1 ]; then
    say "remote-access server: would set VPN_SERVER_PORT=$PORT and COMPOSE_FILE=docker-compose.yml:$OVERRIDE in .env"
  else
    sed -i '/^VPN_SERVER_PORT=/d' .env
    printf '\n# v9.1.x remote-access VPN server: UDP port published on sentinel-api by vpn/docker-compose.vpn-server.yml\nVPN_SERVER_PORT=%s\n' "$PORT" >> .env
    if grep -q '^COMPOSE_FILE=' .env; then
      if ! grep '^COMPOSE_FILE=' .env | grep -q "$OVERRIDE"; then
        sed -i "s#^COMPOSE_FILE=\(.*\)#COMPOSE_FILE=\1:$OVERRIDE#" .env
      fi
    else
      printf 'COMPOSE_FILE=docker-compose.yml:%s\n' "$OVERRIDE" >> .env
    fi
    say "VPN_SERVER_PORT=$PORT and COMPOSE_FILE written to .env — every '$COMPOSE up -d' now publishes udp/$PORT on sentinel-api and sets ip_forward"
    case "$COMPOSE" in podman*) say "podman-compose: also export COMPOSE_FILE=docker-compose.yml:$OVERRIDE in your shell (or pass -f twice)";; esac
  fi
  # host firewall
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if [ "$CHECK" = 1 ]; then say "firewalld: would open $PORT/udp";
    else firewall-cmd --permanent --add-port="$PORT/udp" >/dev/null && firewall-cmd --reload >/dev/null && say "firewalld: opened $PORT/udp" || say "WARNING: firewall-cmd failed — open $PORT/udp by hand"; fi
  elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    if [ "$CHECK" = 1 ]; then say "ufw: would allow $PORT/udp"; else ufw allow "$PORT/udp" >/dev/null && say "ufw: allowed $PORT/udp"; fi
  else
    say "no firewalld/ufw found or not active — make sure udp/$PORT reaches this VM (iptables / cloud firewall)"
  fi
  # public endpoint: OCI metadata first, then the primary address
  PUB="$(curl -s -m 2 -H 'Authorization: Bearer Oracle' http://169.254.169.254/opc/v2/vnics/ 2>/dev/null | python3 -c 'import sys,json
try:
    v=json.load(sys.stdin); print(next((x.get("publicIp") for x in v if x.get("publicIp")), ""))
except Exception: pass' 2>/dev/null || true)"
  [ -n "$PUB" ] && say "public endpoint (OCI VNIC): $PUB — enter it as the server's public endpoint in the console" \
             || say "public endpoint: enter this VM's public IP or DNS name in the console (local addresses: $(hostname -I 2>/dev/null | tr -s ' ' ','))"
  say "Oracle Cloud: add an INGRESS rule to the VCN security list / NSG of this VM: source 0.0.0.0/0 (or your sites), protocol UDP, destination port $PORT"
  say "then in the console: Administration → VPN → Remote access → Configure (protocol, port $PORT, subnet, public endpoint) → Start"
fi

# ── 4. start ───────────────────────────────────────────────────────────────
if [ "$CHECK" = 1 ]; then
  say "check done — nothing changed. Start with: $COMPOSE --profile vpn up -d --build"
  exit 0
fi
say "starting the sidecar: $COMPOSE --profile vpn up -d --build"
$COMPOSE --profile vpn up -d --build sentinel-api sentinel-vpn

# ── 5. verify ──────────────────────────────────────────────────────────────
sleep 3
if $COMPOSE exec -T sentinel-api python -c "import urllib.request,sys; print(urllib.request.urlopen('http://127.0.0.1:8470/health', timeout=3).read().decode())" 2>/dev/null; then
  say "the API container reaches the sidecar's control endpoint — open Administration → VPN connections"
else
  say "the API container cannot reach 127.0.0.1:8470 yet — check: $COMPOSE logs sentinel-vpn"
fi
say "note: when sentinel-api is re-created (update.sh, compose up after a change) start the sidecar again with"
say "      $COMPOSE --profile vpn up -d   — it shares the API container's network namespace and must follow it"
