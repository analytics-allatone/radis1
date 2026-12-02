#!/bin/sh
# RADIS VPN sidecar entrypoint (v9.1).
#
# Checks what the container was given (NET_ADMIN, /dev/net/tun, a WireGuard-capable kernel),
# prepares strongSwan's include files and hands over to the control daemon (control.py), which
# applies the configuration the API sends at connect time. Nothing is read from a volume: every
# tunnel configuration arrives over the loopback control endpoint and lives in a tmpfs.
set -eu

say() { echo "[vpn-sidecar] $*"; }

# ── capabilities ───────────────────────────────────────────────────────────
if [ ! -c /dev/net/tun ]; then
  say "ERROR: /dev/net/tun is missing — on the host: modprobe tun; in docker-compose.yml the service needs"
  say "       devices: [/dev/net/tun] (already there) — see vpn/setup-vpn.sh"
  # keep running so the console can show the reason through /health
fi
if ! ip link add glcaptest type dummy 2>/dev/null; then
  say "ERROR: cannot create network interfaces — the container needs cap_add: [NET_ADMIN] (docker-compose.yml, profile vpn)"
else
  ip link del glcaptest 2>/dev/null || true
fi

# ── WireGuard: kernel module or userspace ──────────────────────────────────
if ip link add glwgtest type wireguard 2>/dev/null; then
  ip link del glwgtest 2>/dev/null || true
  say "WireGuard: kernel module available"
else
  if command -v wireguard-go >/dev/null 2>&1; then
    say "WireGuard: no kernel module — wg-quick will use wireguard-go (userspace). Slower; run vpn/setup-vpn.sh on the host to install the module"
  else
    say "WireGuard: no kernel module and no wireguard-go in the image — WireGuard connections will fail"
  fi
fi

# ── strongSwan include layout (connections are written per id into /etc/ipsec.d) ──
if command -v ipsec >/dev/null 2>&1; then
  mkdir -p /etc/ipsec.d/certs /etc/ipsec.d/private /etc/ipsec.d/cacerts
  cat > /etc/ipsec.conf <<'EOF'
# written by the RADIS VPN sidecar — one conn per connection in /etc/ipsec.d/gl<id>.conf
config setup
  uniqueids=no
  charondebug="ike 1, knl 1, cfg 1, net 1"

include /etc/ipsec.d/*.conf
EOF
  cat > /etc/ipsec.secrets <<'EOF'
# written by the RADIS VPN sidecar
include /etc/ipsec.d/*.secrets
EOF
  chmod 600 /etc/ipsec.secrets
  # strongSwan installs routes for IPsec policies in table 220 itself; keep that default
fi

# ── tmpfs for the live configuration ───────────────────────────────────────
mkdir -p "${VPN_STATE_DIR:-/run/vpn}"
chmod 700 "${VPN_STATE_DIR:-/run/vpn}"

if [ -z "${VPN_CONTROL_TOKEN:-}" ]; then
  say "WARNING: VPN_CONTROL_TOKEN is not set in .env — the control endpoint will refuse every request until it is"
fi

say "starting control daemon on ${VPN_CONTROL_BIND:-127.0.0.1}:${VPN_CONTROL_PORT:-8470}"
exec python3 /opt/vpn/control.py
