# GuardLynx VPN sidecar (v9.1): WireGuard (kernel or wireguard-go), OpenVPN, strongSwan IKEv2.
# v9.7.1: alpine 3.22 - its community repository carries wireguard-go (the userspace fallback of wg-quick).
#
# Built by docker-compose.yml (service sentinel-vpn, profile "vpn"):
#     docker compose --profile vpn up -d --build
# The container shares the API container's network namespace and needs NET_ADMIN + /dev/net/tun
# (both set in docker-compose.yml). vpn/control.py is the only process; the API talks to it on
# 127.0.0.1:8470 with VPN_CONTROL_TOKEN from .env.
FROM alpine:3.22

RUN apk add --no-cache \
      python3 \
      wireguard-tools wireguard-go \
      openvpn \
      strongswan \
      iproute2 iptables \
      busybox-extras \
      bash ca-certificates \
 && mkdir -p /run/vpn /etc/ipsec.d/certs /etc/ipsec.d/private /etc/ipsec.d/cacerts \
 && chmod 700 /run/vpn

# wg-quick falls back to this when the kernel has no WireGuard module (vpn/setup-vpn.sh explains)
ENV WG_QUICK_USERSPACE_IMPLEMENTATION=wireguard-go \
    VPN_CONTROL_BIND=127.0.0.1 \
    VPN_CONTROL_PORT=8470 \
    VPN_STATE_DIR=/run/vpn \
    PYTHONUNBUFFERED=1

COPY entrypoint.sh /opt/vpn/entrypoint.sh
COPY control.py    /opt/vpn/control.py
RUN chmod 755 /opt/vpn/entrypoint.sh /opt/vpn/control.py

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${VPN_CONTROL_PORT:-8470}/health >/dev/null || exit 1

ENTRYPOINT ["/opt/vpn/entrypoint.sh"]
