"""Site-to-site VPN (v9.1): the RADIS server joins the customer's VPN as a client so it can
reach databases, servers and devices inside their LAN.

    parsers.py   wg-quick / .ovpn / IPsec IKEv2 parsing + validation, route checks, sidecar payloads
    service.py   sidecar client (vpn/control.py in the sentinel-vpn container), state manager loop,
                 tunnel lookups for other features (`tunnel_for`, `hint_for_host`)
"""
