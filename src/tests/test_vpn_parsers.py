"""VPN configuration parsers / validators (v9.1), no database:

    cd src && python -m pytest tests/test_vpn_parsers.py -q

* wg-quick file and fields: key format, address, endpoint, keepalive, PreUp/PostUp refused, routes from AllowedIPs
* .ovpn: remote / client / inline CA, file references refused, script directives refused, auth-user-pass needs creds,
  pushed routes ignored (route-nopull), route lines → routes
* IPsec IKEv2: PSK vs certificate, ids, proposals, traffic selectors → ipsec.conf / secrets
* routes: default route, loopback, Docker bridge overlap refused; overlap between connections; DNS validation
* sidecar payloads contain exactly the files each kind needs; encryption round-trip of the secret
"""
import base64
import ipaddress
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vpn import parsers as P  # noqa: E402

K1 = base64.b64encode(bytes(range(32))).decode()
K2 = base64.b64encode(bytes(range(32, 64))).decode()
K3 = base64.b64encode(bytes(range(64, 96))).decode()
LOCAL = [ipaddress.ip_network("172.18.0.0/16"), ipaddress.ip_network("10.0.0.0/24")]

WG = f"""[Interface]
PrivateKey = {K1}
Address = 10.200.0.2/32
DNS = 10.10.0.53
MTU = 1380

[Peer]
PublicKey = {K2}
PresharedKey = {K3}
Endpoint = vpn.bank.example:51820
AllowedIPs = 10.10.0.0/16, 192.168.50.0/24
PersistentKeepalive = 25
"""

CA = "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----"
CERT = "-----BEGIN CERTIFICATE-----\nMIIBclient\n-----END CERTIFICATE-----"
KEY = "-----BEGIN PRIVATE KEY-----\nMIIEfake\n-----END PRIVATE KEY-----"
OVPN = f"""client
dev tun
proto udp
remote vpn.bank.example 1194
remote-cert-tls server
cipher AES-256-GCM
route 10.10.0.0 255.255.0.0
<ca>
{CA}
</ca>
<cert>
{CERT}
</cert>
<key>
{KEY}
</key>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
abc
-----END OpenVPN Static key V1-----
</tls-crypt>
"""


# ── WireGuard ──────────────────────────────────────────────────────────────
def test_wg_file_parses_and_routes_come_from_allowed_ips():
    secret, summary, routes = P.parse("wireguard", config_text=WG)
    assert secret["private_key"] == K1 and secret["peer_public_key"] == K2 and secret["preshared_key"] == K3
    assert secret["endpoint"] == "vpn.bank.example:51820" and secret["persistent_keepalive"] == 25 and secret["mtu"] == 1380
    assert secret["dns"] == ["10.10.0.53"]
    assert routes == ["10.10.0.0/16", "192.168.50.0/24"]
    assert summary["endpoint"] == "vpn.bank.example:51820" and summary["preshared"] is True and summary["address"] == "10.200.0.2/32"
    assert summary["public_key"] and len(summary["public_key"]) == 44 and summary["public_key"] != K1
    assert K1 not in json.dumps(summary) and K3 not in json.dumps(summary)
    conf = P.render_wg_conf(secret, ["10.10.0.0/16"], [])
    assert "AllowedIPs = 10.10.0.0/16" in conf and "DNS =" not in conf and f"PrivateKey = {K1}" in conf


def test_wg_fields_and_bad_input():
    secret, summary, routes = P.parse("wireguard", fields={"private_key": K1, "address": "10.200.0.9/32", "peer_public_key": K2,
                                                             "endpoint": "203.0.113.5:51820"}, routes=["10.10.0.0/16"])
    assert secret["persistent_keepalive"] == 25 and routes == ["10.10.0.0/16"] and summary["preshared"] is False
    for text, msg in ((WG.replace(K1, "notakey"), "PrivateKey"), (WG.replace("Address = 10.200.0.2/32", "Address = 10.200.0.2/x"), "Address"),
                      (WG.replace("Endpoint = vpn.bank.example:51820", "Endpoint = "), "Endpoint"),
                      (WG.replace("[Peer]", "[Peer]\n[Peer]\nPublicKey = " + K2), "one peer"),
                      (WG + "\n[Interface]\nPostUp = iptables -A FORWARD -j ACCEPT\n", "PostUp"),
                      ("just text", "wg-quick"), (WG.replace("PersistentKeepalive = 25", "PersistentKeepalive = never"), "PersistentKeepalive")):
        with pytest.raises(P.ConfigError, match=msg):
            P.parse("wireguard", config_text=text)
    with pytest.raises(P.ConfigError, match="paste the wg-quick file or fill in"):
        P.parse("wireguard", fields={})


# ── OpenVPN ────────────────────────────────────────────────────────────────
def test_ovpn_parses_and_refuses_unsafe_profiles():
    secret, summary, routes = P.parse("openvpn", config_text=OVPN)
    assert secret["endpoints"] == ["vpn.bank.example:1194"] and secret["proto"] == "udp" and secret["username"] is None
    assert routes == ["10.10.0.0/16"] and summary["auth"] == "certificate" and summary["tls_key"] == "tls-crypt"
    assert CA not in json.dumps(summary) and "PRIVATE" not in json.dumps(summary)
    rendered = P.render_ovpn(secret, ["10.10.0.0/16", "192.168.7.0/24"])
    assert "route-nopull" in rendered and "route 10.10.0.0 255.255.0.0" in rendered and "route 192.168.7.0 255.255.255.0" in rendered
    assert "auth-user-pass" not in rendered
    for text, msg in ((OVPN.replace("remote vpn.bank.example 1194", ""), "remote"),
                      (OVPN.replace("client\n", ""), "client profile"),
                      (OVPN.replace("<ca>", "ca ca.crt\n<ca>"), "inline"),
                      (OVPN + "up /etc/openvpn/up.sh\nscript-security 2\n", "script-security"),
                      (OVPN.replace("<ca>\n" + CA + "\n</ca>\n", ""), "<ca>"),
                      (OVPN.replace("<key>\n" + KEY + "\n</key>\n", ""), "<cert> without <key>"),
                      (OVPN.replace("<ca>", "<ca>\nx"), "not closed") if False else (OVPN.replace("</ca>", ""), "not closed"),
                      (OVPN + "auth-user-pass\n", "user name and password")):
        with pytest.raises(P.ConfigError, match=msg):
            P.parse("openvpn", config_text=text)
    # user/password profile without a client certificate
    up = OVPN.replace("<cert>\n" + CERT + "\n</cert>\n", "").replace("<key>\n" + KEY + "\n</key>\n", "") + "auth-user-pass\n"
    secret, summary, _ = P.parse("openvpn", config_text=up, username="glx", password="s3cret")
    assert summary["auth"] == "user/password" and summary["username"] == "glx" and "s3cret" not in json.dumps(summary)
    pl = P.payload("openvpn", secret, ["10.10.0.0/16"], [], 7, "hq")
    assert set(pl["files"]) == {"gl7.ovpn", "auth.txt"} and pl["files"]["auth.txt"] == "glx\ns3cret\n" and pl["iface"] == "gl7"
    assert "auth-user-pass auth.txt" in pl["files"]["gl7.ovpn"]


# ── IPsec ──────────────────────────────────────────────────────────────────
def test_ipsec_psk_and_cert():
    f = {"remote_gateway": "gw.bank.example", "auth": "psk", "psk": "correct horse battery", "local_id": "guardlynx@bank.example",
         "remote_id": "gw.bank.example"}
    secret, summary, routes = P.parse("ipsec", fields=f, routes=["10.10.0.0/16", "10.20.0.0/16"])
    assert routes == ["10.10.0.0/16", "10.20.0.0/16"] and summary["auth"] == "pre-shared key" and "horse" not in json.dumps(summary)
    conf, secrets = P.render_ipsec(secret, 3, routes)
    assert "conn gl3" in conf and "rightsubnet=10.10.0.0/16,10.20.0.0/16" in conf and "leftsourceip=%config" in conf and "keyexchange=ikev2" in conf
    assert secrets == 'guardlynx@bank.example gw.bank.example : PSK "correct horse battery"\n'
    pl = P.payload("ipsec", secret, routes, [], 3, "hq")
    assert set(pl["files"]) == {"gl3.conf", "gl3.secrets"}
    for patch, msg in (({"psk": "short"}, "at least 8"), ({"local_id": ""}, "Local ID is required"), ({"remote_gateway": "not a host!"}, "host name"),
                       ({"ike_proposal": "AES; rm -rf"}, "IKE proposal"), ({"auth": "cert"}, "Client certificate")):
        with pytest.raises(P.ConfigError, match=msg):
            P.parse("ipsec", fields={**f, **patch}, routes=["10.10.0.0/16"])
    with pytest.raises(P.ConfigError, match="at least one is needed"):
        P.parse("ipsec", fields=f, routes=[])
    c = {"remote_gateway": "203.0.113.9", "auth": "cert", "client_cert": CERT, "client_key": KEY, "ca_cert": CA, "virtual_ip": False, "local_ts": "10.200.0.0/24"}
    secret, summary, _ = P.parse("ipsec", fields=c, routes=["10.10.0.0/16"])
    conf, secrets = P.render_ipsec(secret, 4, ["10.10.0.0/16"])
    assert "leftcert=gl4.crt" in conf and "leftsubnet=10.200.0.0/24" in conf and "leftsourceip" not in conf and secrets == ": RSA gl4.key\n"
    pl = P.payload("ipsec", secret, ["10.10.0.0/16"], [], 4, "dc")
    assert set(pl["files"]) == {"gl4.conf", "gl4.secrets", "gl4.crt", "gl4.key", "gl4-ca.crt"}


# ── routes / dns ───────────────────────────────────────────────────────────
def test_routes_refuse_what_would_cut_the_server_off():
    assert P.validate_routes(["10.10.0.0/16", " 10.10.0.0/16", "192.168.1.5"], LOCAL) == ["10.10.0.0/16", "192.168.1.5/32"]
    for routes, msg in ((["0.0.0.0/0"], "default route"), (["127.0.0.0/8"], "loopback"), (["172.18.5.0/24"], "overlaps 172.18.0.0/16"),
                        (["10.0.0.0/8"], "overlaps 10.0.0.0/24"), (["10.10.0.0/33"], "not a network"), ([], "at least one route")):
        with pytest.raises(P.ConfigError, match=msg):
            P.validate_routes(routes, LOCAL)
    assert P.validate_routes([], LOCAL, allow_empty=True) == []
    assert P.routes_overlap(["10.10.0.0/16"], ["10.10.5.0/24"]) == ("10.10.0.0/16", "10.10.5.0/24")
    assert P.routes_overlap(["10.10.0.0/16"], ["10.11.0.0/16"]) is None
    assert P.validate_dns(["10.10.0.53", "10.10.0.53"]) == ["10.10.0.53"]
    with pytest.raises(P.ConfigError, match="not an IP"):
        P.validate_dns(["dns.bank"])
    nets = P.local_networks(["192.0.2.0/24"])
    assert any(str(n) == "192.0.2.0/24" for n in nets)


def test_fixes_and_encryption_round_trip(monkeypatch):
    assert "user name / password" in P.fix_for("AUTH_FAILED")
    assert "proposals" in P.fix_for("received NO_PROPOSAL_CHOSEN notify error")
    assert "sentinel-vpn container" in P.fix_for("sidecar unreachable at http://127.0.0.1:8470")
    assert P.fix_for(None) is None
    monkeypatch.setenv("CRED_ENC_KEY", "ftVNu_fBPZ7GuJ5-b3sLHxzUJJTAOOFWmzDORlBvtQ8=")
    from utils import crypto
    crypto._fernet = None
    secret, _, _ = P.parse("wireguard", config_text=WG)
    enc = crypto.encrypt(json.dumps(secret))
    assert K1 not in enc and json.loads(crypto.decrypt(enc)) == secret
