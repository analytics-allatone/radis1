"""Remote-access VPN server key material and profile rendering (v9.1.x), no database:

    cd src && python -m pytest tests/test_vpn_pki.py -q

* CA / server / client certificates: chain verifies, EKUs, serials, expiry; CRL lists revoked serials
* tls-crypt key in the `openvpn --genkey` format; WireGuard key pairs (public derived from private)
* subnet / port / route / endpoint validation with the exact messages; address allocation
* rendered server.conf / client .ovpn / wg-quick files contain the documented directives and the inline blocks;
  the ccd entry; profile file names
"""
import base64
import datetime as dt
import ipaddress
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vpn import pki  # noqa: E402


@pytest.fixture(scope="module")
def ca():
    return pki.new_ca()


def test_ca_server_client_chain_and_crl(ca):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID
    ca_key, ca_cert = ca
    cac = pki.load_cert(ca_cert)
    assert cac.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True
    skey, scert = pki.issue_cert(ca_key, ca_cert, "guardlynx-server", serial=2, server=True)
    ckey, ccert = pki.issue_cert(ca_key, ca_cert, "laptop-3", serial=3)
    for pem, eku, serial in ((scert, ExtendedKeyUsageOID.SERVER_AUTH, 2), (ccert, ExtendedKeyUsageOID.CLIENT_AUTH, 3)):
        c = pki.load_cert(pem)
        assert c.issuer == cac.subject and c.serial_number == serial
        assert eku in c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        cac.public_key().verify(c.signature, c.tbs_certificate_bytes, ec.ECDSA(c.signature_hash_algorithm))   # signed by the CA
    assert pki.cert_not_after(ccert) > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1800)
    assert len(pki.cert_fingerprint(ca_cert)) == 64
    with pytest.raises(pki.PkiError, match="letters, digits"):
        pki.issue_cert(ca_key, ca_cert, "bad name!", serial=4)
    crl = pki.build_crl(ca_key, ca_cert, [(3, dt.datetime.now(dt.timezone.utc)), (7, None)])
    assert crl.startswith("-----BEGIN X509 CRL-----") and sorted(pki.crl_serials(crl)) == [3, 7]
    assert pki.crl_serials(pki.build_crl(ca_key, ca_cert, [])) == []
    assert "PRIVATE KEY" in skey and "PRIVATE KEY" not in scert


def test_tls_crypt_and_wireguard_keys():
    k = pki.tls_crypt_key()
    lines = k.strip().splitlines()
    assert lines[3] == "-----BEGIN OpenVPN Static key V1-----" and lines[-1] == "-----END OpenVPN Static key V1-----"
    body = lines[4:-1]
    assert len(body) == 16 and all(len(ln) == 32 and set(ln) <= set("0123456789abcdef") for ln in body)
    assert pki.tls_crypt_key() != k
    priv, pub = pki.wg_keypair()
    assert len(base64.b64decode(priv)) == 32 and len(base64.b64decode(pub)) == 32
    assert pki.wg_pubkey(priv) == pub and pki.key_fingerprint(pub) and len(base64.b64decode(pki.wg_psk())) == 32


def test_validation_messages():
    n = pki.validate_subnet("10.88.0.0/24")
    assert pki.server_address(n) == "10.88.0.1"
    for bad, msg in (("10.88.0.5/24", "CIDR"), ("8.8.8.0/24", "private"), ("10.0.0.0/8", "between /16"), ("10.0.0.0/30", "between /16"),
                     ("fd00::/64", "IPv4")):
        with pytest.raises(pki.PkiError, match=msg):
            pki.validate_subnet(bad)
    assert pki.validate_port("1194") == 1194
    for bad, msg in ((8000, "used by RADIS"), (0, "between 1"), ("x", "number")):
        with pytest.raises(pki.PkiError, match=msg):
            pki.validate_port(bad)
    assert pki.validate_push_routes(["172.18.0.0/16", " 10.10.0.0/16 ", "10.10.0.0/16", ""], n) == ["172.18.0.0/16", "10.10.0.0/16"]
    for bad, msg in ((["0.0.0.0/0"], "default route"), (["10.88.0.0/16"], "overlaps the VPN subnet"), (["lan"], "CIDR")):
        with pytest.raises(pki.PkiError, match=msg):
            pki.validate_push_routes(bad, n)
    assert pki.validate_dns(["10.10.0.53", ""]) == ["10.10.0.53"]
    with pytest.raises(pki.PkiError, match="not an IP"):
        pki.validate_dns(["ns.bank"])
    assert pki.validate_endpoint(" vpn.bank.example ") == "vpn.bank.example" and pki.validate_endpoint("203.0.113.9") == "203.0.113.9"
    for bad in ("", "vpn.bank:1194", "a b"):
        with pytest.raises(pki.PkiError):
            pki.validate_endpoint(bad)
    assert pki.next_address(n, []) == "10.88.0.2"
    assert pki.next_address(n, ["10.88.0.2", "10.88.0.3/32", "10.88.0.5"]) == "10.88.0.4"
    small = pki.validate_subnet("10.88.0.0/29")
    with pytest.raises(pki.PkiError, match="no free address"):
        pki.next_address(small, [str(h) for h in small.hosts()])
    assert pki.slug("Branch Office #2 (Pune)") == "Branch-Office-2-Pune" and pki.slug("///") == "profile"
    assert pki.profile_filename("openvpn", "HQ laptop") == "guardlynx-HQ-laptop.ovpn" and pki.profile_filename("wireguard", "x") == "guardlynx-x.conf"


def test_render_openvpn(ca):
    ca_key, ca_cert = ca
    skey, scert = pki.issue_cert(ca_key, ca_cert, "guardlynx-server", serial=2, server=True)
    ckey, ccert = pki.issue_cert(ca_key, ca_cert, "laptop-3", serial=3)
    tc = pki.tls_crypt_key()
    cfg = {"port": 1194, "subnet": "10.88.0.0/24", "push_routes": ["172.18.0.0/16", "10.10.0.0/16"], "dns": ["10.88.0.1"], "iface": "glsrv"}
    srv = pki.render_server_ovpn({"ca_cert": ca_cert, "server_cert": scert, "server_key": skey, "tls_crypt": tc}, cfg)
    for d in ("mode server", "tls-server", "topology subnet", "port 1194", "proto udp", "server 10.88.0.0 255.255.255.0", "client-config-dir ccd",
              "crl-verify crl.pem", "dh none", "ecdh-curve prime256v1", "data-ciphers AES-256-GCM:AES-128-GCM", "remote-cert-tls client",
              "tls-version-min 1.2", 'push "route 172.18.0.0 255.255.0.0"', 'push "route 10.10.0.0 255.255.0.0"', 'push "dhcp-option DNS 10.88.0.1"',
              "status status.log 5", "status-version 2", "management mgmt.sock unix", "keepalive 10 60", "<ca>", "</ca>", "<cert>", "<key>", "<tls-crypt>"):
        assert d in srv, d
    assert skey.strip() in srv and ckey not in srv and "\ndev " not in srv   # the sidecar passes --dev glsrv on the command line
    cli = pki.render_client_ovpn({"ca_cert": ca_cert, "tls_crypt": tc}, {"cert": ccert, "key": ckey, "name": "laptop-3"}, {"endpoint": "vpn.bank.example", "port": 1194})
    for d in ("client", "dev tun", "proto udp", "remote vpn.bank.example 1194", "remote-cert-tls server", "resolv-retry infinite", "nobind",
              "data-ciphers AES-256-GCM:AES-128-GCM", "auth SHA256", "<ca>", "<cert>", "<key>", "<tls-crypt>"):
        assert d in cli, d
    assert ckey.strip() in cli and ccert.strip() in cli and skey not in cli and ca_key not in cli
    assert pki.render_ccd("10.88.0.7", "10.88.0.0/24") == "ifconfig-push 10.88.0.7 255.255.255.0\n"


def test_render_wireguard():
    spriv, spub = pki.wg_keypair()
    cpriv, cpub = pki.wg_keypair()
    psk = pki.wg_psk()
    cfg = {"port": 51820, "subnet": "10.89.0.0/24", "push_routes": ["172.18.0.0/16"], "dns": ["10.89.0.1"], "endpoint": "203.0.113.9"}
    srv = pki.render_wg_server_conf({"wg_private": spriv}, cfg, [{"name": "phone", "public_key": cpub, "preshared_key": psk, "assigned_ip": "10.89.0.2"}])
    assert "[Interface]\nPrivateKey = " + spriv in srv and "Address = 10.89.0.1/24" in srv and "ListenPort = 51820" in srv
    assert "# phone\n[Peer]\nPublicKey = " + cpub in srv and "PresharedKey = " + psk in srv and "AllowedIPs = 10.89.0.2/32" in srv
    assert "PostUp" not in srv and cpriv not in srv
    cli = pki.render_wg_client_conf({"wg_public": spub}, {"private_key": cpriv, "preshared_key": psk, "assigned_ip": "10.89.0.2"}, cfg)
    assert cli.startswith("[Interface]\nPrivateKey = " + cpriv) and "Address = 10.89.0.2/24" in cli and "DNS = 10.89.0.1" in cli
    assert "PublicKey = " + spub in cli and "Endpoint = 203.0.113.9:51820" in cli and "AllowedIPs = 10.89.0.0/24, 172.18.0.0/16" in cli
    assert "PersistentKeepalive = 25" in cli and spriv not in cli
    assert ipaddress.ip_network("10.89.0.0/24")   # sanity for the reader: the client route is the subnet, not 0.0.0.0/0
    assert "0.0.0.0/0" not in cli
