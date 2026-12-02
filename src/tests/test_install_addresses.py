"""v9.3 Installation page: server address candidates, MQTT certificate SAN checks, saved addresses, shell-labelled
commands per OS for the chosen address, and enrollment handing that address to the agent.

Pure parts always run; the API parts need the scratch database (WAF_IT_DB=1):

    cd src && set -a && . ../../install.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_install_addresses.py -q
"""
import asyncio
import datetime as dt
import ipaddress
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent_install import addresses as A     # noqa: E402
from agent_install import commands as C      # noqa: E402

DB = os.getenv("WAF_IT_DB") == "1"
FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                       "frontend", "src", "InstallationProcess", "__fixtures__", "commands.json")


def make_cert(dns=("siem.example.com", "*.corp.example.com"), ips=("203.0.113.10",), cn="siem.example.com"):
    """Self-signed certificate + key (PEM bytes) with the given SAN names."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    san = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
         .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=30)))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    cert = b.sign(key, hashes.SHA256())
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


# ── pure ─────────────────────────────────────────────────────────────────────
def test_split_host_and_classify():
    assert A.split_host("https://Siem.Example.com:8443/app?x=1") == "siem.example.com"
    assert A.split_host("[2001:db8::1]:8000") == "2001:db8::1"
    assert A.split_host("10.0.0.5:8000") == "10.0.0.5"
    assert A.split_host("siem") == "siem"
    for bad in ("bad host", "-x.example.com", "a..b", "", None, "x" * 300):
        assert A.split_host(bad) is None
    assert A.classify("10.1.2.3") == {"loopback": False, "private": True}
    assert A.classify("100.64.1.1")["private"] is True              # CGNAT
    assert A.classify("127.0.0.1") == {"loopback": True, "private": False}
    assert A.classify("203.0.113.10")["private"] is False and A.kind_of("203.0.113.10") == "ip"
    assert A.kind_of("siem.example.com") == "domain"


def test_parse_cert_names_and_matching():
    pem, _ = make_cert()
    names = A.parse_cert_names(pem)
    assert names["dns"] == ["siem.example.com", "*.corp.example.com"] and names["ips"] == ["203.0.113.10"]
    assert names["cn"] == "siem.example.com" and names["not_after"]
    assert A.cert_matches("siem.example.com", names) is True
    assert A.cert_matches("mqtt.corp.example.com", names) is True          # wildcard, one label
    assert A.cert_matches("a.b.corp.example.com", names) is False          # not two labels
    assert A.cert_matches("corp.example.com", names) is False
    assert A.cert_matches("203.0.113.10", names) is True
    assert A.cert_matches("10.0.0.5", names) is False
    assert A.cert_matches("x", None) is None
    # DER works too; CN-only certificates are matched on the CN
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    der = x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)
    assert A.parse_cert_names(der)["ips"] == ["203.0.113.10"]
    cn_only = A.parse_cert_names(make_cert(dns=(), ips=(), cn="broker.lan")[0])
    assert A.cert_names_list(cn_only) == ["broker.lan"] and A.cert_matches("broker.lan", cn_only) is True
    with pytest.raises(ValueError):
        A.parse_cert_names(b"not a cert")


class S:
    public_base_url = "https://siem.example.com"
    mqtt_public_host = "203.0.113.10"
    mqtt_host = "sentinelmqtt"
    mqtt_port = 1883
    mqtt_tls = False
    mqtt_tls_port = 8883
    mqtt_tls_cert_file = None
    advertised_mqtt_host = "203.0.113.10"
    advertised_mqtt_port = 1883


class Row:
    def __init__(self, id, value, label=None, is_default=False):
        self.id, self.value, self.label, self.is_default = id, value, label, is_default


def test_collect_finish_recommend_inside_docker():
    names = A.parse_cert_names(make_cert()[0])
    items = A.collect(S, browser_host="10.0.0.5:8000", saved=[Row(1, "siem.lan", "Office LAN")], cert_names=names,
                      interfaces=[("172.18.0.4", "eth0"), ("10.0.0.5", "ens3")], docker=True)
    assert set(items) == {"siem.lan", "siem.example.com", "203.0.113.10", "10.0.0.5", "172.18.0.4"}
    assert [s["source"] for s in items["203.0.113.10"]["sources"]] == ["mqtt_public_host", "certificate"]
    assert items["172.18.0.4"]["container"] is True                 # only an interface, inside docker
    assert items["10.0.0.5"]["container"] is False                  # the browser used it too
    dns = {"siem.lan": (False, [], "Name or service not known"), "siem.example.com": (True, ["203.0.113.10"], None)}
    lst = A.finish(items, cert={"found": True, "names": names}, dns=dns, mqtt_tls=True)
    by = {c["value"]: c for c in lst}
    assert by["siem.example.com"]["on_cert"] is True and by["siem.example.com"]["resolves"] is True
    assert by["siem.lan"]["on_cert"] is False and by["siem.lan"]["resolves"] is False
    assert any("Does not resolve" in w for w in by["siem.lan"]["warnings"])
    assert any("refuse the broker" in w for w in by["10.0.0.5"]["warnings"])
    assert any("Docker container address" in w for w in by["172.18.0.4"]["warnings"]) and not by["172.18.0.4"]["usable"]
    assert lst[-1]["value"] == "172.18.0.4"                          # container addresses last
    assert lst[0]["value"] == "siem.lan"                             # saved first
    assert A.recommend(lst) == "siem.lan"
    for c in lst:
        c["is_default"] = False
    assert A.recommend(lst) == "siem.lan"                            # still the best usable (saved rank)
    no_cert = A.finish(items, cert={"found": False}, dns={}, mqtt_tls=False)
    assert all(c["on_cert"] is None for c in no_cert)


def test_live_broker_certificate_and_file_fallback(tmp_path):
    """A real TLS handshake with a local listener reads the SAN; with nothing listening the file is used."""
    pem, key = make_cert(dns=("mqtt.example.org",), ips=())
    cf, kf = tmp_path / "server.crt", tmp_path / "server.key"
    cf.write_bytes(pem)
    kf.write_bytes(key)

    async def go():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cf), str(kf))

        async def handle(r, w):
            await asyncio.sleep(0.2)
            w.close()
        srv = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
        port = srv.sockets[0].getsockname()[1]

        class L(S):
            mqtt_host = "127.0.0.1"
            mqtt_tls_port = port
        live = await A.broker_cert(L)
        srv.close()
        await srv.wait_closed()

        class F(S):
            mqtt_host = "127.0.0.1"
            mqtt_tls_port = port                      # now closed
            mqtt_tls_cert_file = str(cf)
        from_file = await A.broker_cert(F)

        class N(F):
            mqtt_tls_cert_file = str(tmp_path / "missing.crt")
        none = await A.broker_cert(N)
        return live, from_file, none
    live, from_file, none = asyncio.run(go())
    assert live["found"] and live["source"].startswith("live TLS listener") and live["names"]["dns"] == ["mqtt.example.org"]
    assert from_file["found"] and from_file["source"] == f"file {cf}"
    if not os.path.isfile(A.default_cert_files()[0]):
        assert none["found"] is False and none["error"]


def test_resolve():
    ok, ips, err = asyncio.run(A.resolve("localhost"))
    assert ok is True and ips
    assert asyncio.run(A.resolve("10.0.0.1")) == (None, ["10.0.0.1"], None)
    bad, _, err = asyncio.run(A.resolve("no-such-host.invalid"))
    assert bad is False and err


# ── commands ─────────────────────────────────────────────────────────────────
def test_base_url_rules():
    f = C.base_url_for
    assert f(None, public_base_url=None, browser_origin="http://1.2.3.4:8000") == "http://1.2.3.4:8000"
    assert f("10.0.0.5", public_base_url=None, browser_origin="http://1.2.3.4:8000") == "http://10.0.0.5:8000"
    assert f("siem.example.com", public_base_url="https://siem.example.com/", browser_origin="x") == "https://siem.example.com"
    assert f("10.0.0.9", public_base_url="https://siem.example.com", browser_origin="x") == "https://10.0.0.9"
    assert f("2001:db8::1", public_base_url=None, browser_origin="http://h:8000") == "http://[2001:db8::1]:8000"
    assert f("https://other:9443", public_base_url=None, browser_origin="x") == "https://other:9443"
    with pytest.raises(ValueError):
        f("bad host", public_base_url=None, browser_origin="x")
    assert C.url_warnings("https://10.0.0.9", "10.0.0.9") and not C.url_warnings("http://10.0.0.9:8000", "10.0.0.9")


def _bash_n(script):
    r = subprocess.run(["bash", "-n", "-c", script], capture_output=True, text=True)
    return r.returncode == 0, r.stderr


def _all_cards(base="http://10.0.0.5:8000"):
    return (C.install_cards(base, "pc-01", "Tok_en-123", "Finance") + C.vpn_install_cards(base, "pc-01", "Tok", "", "wireguard")
            + C.uninstall_cards(base) + C.upgrade_cards(base))


def test_every_command_is_ascii_balanced_and_labelled():
    cards = _all_cards()
    assert {c["shell"] for c in cards} == {"powershell", "cmd", "bash"}
    for c in cards:
        assert C.check(c) == [], c["id"]
        assert c["label"] == C.LABELS[c["shell"]] and c["what"]
        assert c["os"] == ("linux" if c["shell"] == "bash" else "windows")
        if c["shell"] == "bash":
            ok, err = _bash_n(c["command"])
            assert ok, (c["id"], err)
            m = re.match(r"^sudo bash -c '(.*)'( -- \"\$@\")?$", c["command"], re.S)
            if m:                                           # the script inside sudo bash -c '...'
                ok, err = _bash_n(m.group(1))
                assert ok, (c["id"], "inner", err)
        if c["shell"] == "cmd":
            inner = re.match(r'^powershell -NoProfile -ExecutionPolicy Bypass -Command "(.*)"$', c["command"]).group(1)
            assert '"' not in inner and "%" not in inner
    ins = {c["id"]: c["command"] for c in cards}
    assert "--server-url http://10.0.0.5:8000 --agent-name pc-01 --token Tok_en-123 --group-name Finance" in ins["install-linux-bash"]
    assert ins["install-windows-cmd"].endswith('windows_install.ps1 | iex"')
    assert "if(-not $U){$U='http://10.0.0.5:8000'}" in ins["uninstall-windows-powershell"]
    assert '[ -z "$U" ] && U="http://10.0.0.5:8000";' in ins["uninstall-linux-bash"]


def test_checker_catches_mistakes():
    assert not C.balanced("$env:A='x; irm y | iex", "powershell")
    assert not C.balanced("if(1){ 'a' ", "powershell")
    assert C.balanced("$a='it''s'; Write-Host \"$($a)\"", "powershell")
    assert not C.balanced("echo 'x", "bash")
    assert C.check({"shell": "powershell", "command": "Write-Host —"}) == ["non-ASCII character"]
    with pytest.raises(ValueError):
        C.cmd_wrap('Write-Host "x"')
    with pytest.raises(ValueError):
        C.install_cards("http://h", "pc 01", "t", "")
    with pytest.raises(ValueError):
        C.install_cards("http://h", "pc", "t", "a&b")


def test_frontend_fixture_is_current():
    """frontend/src/InstallationProcess/__fixtures__/commands.json (read by the Jest ASCII / balance test) must be
    what this generator produces. UPDATE_FIXTURES=1 rewrites it."""
    data = {"cards": _all_cards("https://siem.example.com"), "mac_note": C.MAC_NOTE, "labels": C.LABELS}
    text = json.dumps(data, indent=1, sort_keys=True) + "\n"
    if os.getenv("UPDATE_FIXTURES") == "1":
        os.makedirs(os.path.dirname(FIXTURE), exist_ok=True)
        with open(FIXTURE, "w", encoding="utf-8") as fh:
            fh.write(text)
    with open(FIXTURE, encoding="utf-8") as fh:
        assert fh.read() == text, "run: UPDATE_FIXTURES=1 python -m pytest tests/test_install_addresses.py -k fixture"


# ── API (database) ────────────────────────────────────────────────────────────
def _tok(role="super_admin", email="install-test@example.com"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": email, "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_addresses_api_saved_list_and_install_flow(monkeypatch, tmp_path):
    import httpx
    from core.settings import settings
    pem, _ = make_cert(dns=("siem.example.com",), ips=("203.0.113.10",))
    cf = tmp_path / "server.crt"
    cf.write_bytes(pem)
    monkeypatch.setattr(settings, "public_base_url", "https://siem.example.com")
    monkeypatch.setattr(settings, "mqtt_public_host", "203.0.113.10")
    monkeypatch.setattr(settings, "mqtt_tls_cert_file", str(cf))
    monkeypatch.setattr(settings, "mqtt_tls_port", 1)               # nothing listens: the file is used
    from utils import mqtt_dynsec

    async def fake_provision(name, password=None):
        return {"mqtt_user": f"agent-{name}", "mqtt_pass": "broker-pw"}
    monkeypatch.setattr(mqtt_dynsec, "provision_agent", fake_provision)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from models.install_address_model import InstallAddresses
        from models.agent_enrollment_model import AgentEnrollments
        from models.agent_model import Agents
        from models.audit_log_model import AuditLogs
        await create_db_and_tables()
        async with get_async_session() as db:
            await db.execute(delete(InstallAddresses))
            await db.execute(delete(AgentEnrollments).where(AgentEnrollments.agent_name.like("it-inst-%")))
            await db.execute(delete(Agents).where(Agents.agent_name.like("it-inst-%")))
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://10.0.0.5:8000/api/v1")
        try:
            assert (await c.get("/agents/install/addresses", headers=_tok("analyst"))).status_code == 403
            r = await c.post("/agents/install/addresses", json={"value": "bad host"}, headers=_tok())
            assert r.status_code == 422
            r = await c.post("/agents/install/addresses", json={"value": "https://Siem.LAN:8443/", "label": "Office LAN",
                                                                "is_default": True}, headers=_tok())
            assert r.status_code == 201 and r.json()["data"]["value"] == "siem.lan"
            lan_id = r.json()["data"]["id"]
            r = await c.post("/agents/install/addresses", json={"value": "10.0.0.5", "is_default": True}, headers=_tok())
            ip_id = r.json()["data"]["id"]
            r = await c.post("/agents/install/addresses", json={"value": "10.0.0.5", "label": "LAN IP"}, headers=_tok())
            assert r.status_code == 201 and r.json()["message"] == "Address updated"
            r = await c.get("/agents/install/addresses", headers=_tok())
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            by = {i["value"]: i for i in d["items"]}
            assert by["10.0.0.5"]["is_default"] and not by["siem.lan"]["is_default"]       # only one default
            assert by["10.0.0.5"]["label"] == "LAN IP"
            assert {s["source"] for s in by["10.0.0.5"]["sources"]} >= {"saved", "browser"}
            assert by["siem.example.com"]["on_cert"] is True and by["10.0.0.5"]["on_cert"] is False
            assert by["203.0.113.10"]["on_cert"] is True
            assert d["certificate"]["found"] and d["certificate"]["source"] == f"file {cf}"
            assert d["recommended"] == "10.0.0.5"
            r = await c.post(f"/agents/install/addresses/{lan_id}/default", headers=_tok())
            assert r.status_code == 200
            r = await c.delete(f"/agents/install/addresses/{ip_id}", headers=_tok())
            assert r.status_code == 200
            assert (await c.delete(f"/agents/install/addresses/{ip_id}", headers=_tok())).status_code == 404
            d = (await c.get("/agents/install/addresses", headers=_tok())).json()["data"]
            assert d["recommended"] == "siem.lan"

            # install command for the chosen address → enrollment hands it out as the MQTT host
            r = await c.get("/agent-installation-command", params={"os": "mac", "agent_name": "it-inst-1"}, headers=_tok())
            assert r.status_code == 422 and "macOS" in r.text
            r = await c.get("/agent-installation-command", params={"os": "linux", "agent_name": "it-inst-1",
                                                                    "group_name": "a b"}, headers=_tok())
            assert r.status_code == 422
            r = await c.get("/agent-installation-command", params={"os": "linux", "agent_name": "it-inst-1",
                                                                    "group_name": "Finance", "server": "10.0.0.7"},
                            headers=_tok())
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["server_url"] == "https://10.0.0.7" and d["mqtt_host"] == "10.0.0.7"
            assert d["warnings"] and "HTTPS on an IP" in d["warnings"][0]
            assert [x["id"] for x in d["commands"]] == ["install-windows-powershell", "install-windows-cmd", "install-linux-bash"]
            assert d["installation_command"] == d["commands"][2]["command"]
            for card in d["commands"]:
                assert C.check(card) == []
            token = re.search(r"--token (\S+)", d["installation_command"]).group(1)
            assert f"$env:ENROLL_TOKEN='{token}'" in d["commands"][0]["command"]       # one token for every shell
            r = await c.post("/agent-enroll", json={"token": token, "agent_name": "it-inst-1"})
            assert r.status_code == 200, r.text
            assert r.json()["data"]["mqtt_host"] == "10.0.0.7"
            # without a chosen address: PUBLIC_BASE_URL and MQTT_PUBLIC_HOST, as before
            r = await c.get("/agent-installation-command", params={"os": "windows", "agent_name": "it-inst-2"}, headers=_tok())
            d = r.json()["data"]
            assert d["server_url"] == "https://siem.example.com" and d["mqtt_host"] == "203.0.113.10"
            assert d["installation_command"].startswith("$env:SERVER_URL='https://siem.example.com'")
            token = re.search(r"ENROLL_TOKEN='([^']+)'", d["installation_command"]).group(1)
            r = await c.post("/agent-enroll", json={"token": token, "agent_name": "it-inst-2"})
            assert r.json()["data"]["mqtt_host"] == "203.0.113.10"

            r = await c.get("/agents/install/manual-commands", params={"server": "siem.example.com"}, headers=_tok())
            assert r.status_code == 200
            d = r.json()["data"]
            assert d["server_url"] == "https://siem.example.com" and "macOS" in d["mac_note"]
            assert {x["id"] for x in d["uninstall"]} == {"uninstall-windows-powershell", "uninstall-linux-bash"}
            assert len(d["upgrade"]) == 3 and all(C.check(x) == [] for x in d["upgrade"] + d["uninstall"])
            assert (await c.get("/agents/install/manual-commands", params={"server": "x y"}, headers=_tok())).status_code == 422

            async with get_async_session() as db:
                acts = [a.action for a in (await db.execute(select(AuditLogs).where(
                    AuditLogs.action.like("agent.install_address.%")))).scalars().all()]
                assert {"agent.install_address.save", "agent.install_address.default", "agent.install_address.delete"} <= set(acts)
                row = (await db.execute(select(AgentEnrollments).where(AgentEnrollments.agent_name == "it-inst-1"))).scalars().first()
                assert row.mqtt_host == "10.0.0.7"
                await db.execute(delete(InstallAddresses))
                await db.execute(delete(AgentEnrollments).where(AgentEnrollments.agent_name.like("it-inst-%")))
                await db.execute(delete(Agents).where(Agents.agent_name.like("it-inst-%")))
                await db.commit()
        finally:
            await c.aclose()
    asyncio.run(go())
