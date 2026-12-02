"""v9.26.0 - encrypted agent connections: what enrolment hands out, the console's switch, and agent-tls.sh.

    cd src && python -m pytest tests/test_agent_tls9260.py -q

agent-tls.sh runs for real in a temporary RADIS folder with openssl; `docker` is a recording stand-in, so no
container is touched.
"""
import asyncio
import os
import shutil
import stat
import subprocess
import sys
import types

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(SRC)
sys.path.insert(0, SRC)

from core.settings import settings  # noqa: E402
from agents import transport as T  # noqa: E402

PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"


@pytest.fixture
def ca(tmp_path, monkeypatch):
    f = tmp_path / "ca.crt"
    f.write_text(PEM)
    monkeypatch.setattr(T, "_ca_candidates", lambda: [str(f)])
    return f


def _set(monkeypatch, **kw):
    for k, v in kw.items():
        monkeypatch.setattr(settings, k, v, raising=False)


# ── what a new agent is told ─────────────────────────────────────────────────
def test_off_by_default(monkeypatch, ca):
    _set(monkeypatch, agent_mqtt_tls=False, mqtt_tls=False, mqtt_public_port=None, mqtt_port=1883)
    assert T.advertised() == {"tls": False, "port": 1883, "ca": None, "plain_port": 1883, "problem": None}


def test_on_hands_out_tls_port_and_ca(monkeypatch, ca):
    _set(monkeypatch, agent_mqtt_tls=True, mqtt_tls=False, mqtt_tls_port=8883, mqtt_public_port=None, mqtt_port=1883)
    a = T.advertised()
    assert (a["tls"], a["port"], a["plain_port"], a["problem"]) == (True, 8883, 1883, None)
    assert a["ca"].startswith("-----BEGIN CERTIFICATE-----")


def test_on_without_ca_never_hands_out_tls(monkeypatch):
    monkeypatch.setattr(T, "_ca_candidates", lambda: ["/nonexistent/ca.crt"])
    _set(monkeypatch, agent_mqtt_tls=True, mqtt_tls=False, mqtt_public_port=None, mqtt_port=1883)
    a = T.advertised()
    assert a["tls"] is False and a["port"] == 1883 and a["ca"] is None
    assert "agent-tls.sh enable" in a["problem"]


def test_a_private_key_is_never_handed_out(tmp_path, monkeypatch):
    f = tmp_path / "ca.crt"
    f.write_text(PEM + "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n")
    monkeypatch.setattr(T, "_ca_candidates", lambda: [str(f)])
    assert T.ca_pem() is None


def test_manual_setup_from_before_9_26_keeps_working(monkeypatch, ca):
    _set(monkeypatch, agent_mqtt_tls=False, mqtt_tls=True, mqtt_public_port=8883, mqtt_port=8883)
    a = T.advertised()
    assert (a["tls"], a["port"]) == (True, 8883)


def test_enrolment_response_carries_the_ca():
    from api.v1.agent_enroll_api import EnrollResponse
    r = EnrollResponse(agent_name="a", mqtt_host="h", mqtt_port=8883, mqtt_tls=True, mqtt_user="a", mqtt_pass="p", events_topic="e",
                       command_topic="c", response_topic="r", mqtt_ca=PEM, mqtt_plain_port=1883)
    assert r.mqtt_ca == PEM and r.mqtt_plain_port == 1883
    old = EnrollResponse(agent_name="a", mqtt_host="h", mqtt_port=1883, mqtt_tls=False, mqtt_user="a", mqtt_pass="p", events_topic="e",
                         command_topic="c", response_topic="r")
    assert old.mqtt_ca is None


# ── versions and counts ──────────────────────────────────────────────────────
def test_versions():
    assert T.version_tuple("9.26.0") == (9, 26, 0)
    assert T.version_tuple("v9.26") == (9, 26, 0)
    assert T.version_tuple("9.26.1-rc1") == (9, 26, 1)
    assert T.version_tuple(None) == (0, 0, 0)
    assert T.can_switch("9.26.0") and T.can_switch("10.0.0") and T.can_switch("9.27.3")
    assert not T.can_switch("9.25.2") and not T.can_switch(None) and not T.can_switch("")


def _agent(name, version="9.26.0", transport=None, active=True, status="active"):
    return types.SimpleNamespace(agent_name=name, host_name=name, os="Linux", agent_version=version, is_active=active, status=status,
                                 mqtt_transport=transport, last_seen_at=None)


def test_counts():
    rows = [T._row(a) for a in (_agent("a", transport="tls"), _agent("b", transport="plain"), _agent("c", version="9.25.2"),
                                _agent("d", transport="plain", active=False, status="disconnected"), _agent("e", transport="weird"))]
    c = T.count(rows)
    assert c == {"total": 5, "encrypted": 1, "plain": 2, "unknown": 2, "online_not_encrypted": 3, "need_update": 1}
    assert rows[4]["transport"] is None and rows[3]["online"] is False


# ── the switch ───────────────────────────────────────────────────────────────
class _Db:
    def __init__(self):
        self.commits = 0

    async def commit(self):
        self.commits += 1


def _switch(monkeypatch, rows, replies, **kw):
    sent = []

    async def agents(db, principal=None):
        return rows

    async def request(name, command, args=None, timeout=None):
        sent.append((name, command, args))
        r = replies.get(name)
        if isinstance(r, Exception):
            raise r
        return r

    monkeypatch.setattr(T, "_agents", agents)
    import utils.mqtt_utils as MU
    monkeypatch.setattr(MU, "mqtt_request", request)
    db = _Db()
    return asyncio.run(T.switch(db, **kw)), sent, db


def test_switch_needs_encryption_set_up(monkeypatch, ca):
    _set(monkeypatch, agent_mqtt_tls=False, mqtt_tls=False, mqtt_public_port=None, mqtt_port=1883)
    with pytest.raises(ValueError, match="agent-tls.sh enable"):
        asyncio.run(T.switch(_Db()))


def test_switch_sends_port_and_ca_and_records_each_agent(monkeypatch, ca):
    _set(monkeypatch, agent_mqtt_tls=True, mqtt_tls=False, mqtt_tls_port=8883, mqtt_public_port=None, mqtt_port=1883)
    rows = [_agent("ok-1", transport="plain"), _agent("refuses", transport="plain"), _agent("silent", transport="plain"),
            _agent("old", version="9.25.2", transport=None), _agent("done", transport="tls"), _agent("broken", transport="plain")]
    replies = {"ok-1": {"result": {"success": True, "changed": True}},
               "refuses": {"result": {"success": False, "error": "trial connection to 10.0.0.9:8883 failed - nothing was changed."}},
               "silent": None, "broken": RuntimeError("MQTT error")}
    res, sent, db = _switch(monkeypatch, rows, replies)
    by = {r["agent_name"]: r for r in res["results"]}
    assert set(by) == {"ok-1", "refuses", "silent", "old", "broken"}          # "done" is encrypted already: not asked
    assert by["ok-1"] == {"agent_name": "ok-1", "ok": True, "changed": True, "error": None}
    assert "nothing was changed" in by["refuses"]["error"]
    assert "no answer" in by["silent"]["error"]
    assert "update it to 9.26.0 first" in by["old"]["error"]
    assert "could not be sent" in by["broken"]["error"]
    assert (res["sent"], res["ok"], res["failed"], res["transport"]) == (5, 1, 4, "tls")
    assert "old" not in [s[0] for s in sent]                                    # an old agent is never sent the command
    name, command, args = [s for s in sent if s[0] == "ok-1"][0]
    assert command == "transport_set" and args["tls"] is True and args["port"] == 8883 and "BEGIN CERTIFICATE" in args["ca_pem"]
    assert rows[0].mqtt_transport == "tls" and rows[1].mqtt_transport == "plain" and db.commits == 1


def test_switch_back_and_named_agents(monkeypatch, ca):
    _set(monkeypatch, agent_mqtt_tls=True, mqtt_tls=False, mqtt_tls_port=8883, mqtt_public_port=None, mqtt_port=1883)
    rows = [_agent("a", transport="tls"), _agent("b", transport="tls")]
    res, sent, db = _switch(monkeypatch, rows, {"a": {"result": {"success": True, "changed": True}}}, names=["a"], tls=False)
    assert [s[0] for s in sent] == ["a"] and sent[0][2] == {"tls": False, "port": 1883}
    assert rows[0].mqtt_transport == "plain" and rows[1].mqtt_transport == "tls" and res["transport"] == "plain"


def test_status_ping_stores_the_connection():
    src = open(os.path.join(SRC, "bots", "agent_activity_status.py"), encoding="utf-8").read()
    assert 'result.get("transport") in ("tls", "plain")' in src
    from models.agent_model import Agents
    assert "mqtt_transport" in Agents.__table__.columns


def test_shipped_broker_and_compose():
    conf = open(os.path.join(SRC, "infra", "mosquitto", "mosquitto.conf"), encoding="utf-8").read()
    assert "\ninclude_dir /mosquitto/certs\n" in conf and "allow_anonymous false" in conf
    assert "\nlistener 8883" not in conf                                       # off until agent-tls.sh writes it
    compose = open(os.path.join(ROOT, "docker-compose.yml"), encoding="utf-8").read()
    assert '"${MQTT_PLAIN_BIND:-0.0.0.0}:1883:1883"' in compose and '"8883:8883"' in compose


def test_installers_write_the_ca():
    sh = open(os.path.join(SRC, "scripts", "setup.sh"), encoding="utf-8").read()
    assert 'json_field "$resp" mqtt_ca' in sh and "MQTT_CA_FILE=${MQTT_CA_FILE}" in sh and "radis-ca.crt" in sh
    ps = open(os.path.join(SRC, "scripts", "windows_install.ps1"), encoding="utf-8").read()
    assert "$E.mqtt_ca" in ps and "MQTT_CA_FILE=$MqttCaFile" in ps and '"MQTT_CA_FILE=$MqttCaFile"' in ps
    assert subprocess.run(["bash", "-n", os.path.join(SRC, "scripts", "setup.sh")]).returncode == 0


# ── agent-tls.sh, for real ───────────────────────────────────────────────────
DOCKER = """#!/bin/bash
echo "$*" >> "$TLS_TEST_LOG"
case "$1 $2" in
  "run --rm") exit 1;;
  "exec sentinel") cat "$TLS_TEST_DIR/fleet.txt" 2>/dev/null; exit $(cat "$TLS_TEST_DIR/fleet.rc" 2>/dev/null || echo 1);;
esac
exit 0
"""
# a stand-in for `openssl s_client` so the listener check passes without a broker; everything else is the real openssl
OPENSSL = """#!/bin/bash
if [ "$1" = s_client ]; then echo "Verify return code: 0 (ok)"; exit 0; fi
exec "$REAL_OPENSSL" "$@"
"""


@pytest.fixture
def radis(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl is not installed")
    d = tmp_path / "radis"
    (d / "src" / "infra" / "certs").mkdir(parents=True)
    shutil.copy(os.path.join(ROOT, "agent-tls.sh"), d / "agent-tls.sh")
    (d / "docker-compose.yml").write_text("services: {}\n")
    (d / ".env").write_text("PUBLIC_BASE_URL=https://radis.example.com:8443\nMQTT_PUBLIC_HOST=\n")
    b = tmp_path / "bin"
    b.mkdir()
    for name, body in (("docker", DOCKER), ("openssl", OPENSSL)):
        (b / name).write_text(body)
        (b / name).chmod(0o755)
    env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "TLS_TEST_LOG": str(tmp_path / "docker.log"), "TLS_TEST_DIR": str(tmp_path),
           "REAL_OPENSSL": shutil.which("openssl")}

    def run(*args):
        return subprocess.run(["bash", str(d / "agent-tls.sh"), *args], env=env, capture_output=True, text=True, timeout=120)
    return types.SimpleNamespace(dir=d, certs=d / "src" / "infra" / "certs", run=run, tmp=tmp_path, log=tmp_path / "docker.log")


def _san(path):
    out = subprocess.run(["openssl", "x509", "-in", str(path), "-noout", "-ext", "subjectAltName"], capture_output=True, text=True).stdout
    return {p.strip().replace("IP Address:", "").replace("DNS:", "") for p in out.split("\n", 1)[-1].split(",") if p.strip()}


def test_enable_needs_an_outside_address(radis):
    (radis.dir / ".env").write_text("PUBLIC_BASE_URL=\n")
    r = radis.run("enable")
    assert r.returncode != 0 and "give the address agents use" in r.stderr
    assert not (radis.certs / "ca.crt").exists() and "AGENT_MQTT_TLS" not in (radis.dir / ".env").read_text()


def test_enable_rejects_a_bad_address(radis):
    r = radis.run("enable", "bad name;rm -rf")
    assert r.returncode != 0 and "is not a host name" in r.stderr
    assert not (radis.certs / "ca.crt").exists()


def test_enable_creates_ca_certificate_listener_and_setting(radis):
    r = radis.run("enable", "10.20.30.40", "broker.example.com")
    assert r.returncode == 0, r.stdout + r.stderr
    assert _san(radis.certs / "server.crt") == {"10.20.30.40", "broker.example.com", "radis.example.com", "sentinelmqtt", "localhost", "127.0.0.1"}
    assert subprocess.run(["openssl", "verify", "-CAfile", str(radis.certs / "ca.crt"), str(radis.certs / "server.crt")], capture_output=True).returncode == 0
    assert stat.S_IMODE(os.stat(radis.certs / "ca.key").st_mode) == 0o600
    assert stat.S_IMODE(os.stat(radis.certs / "server.key").st_mode) in (0o600, 0o644)   # 644 only when the key could not be handed to uid 1883
    conf = (radis.certs / "tls-listener.conf").read_text()
    assert "listener 8883" in conf and "keyfile  /mosquitto/certs/server.key" in conf
    assert "AGENT_MQTT_TLS=true" in (radis.dir / ".env").read_text()
    assert "PUBLIC_BASE_URL=https://radis.example.com:8443" in (radis.dir / ".env").read_text()   # nothing else touched
    log = radis.log.read_text()
    assert "compose restart sentinelmqtt" in log and "compose up -d sentinel-api" in log
    assert "OPEN IN THE FIREWALL: TCP 8883" in r.stdout
    ca_before = (radis.certs / "ca.crt").read_bytes()
    # a second run adds an address and keeps the CA: agents that already trust it keep working
    r = radis.run("enable", "10.20.30.41")
    assert r.returncode == 0, r.stdout + r.stderr
    assert (radis.certs / "ca.crt").read_bytes() == ca_before
    assert {"10.20.30.40", "10.20.30.41", "broker.example.com"} <= _san(radis.certs / "server.crt")
    # renew: same names, same CA, a new certificate
    crt = (radis.certs / "server.crt").read_bytes()
    r = radis.run("renew")
    assert r.returncode == 0, r.stdout + r.stderr
    assert (radis.certs / "server.crt").read_bytes() != crt and (radis.certs / "ca.crt").read_bytes() == ca_before
    assert {"10.20.30.40", "10.20.30.41", "broker.example.com", "sentinelmqtt"} <= _san(radis.certs / "server.crt")


def test_ca_without_its_key_is_refused(radis):
    assert radis.run("enable", "10.20.30.40").returncode == 0
    os.remove(radis.certs / "ca.key")
    r = radis.run("enable", "10.20.30.41")
    assert r.returncode != 0 and "ca.key is missing" in r.stderr


def test_close_plain_refuses_while_agents_are_not_encrypted(radis):
    r = radis.run("close-plain")
    assert r.returncode != 0 and "encrypted listener is off" in r.stderr           # never before enable
    assert radis.run("enable", "10.20.30.40").returncode == 0
    (radis.tmp / "fleet.txt").write_text("online_not_encrypted=1\n  online without encryption: web-01\n")
    (radis.tmp / "fleet.rc").write_text("3")
    r = radis.run("close-plain")
    assert r.returncode != 0 and "web-01" in r.stdout and "would lose their connection" in r.stderr
    assert "MQTT_PLAIN_BIND" not in (radis.dir / ".env").read_text()
    (radis.tmp / "fleet.rc").write_text("1")                                          # RADIS does not answer: also refused
    r = radis.run("close-plain")
    assert r.returncode != 0 and "could not ask RADIS" in r.stderr
    (radis.tmp / "fleet.txt").write_text("online_not_encrypted=0\n")
    (radis.tmp / "fleet.rc").write_text("0")
    r = radis.run("close-plain")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "MQTT_PLAIN_BIND=127.0.0.1" in (radis.dir / ".env").read_text()
    assert radis.run("open-plain").returncode == 0
    assert "MQTT_PLAIN_BIND=0.0.0.0" in (radis.dir / ".env").read_text()


def test_disable_only_changes_new_installs(radis):
    assert radis.run("enable", "10.20.30.40").returncode == 0
    r = radis.run("disable")
    assert r.returncode == 0 and "AGENT_MQTT_TLS=false" in (radis.dir / ".env").read_text()
    assert (radis.certs / "tls-listener.conf").exists()                               # encrypted agents keep working
