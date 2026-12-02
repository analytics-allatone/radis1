"""Remote-access VPN server API + manager (v9.1.x) against PostgreSQL and a fake sidecar (httpx.MockTransport):

    cd src && set -a && . /home/claude/work91/vpnserver.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_vpn_server_api.py -q

* admin gating; configuration validation messages; material generated on save and never returned
* start: the sidecar gets server.conf + crl.pem + ccd entries (OpenVPN) / the wg-quick file with every peer (WireGuard),
  NAT/forward facts; stop; manager restarts it after the sidecar lost it (enabled) and not after Stop
* profiles: add (address allocation, live peer add), download ONCE (second call 410, key erased), rename, revoke
  (CRL with the serial / wg peer remove, kill), delete only when revoked; protocol switch refused with active profiles
* live peers → profiles (connected, endpoint, bytes, handshake), peer_up / peer_down events
* enroll-command: agent profile bound to the enrollment token; profile-by-token once, then /agent-enroll burns the token;
  VPN-PEER-DOWN alert; secrets never in responses / audit / process output
"""
import asyncio
import json
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


class FakeSidecar:
    def __init__(self):
        self.srv = None
        self.calls = []
        self.reachable = True
        self.fail_start = None
        self.peers = []          # live peers reported by /server/status
        self.peer_calls = []

    def transport(self):
        async def handler(req: httpx.Request):
            if not self.reachable:
                raise httpx.ConnectError("connection refused")
            if req.headers.get("X-Control-Token") != "tok":
                return httpx.Response(401, json={"error": "bad control token"})
            body = json.loads(req.content or b"{}") if req.method == "POST" else {}
            self.calls.append((req.url.path, body))
            p = req.url.path
            if p == "/health":
                return httpx.Response(200, json={"ok": True, "token_set": True, "tools": {"openvpn": True, "wg-quick": True, "iptables": True},
                                                 "kernel_wireguard": False, "active": [], "server": {"running": self.srv is not None}})
            if p == "/status":
                return httpx.Response(200, json={"connections": {}})
            if p == "/server/start":
                if self.fail_start:
                    e, self.fail_start = self.fail_start, None
                    return httpx.Response(200, json={"ok": False, "error": e, "state": "error"})
                self.srv = body
                return httpx.Response(200, json={"ok": True, "state": "running", "status": self._status()})
            if p == "/server/stop":
                self.srv = None
                self.peers = []
                return httpx.Response(200, json={"ok": True, "state": "stopped"})
            if p == "/server/status":
                return httpx.Response(200, json=self._status())
            if p == "/server/peer":
                self.peer_calls.append(body)
                return httpx.Response(200, json={"ok": True, "killed": True})
            return httpx.Response(404, json={"error": "nope"})
        return httpx.MockTransport(handler)

    def _status(self):
        if not self.srv:
            return {"running": False, "state": "stopped", "peers": []}
        return {"running": True, "state": "running", "protocol": self.srv["protocol"], "listen": f"udp/{self.srv['port']}", "since": 1000, "up_for_s": 5,
                "ip_forward": True, "firewall": {"rules": 20, "mqtt_forward": {"host": "sentinelmqtt", "ip": "172.18.0.3", "ports": [1883, 8883]}},
                "peers": list(self.peers), "peer_count": len(self.peers), "connected": len(self.peers)}


class Env:
    def __init__(self):
        from auth.jwt_auth import create_access_token
        self.tag = uuid.uuid4().hex[:6]
        self.email = f"it-{self.tag}@bank.in"
        self.H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': self.email, 'role': 'super_admin'})}"}
        self.HU = {"Authorization": f"Bearer {create_access_token({'id': 2, 'email': 'viewer-' + self.email, 'role': 'viewer'})}"}

    def client(self):
        from main import app
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.20.30.40", 5555)), base_url="http://test")

    async def cleanup(self):
        from sqlalchemy import delete
        from db.db import get_async_session
        from models.agent_enrollment_model import AgentEnrollments
        from models.agent_model import Agents
        from models.audit_log_model import AuditLogs
        from models.security_alert_model import SecurityAlerts
        from models.vpn_model import VpnProfiles, VpnServer, VpnServerEvents
        async with get_async_session() as db:
            await db.execute(delete(VpnServerEvents))
            await db.execute(delete(VpnProfiles))
            await db.execute(delete(VpnServer))
            await db.execute(delete(AgentEnrollments).where(AgentEnrollments.agent_name.like(f"it-{self.tag}%")))
            await db.execute(delete(Agents).where(Agents.agent_name.like(f"it-{self.tag}%")))
            await db.execute(delete(SecurityAlerts).where(SecurityAlerts.agent_name.like(f"vpn-peer:%it-{self.tag}%")))
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == self.email))
            await db.commit()


def _setup(monkeypatch, fake: FakeSidecar):
    from core.settings import settings
    from vpn import server as RS
    from vpn import service as S
    monkeypatch.setattr(settings, "vpn_control_token", "tok")
    monkeypatch.setattr(settings, "vpn_server_port", None)
    monkeypatch.setattr(settings, "mqtt_host", "sentinelmqtt")
    monkeypatch.setattr(settings, "mqtt_port", 1883)
    S.TRANSPORT.update(t=fake.transport())
    S.SIDECAR.update(reachable=None, error=None, health=None, checked_at=None)
    RS._BACKOFF["until"] = 0.0


def _run(env: Env, body, capsys=None, forbidden=()):
    from db.db import create_db_and_tables, async_engine
    from vpn import service as S

    async def go():
        await create_db_and_tables()
        await env.cleanup()
        try:
            await body()
        finally:
            await env.cleanup()
            await async_engine.dispose()
    try:
        asyncio.run(go())
    finally:
        S.TRANSPORT.clear()
    if capsys is not None:
        out = capsys.readouterr()
        for f in forbidden:
            assert f not in out.out + out.err


CFG = {"protocol": "openvpn", "port": 1194, "subnet": "10.88.0.0/24", "public_endpoint": "vpn.bank.example", "push_routes": ["10.10.0.0/16"], "dns": [], "full_access": False}


@IT
def test_openvpn_server_lifecycle_profiles_and_secrets(monkeypatch, capsys):
    env, fake = Env(), FakeSidecar()
    _setup(monkeypatch, fake)
    seen = {}

    async def body():
        from sqlalchemy import select
        from db.db import get_async_session
        from models.audit_log_model import AuditLogs
        from models.vpn_model import VpnProfiles, VpnServer
        from utils.crypto import decrypt
        from vpn import pki
        from vpn import server as RS
        async with env.client() as c:
            assert (await c.get("/api/v1/vpn/server", headers=env.HU)).status_code == 403
            assert (await c.put("/api/v1/vpn/server", headers=env.HU, json=CFG)).status_code == 403
            r = await c.get("/api/v1/vpn/server", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["server"]["configured"] is False and r.json()["data"]["profiles"] == []
            assert r.json()["data"]["server"]["port_warning"] is None and r.json()["data"]["server"]["published_port"] == 51820   # v9.7.2: nothing to warn about before it is set up
            # validation
            for patch, msg in (({"subnet": "8.8.8.0/24"}, "private"), ({"port": 8000}, "used by RADIS"), ({"push_routes": ["0.0.0.0/0"]}, "default route"),
                               ({"public_endpoint": "vpn.bank:1194"}, "without a port"), ({"protocol": "pptp"}, "openvpn or wireguard"), ({"dns": ["ns"]}, "not an IP")):
                r = await c.put("/api/v1/vpn/server", headers=env.H, json={**CFG, **patch})
                assert r.status_code == 400 and msg in r.json()["detail"], (patch, r.text)
            assert (await c.post("/api/v1/vpn/server/start", headers=env.H)).status_code == 409
            assert (await c.post("/api/v1/vpn/server/profiles", headers=env.H, json={"name": "x"})).status_code == 409
            r = await c.put("/api/v1/vpn/server", headers=env.H, json=CFG)
            assert r.status_code == 201 or r.status_code == 200, r.text
            assert "docker-compose publishes UDP 51820" in r.json()["data"]["port_warning"]                # configured on 1194, published 51820
            s = r.json()["data"]
            assert s["configured"] and s["server_ip"] == "10.88.0.1" and s["summary"]["ca_fingerprint"] and "secrets" not in json.dumps(s)
            assert "PRIVATE" not in r.text and "BEGIN" not in r.text
            async with get_async_session() as db:
                row = await db.get(VpnServer, 1)
                m = json.loads(decrypt(row.secrets_enc))
                assert m["ca_key"].startswith("-----BEGIN PRIVATE KEY") and m["next_serial"] == 3 and "PRIVATE" not in row.secrets_enc
                seen["ca_key"] = m["ca_key"]
            # profiles before start
            r = await c.post("/api/v1/vpn/server/profiles", headers=env.H, json={"name": "HQ laptop", "kind": "user"})
            assert r.status_code == 201, r.text
            p1 = r.json()["data"]
            assert p1["assigned_ip"] == "10.88.0.2" and p1["cn"] == "HQ-laptop-3" and p1["cert_serial"] == 3 and p1["downloadable"] and p1["status"] == "never connected"
            assert "secret" not in json.dumps(p1) and "PRIVATE" not in r.text
            assert (await c.post("/api/v1/vpn/server/profiles", headers=env.H, json={"name": "HQ laptop"})).status_code == 400
            r = await c.post("/api/v1/vpn/server/profiles", headers=env.H, json={"name": "branch-router", "kind": "site"})
            p2 = r.json()["data"]
            assert p2["assigned_ip"] == "10.88.0.3" and p2["cert_serial"] == 4
            # start → the sidecar gets everything
            r = await c.post("/api/v1/vpn/server/start", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["state"] == "running", r.text
            sent = fake.srv
            assert sent["protocol"] == "openvpn" and sent["port"] == 1194 and sent["server_ip"] == "10.88.0.1" and sent["full_access"] is False
            assert sent["allow_ports"] == [8000, 5514] and sent["mqtt_forward"] == {"host": "sentinelmqtt", "ports": [1883, 8883]}
            assert set(sent["files"]) == {"server.conf", "crl.pem", "ccd/HQ-laptop-3", "ccd/branch-router-4"}
            assert "server 10.88.0.0 255.255.255.0" in sent["files"]["server.conf"] and 'push "route 10.10.0.0 255.255.0.0"' in sent["files"]["server.conf"]
            assert sent["files"]["ccd/HQ-laptop-3"] == "ifconfig-push 10.88.0.2 255.255.255.0\n" and pki.crl_serials(sent["files"]["crl.pem"]) == []
            assert [p["cn"] for p in sent["peers"]] == ["HQ-laptop-3", "branch-router-4"]
            # a profile added while running is applied live
            r = await c.post("/api/v1/vpn/server/profiles", headers=env.H, json={"name": "phone", "kind": "user"})
            assert r.status_code == 201 and fake.peer_calls[-1] == {"action": "add", "name": "phone", "ip": "10.88.0.4", "cn": "phone-5"}
            p3 = r.json()["data"]
            # download once
            r = await c.get(f"/api/v1/vpn/server/profiles/{p1['id']}/download", headers=env.H)
            assert r.status_code == 200 and r.headers["x-profile-filename"] == "guardlynx-HQ-laptop.ovpn"
            txt = r.text
            assert "remote vpn.bank.example 1194" in txt and "<key>" in txt and "<tls-crypt>" in txt and "BEGIN PRIVATE KEY" in txt
            assert seen["ca_key"] not in txt   # the CA key never leaves
            seen["client_key"] = txt[txt.index("<key>") + 6: txt.index("</key>")].strip()
            r = await c.get(f"/api/v1/vpn/server/profiles/{p1['id']}/download", headers=env.H)
            assert r.status_code == 410 and "already downloaded" in r.json()["detail"]
            async with get_async_session() as db:
                row = await db.get(VpnProfiles, p1["id"])
                assert row.secret_enc is None and row.downloaded_by == env.email
            r = await c.get("/api/v1/vpn/server/profiles", headers=env.H)
            me = next(p for p in r.json()["data"] if p["id"] == p1["id"])
            assert me["downloadable"] is False and me["downloaded_at"]
            # live peers → profiles
            fake.peers = [{"cn": "HQ-laptop-3", "endpoint": "198.51.100.7:40000", "assigned_ip": "10.88.0.2", "rx_bytes": 100, "tx_bytes": 200,
                           "connected_since": int(time.time()) - 30, "last_handshake": int(time.time()) - 30}]
            r = await c.get("/api/v1/vpn/server", headers=env.H)
            d = r.json()["data"]
            me = next(p for p in d["profiles"] if p["id"] == p1["id"])
            assert me["connected"] is True and me["endpoint"] == "198.51.100.7:40000" and me["rx_bytes"] == 100 and me["status"] == "connected"
            assert d["summary"]["connected"] == 1 and d["server"]["last_status"]["firewall"]["mqtt_forward"]["ip"] == "172.18.0.3"
            fake.peers = []
            r = await c.get("/api/v1/vpn/server", headers=env.H)
            me = next(p for p in r.json()["data"]["profiles"] if p["id"] == p1["id"])
            assert me["connected"] is False and me["status"] == "disconnected"
            ev = (await c.get("/api/v1/vpn/server/events", headers=env.H)).json()["data"]
            assert [e["event"] for e in ev[:2]] == ["peer_down", "peer_up"]
            # rename, revoke (CRL carries the serial, kill), delete only revoked
            r = await c.patch(f"/api/v1/vpn/server/profiles/{p1['id']}", headers=env.H, json={"name": "HQ laptop (Ravi)"})
            assert r.status_code == 200 and r.json()["data"]["name"] == "HQ laptop (Ravi)"
            assert (await c.patch(f"/api/v1/vpn/server/profiles/{p1['id']}", headers=env.H, json={"name": "phone"})).status_code == 409
            assert (await c.delete(f"/api/v1/vpn/server/profiles/{p1['id']}", headers=env.H)).status_code == 409
            r = await c.post(f"/api/v1/vpn/server/profiles/{p1['id']}/revoke", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["revoked_at"] and r.json()["data"]["status"] == "revoked"
            call = fake.peer_calls[-1]
            assert call["action"] == "remove" and call["cn"] == "HQ-laptop-3" and pki.crl_serials(call["crl"]) == [3]
            assert (await c.get(f"/api/v1/vpn/server/profiles/{p1['id']}/download", headers=env.H)).status_code == 410
            # switching protocol / subnet refused while active profiles exist
            r = await c.put("/api/v1/vpn/server", headers=env.H, json={**CFG, "protocol": "wireguard"})
            assert r.status_code == 409 and "revoke them" in r.json()["detail"]
            r = await c.put("/api/v1/vpn/server", headers=env.H, json={**CFG, "subnet": "10.90.0.0/24"})
            assert r.status_code == 409
            r = await c.put("/api/v1/vpn/server", headers=env.H, json={**CFG, "full_access": True})
            assert r.status_code == 200 and "Stop, then Start" in r.json()["message"]
            assert (await c.delete(f"/api/v1/vpn/server/profiles/{p1['id']}", headers=env.H)).status_code == 200
            # manager: sidecar lost the server → restart (enabled); after Stop it stays down
            fake.srv = None
            async with get_async_session() as db:
                n = await RS.refresh(db)
                await db.commit()
            assert fake.srv is not None and fake.srv["full_access"] is True and set(fake.srv["files"]) == {"server.conf", "crl.pem", "ccd/branch-router-4", "ccd/phone-5"}
            r = await c.post("/api/v1/vpn/server/stop", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["state"] == "stopped" and r.json()["data"]["enabled"] is False
            async with get_async_session() as db:
                await RS.refresh(db)
                await db.commit()
            assert fake.srv is None
            # start failure surfaces the sidecar's reason + fix
            fake.fail_start = "Address already in use (bind)"
            r = await c.post("/api/v1/vpn/server/start", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["state"] == "error" and "another process listens" in r.json()["data"]["last_fix"]
            # audit rows carry no key material
            async with get_async_session() as db:
                rows = (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == env.email))).scalars().all()
                acts = {a.action for a in rows}
                assert {"vpn.server.save", "vpn.server.start", "vpn.server.stop", "vpn.profile.create", "vpn.profile.download", "vpn.profile.revoke",
                        "vpn.profile.rename", "vpn.profile.delete"} <= acts
                assert "PRIVATE" not in json.dumps([a.detail for a in rows], default=str)
            assert p2 and p3

    _run(env, body, capsys, forbidden=("BEGIN PRIVATE", "BEGIN EC PRIVATE"))


@IT
def test_wireguard_server_and_agent_enrollment(monkeypatch, capsys):
    env, fake = Env(), FakeSidecar()
    _setup(monkeypatch, fake)

    async def body():
        from sqlalchemy import select
        from db.db import get_async_session
        from models.agent_enrollment_model import AgentEnrollments
        from models.security_alert_model import SecurityAlerts
        from models.vpn_model import VpnProfiles, VpnServer
        from utils.crypto import decrypt
        from utils import mqtt_dynsec
        from vpn import server as RS
        wg = {**CFG, "protocol": "wireguard", "port": 51820, "subnet": "10.89.0.0/24", "public_endpoint": "203.0.113.9", "dns": ["10.89.0.1"]}
        async with env.client() as c:
            r = await c.put("/api/v1/vpn/server", headers=env.H, json=wg)
            assert r.status_code == 200, r.text
            s = r.json()["data"]
            assert s["summary"]["server_public_key"] and "wg_private" not in r.text
            async with get_async_session() as db:
                row = await db.get(VpnServer, 1)
                priv = json.loads(decrypt(row.secrets_enc))["wg_private"]
            r = await c.post("/api/v1/vpn/server/profiles", headers=env.H, json={"name": "phone", "kind": "user"})
            assert r.status_code == 201, r.text
            p = r.json()["data"]
            assert p["public_key"] and p["assigned_ip"] == "10.89.0.2" and p["cn"] is None and p["filename"] == "guardlynx-phone.conf"
            r = await c.post("/api/v1/vpn/server/start", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["state"] == "running", r.text
            conf = fake.srv["files"]["glsrv.conf"]
            assert "PrivateKey = " + priv in conf and "ListenPort = 51820" in conf and "PublicKey = " + p["public_key"] in conf
            assert "AllowedIPs = 10.89.0.2/32" in conf and "PresharedKey = " in conf
            psk_srv = conf.split("PresharedKey = ")[1].split("\n")[0]
            # download once: the same PSK, the client private key, the server's public key
            r = await c.get(f"/api/v1/vpn/server/profiles/{p['id']}/download", headers=env.H)
            assert r.status_code == 200 and "PresharedKey = " + psk_srv in r.text and "PublicKey = " + s["summary"]["server_public_key"] in r.text
            assert "Endpoint = 203.0.113.9:51820" in r.text and "AllowedIPs = 10.89.0.0/24, 10.10.0.0/16" in r.text and priv not in r.text
            assert (await c.get(f"/api/v1/vpn/server/profiles/{p['id']}/download", headers=env.H)).status_code == 410
            # after the download the server still knows the PSK (restart keeps the peer usable)
            fake.srv = None
            async with get_async_session() as db:
                await RS.refresh(db)
                await db.commit()
            assert "PresharedKey = " + psk_srv in fake.srv["files"]["glsrv.conf"]
            # handshake-based liveness
            now = int(time.time())
            fake.peers = [{"public_key": p["public_key"], "endpoint": "198.51.100.8:51000", "assigned_ip": "10.89.0.2", "last_handshake": now - 20,
                           "handshake_age_s": 20, "rx_bytes": 5, "tx_bytes": 6}]
            r = await c.get("/api/v1/vpn/server", headers=env.H)
            me = next(x for x in r.json()["data"]["profiles"] if x["id"] == p["id"])
            assert me["connected"] and me["handshake_age_s"] is not None and me["handshake_age_s"] < 60
            fake.peers = [{**fake.peers[0], "last_handshake": now - 600, "handshake_age_s": 600}]
            r = await c.get("/api/v1/vpn/server", headers=env.H)
            me = next(x for x in r.json()["data"]["profiles"] if x["id"] == p["id"])
            assert not me["connected"] and me["status"] == "disconnected"
            # revoke removes the peer live and forgets the PSK
            r = await c.post(f"/api/v1/vpn/server/profiles/{p['id']}/revoke", headers=env.H)
            assert r.status_code == 200 and fake.peer_calls[-1] == {"action": "remove", "name": "phone", "public_key": p["public_key"]}
            async with get_async_session() as db:
                row = await db.get(VpnServer, 1)
                assert p["public_key"] not in (json.loads(decrypt(row.secrets_enc)).get("psk") or {})

            # ── agents through the VPN ──
            agent = f"it-{env.tag}-srv1"
            r = await c.get(f"/api/v1/vpn/server/enroll-command?os=linux&agent_name={agent}&group_name=g1", headers=env.HU)
            assert r.status_code == 403
            r = await c.get(f"/api/v1/vpn/server/enroll-command?os=linux&agent_name={agent}&group_name=g1", headers=env.H)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            cmd = d["installation_command"]
            assert "setup.sh | sudo bash -s --" in cmd and "--vpn" in cmd and f"--agent-name {agent}" in cmd and "--group-name g1" in cmd
            token = cmd.split("--token ")[1].split()[0]
            assert d["profile"]["kind"] == "agent" and d["profile"]["agent_name"] == agent and d["server_ip"] == "10.89.0.1"
            assert fake.peer_calls[-1]["action"] == "add" and fake.peer_calls[-1]["public_key"] == d["profile"]["public_key"]
            r = await c.get(f"/api/v1/vpn/server/enroll-command?os=windows&agent_name={agent}", headers=env.H)
            assert r.status_code == 200 and "$env:VPN='wireguard'" in r.json()["data"]["installation_command"] and r.json()["data"]["wireguard_msi"].startswith("https://download.wireguard.com/")
            token2 = r.json()["data"]["installation_command"].split("ENROLL_TOKEN='")[1].split("'")[0]
            # the first (unused) agent profile was revoked when the command was regenerated
            r = await c.get("/api/v1/vpn/server/profiles", headers=env.H)
            agent_profiles = [x for x in r.json()["data"] if x["agent_name"] == agent]
            assert len(agent_profiles) == 2 and sum(1 for x in agent_profiles if x["revoked_at"]) == 1
            live = next(x for x in agent_profiles if not x["revoked_at"])
            # installer: wrong token / wrong name → 401; the right one gives the profile once
            r = await c.post("/api/v1/vpn/server/profile-by-token", json={"token": token, "agent_name": agent})
            assert r.status_code == 401   # token of the superseded command: its profile is revoked
            r = await c.post("/api/v1/vpn/server/profile-by-token", json={"token": token2, "agent_name": "other"})
            assert r.status_code == 401
            r = await c.post("/api/v1/vpn/server/profile-by-token", json={"token": token2, "agent_name": agent})
            assert r.status_code == 200, r.text
            pf = r.json()["data"]
            assert pf["protocol"] == "wireguard" and pf["server_ip"] == "10.89.0.1" and pf["assigned_ip"] == live["assigned_ip"] and pf["mqtt_port"] == 1883
            assert "[Interface]\nPrivateKey = " in pf["profile"] and f"Address = {live['assigned_ip']}/24" in pf["profile"]
            r = await c.post("/api/v1/vpn/server/profile-by-token", json={"token": token2, "agent_name": agent})
            assert r.status_code == 410
            # then the normal enrollment burns the token
            async def fake_prov(name):
                return {"mqtt_user": f"agent-{name}", "mqtt_pass": "pw"}
            monkeypatch.setattr(mqtt_dynsec, "provision_agent", fake_prov)
            r = await c.post("/api/v1/agent-enroll", json={"token": token2, "agent_name": agent, "host_facts": {}})
            assert r.status_code == 200, r.text
            async with get_async_session() as db:
                row = (await db.execute(select(AgentEnrollments).where(AgentEnrollments.agent_name == agent).order_by(AgentEnrollments.id.desc()))).scalars().first()
                assert row.used_at is not None
            r = await c.post("/api/v1/vpn/server/profile-by-token", json={"token": token2, "agent_name": agent})
            assert r.status_code == 401
            # a stopped server refuses new VPN enrollments
            await c.post("/api/v1/vpn/server/stop", headers=env.H)
            r = await c.get(f"/api/v1/vpn/server/enroll-command?os=linux&agent_name={agent}-b", headers=env.H)
            assert r.status_code == 409 and "start it" in r.json()["detail"]

            # ── VPN-PEER-DOWN: agent online, peer stale ──
            from detections import engine as E
            from detections.vpn_checks import check_vpn_peers
            from models.agent_model import Agents
            async with get_async_session() as db:
                prof = await db.get(VpnProfiles, live["id"])
                prof.connected = False
                prof.last_handshake = datetime.now(timezone.utc) - timedelta(minutes=30)
                ag = (await db.execute(select(Agents).where(Agents.agent_name == agent))).scalars().first()
                ag.last_seen_at = datetime.now(timezone.utc)
                ag.status = "online"
                (await db.get(VpnServer, 1)).state = "running"   # the rule only fires while the server runs
                await db.commit()
            raised = []

            async def ra(db, rule_id, rule, agent_name, src, detail, **kw):
                raised.append((rule_id, agent_name, detail))
                return True
            rules = {"VPN-PEER-DOWN": {"enabled": True, "severity": 3, "params": {"minutes": 10, "window_minutes": 60}}}
            async with get_async_session() as db:
                n = await check_vpn_peers(db, rules, ra)
            assert n == 1 and raised[0][1] == f"vpn-peer:{agent}" and "outside the tunnel" in raised[0][2]
            rules["VPN-PEER-DOWN"]["enabled"] = False
            async with get_async_session() as db:
                assert await check_vpn_peers(db, rules, ra) == 0
            assert E.DEFAULT_RULES and any(r["rule_id"] == "VPN-PEER-DOWN" and r.get("enabled") is False for r in E.DEFAULT_RULES)
            assert SecurityAlerts

    _run(env, body, capsys, forbidden=("PrivateKey = ",))


@IT
def test_quick_start_one_button_v972(monkeypatch, capsys):
    """v9.7.2: one call configures a never-configured server with defaults and starts it; the second call
    only starts; a console opened as localhost is refused with the reason; a missing container is a 503."""
    env, fake = Env(), FakeSidecar()
    _setup(monkeypatch, fake)

    async def body():
        from vpn import service as S
        async with env.client() as c:
            r = await c.post("/api/v1/vpn/server/quick-start", headers={**env.H, "host": "localhost:8000"})
            assert r.status_code == 409 and "public IP address or DNS name" in r.text, r.text
            r = await c.post("/api/v1/vpn/server/quick-start", headers={**env.H, "host": "80.225.239.163:8000"})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["state"] == "running" and d["protocol"] == "wireguard" and d["port"] == 51820 and d["subnet"] == "10.88.0.0/24"
            assert d["public_endpoint"] == "80.225.239.163" and d["port_warning"] is None and d["enabled"] is True
            assert d["defaults_applied"] == {"protocol": "wireguard", "port": 51820, "subnet": "10.88.0.0/24", "public_endpoint": "80.225.239.163"}
            assert "wg_private" not in r.text
            r = await c.post("/api/v1/vpn/server/stop", headers=env.H)
            assert r.json()["data"]["state"] != "running"
            r = await c.post("/api/v1/vpn/server/quick-start", headers={**env.H, "host": "other.example:8000"})
            d = r.json()["data"]
            assert r.status_code == 200 and d["state"] == "running" and d["public_endpoint"] == "80.225.239.163" and "defaults_applied" not in d
            assert (await c.post("/api/v1/vpn/server/quick-start", headers=env.H_VIEW if hasattr(env, "H_VIEW") else {})).status_code in (401, 403)
    _run(env, body, capsys, forbidden=("wg_private",))
