"""VPN connections API + manager (v9.1) against PostgreSQL and a fake sidecar (httpx.MockTransport):

    cd src && set -a && . /home/claude/work91/vpn.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_vpn_api.py -q

* admin gating, validation messages, duplicate names, route overlap between connections (409)
* secrets: never in responses, audit rows, events or process output; stored encrypted
* connect / status refresh / disconnect / test through the fake sidecar; desired vs state; events
* manager: sidecar gone → error state + event; auto-connect reconnect with back-off; sidecar restart
* GET /vpn/status?host= tunnel lookup; hint_for_host; VPN-DOWN alert after N minutes; Integrations section
"""
import asyncio
import base64
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

K1 = base64.b64encode(bytes(range(32))).decode()
K2 = base64.b64encode(bytes(range(32, 64))).decode()
WG = f"[Interface]\nPrivateKey = {K1}\nAddress = 10.200.0.2/32\n\n[Peer]\nPublicKey = {K2}\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 10.10.0.0/16\nPersistentKeepalive = 25\n"


class FakeSidecar:
    """The control daemon's behaviour, in-process."""

    def __init__(self):
        self.up: dict[int, dict] = {}
        self.calls: list[tuple[str, dict]] = []
        self.reachable = True
        self.fail_next: str | None = None
        self.token_ok = True
        self.received_files: dict = {}

    def transport(self):
        async def handler(req: httpx.Request):
            if not self.reachable:
                raise httpx.ConnectError("connection refused")
            if req.headers.get("X-Control-Token") != "tok":
                return httpx.Response(401, json={"error": "bad control token"})
            body = json.loads(req.content or b"{}") if req.method == "POST" else {}
            self.calls.append((req.url.path, body))
            if req.url.path == "/health":
                return httpx.Response(200, json={"ok": True, "token_set": True, "tools": {"wg-quick": True, "openvpn": True, "ipsec": True},
                                                 "kernel_wireguard": False, "active": sorted(self.up)})
            if req.url.path == "/status":
                return httpx.Response(200, json={"connections": {str(i): self._status(i) for i in self.up}})
            if req.url.path == "/connect":
                self.received_files = body["files"]
                if self.fail_next:
                    err, self.fail_next = self.fail_next, None
                    return httpx.Response(200, json={"ok": False, "error": err, "state": "error"})
                self.up[body["id"]] = {"since": 1000, "routes": body["routes"], "handshake": 5}
                return httpx.Response(200, json={"ok": True, "state": "connected", "status": self._status(body["id"])})
            if req.url.path == "/disconnect":
                self.up.pop(body["id"], None)
                return httpx.Response(200, json={"ok": True, "state": "disconnected"})
            if req.url.path == "/test":
                ok = body["host"].startswith("10.10.")
                return httpx.Response(200, json={"host": body["host"], "resolved": body["host"], "via_interface": "gl1" if ok else "eth0",
                                                 "via_tunnel": ok, "ping": {"ok": ok, "sent": 3, "received": 3 if ok else 0, "avg_ms": 2.5 if ok else None},
                                                 "tcp": {"ok": ok, "port": body.get("port"), "ms": 3.1} if body.get("port") else None,
                                                 "traceroute": {"hops": [{"hop": 1, "ip": "10.200.0.1", "ms": 1.0}], "reached": ok}, "ok": ok})
            return httpx.Response(404, json={"error": "nope"})
        return httpx.MockTransport(handler)

    def _status(self, i):
        u = self.up[i]
        if u.get("broken"):
            return {"id": i, "state": "error", "error": "handshake did not complete: the peer does not answer", "rx_bytes": 1, "tx_bytes": 2}
        return {"id": i, "state": "connected", "handshake_age_s": u["handshake"], "rx_bytes": 1234, "tx_bytes": 5678,
                "endpoint": "203.0.113.5:51820", "assigned_ip": "10.200.0.2/32", "up_for_s": 60, "routes": u["routes"]}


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
        from sqlalchemy import delete, select
        from db.db import get_async_session
        from models.audit_log_model import AuditLogs
        from models.security_alert_model import SecurityAlerts
        from models.vpn_model import VpnConnections, VpnEvents
        async with get_async_session() as db:
            ids = [c.id for c in (await db.execute(select(VpnConnections).where(VpnConnections.name.like(f"it-{self.tag}%")))).scalars().all()]
            await db.execute(delete(VpnEvents).where(VpnEvents.connection_id.in_(ids or [-1])))
            await db.execute(delete(VpnConnections).where(VpnConnections.id.in_(ids or [-1])))
            await db.execute(delete(SecurityAlerts).where(SecurityAlerts.agent_name.like(f"vpn:it-{self.tag}%")))
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == self.email))
            await db.commit()


def _setup(monkeypatch, fake: FakeSidecar):
    from core.settings import settings
    from vpn import service as S
    monkeypatch.setattr(settings, "vpn_control_token", "tok")
    monkeypatch.setattr(settings, "vpn_local_cidrs", "172.18.0.0/16")
    S.TRANSPORT.update(t=fake.transport())
    S.SIDECAR.update(reachable=None, error=None, health=None, checked_at=None)
    S._BACKOFF.clear()
    S.invalidate()


def _run(env: Env, body, capsys=None):
    from db.db import create_db_and_tables, async_engine
    from vpn import service as S

    async def go():
        await create_db_and_tables()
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
        assert K1 not in out.out + out.err


@IT
def test_crud_secrets_and_validation(monkeypatch, capsys):
    env, fake = Env(), FakeSidecar()
    _setup(monkeypatch, fake)

    async def body():
        from sqlalchemy import select
        from db.db import get_async_session
        from models.vpn_model import VpnConnections, VpnEvents
        from models.audit_log_model import AuditLogs
        from utils.crypto import decrypt
        async with env.client() as c:
            base = {"name": f"it-{env.tag}-hq", "kind": "wireguard", "config_text": WG, "auto_connect": False}
            assert (await c.post("/api/v1/vpn/connections", headers=env.HU, json=base)).status_code == 403
            assert (await c.get("/api/v1/vpn/connections", headers=env.HU)).status_code == 403
            for patch, msg in (({"kind": "pptp"}, "wireguard, openvpn or ipsec"), ({"config_text": WG.replace(K1, "x")}, "PrivateKey"),
                               ({"routes": ["0.0.0.0/0"]}, "default route"), ({"routes": ["172.18.0.0/24"]}, "overlaps 172.18.0.0/16"),
                               ({"dns": ["ns.bank"]}, "not an IP"), ({"kind": "openvpn", "config_text": "client\n"}, "remote"),
                               ({"kind": "ipsec", "config_text": None, "fields": {"remote_gateway": "gw", "psk": "short"}}, "at least 8")):
                r = await c.post("/api/v1/vpn/connections", headers=env.H, json={**base, **patch})
                assert r.status_code == 400 and msg in r.json()["detail"], (patch, r.text)
                assert K1 not in r.text
            r = await c.post("/api/v1/vpn/connections", headers=env.H, json=base)
            assert r.status_code == 201, r.text
            a = r.json()["data"]
            assert a["routes"] == ["10.10.0.0/16"] and a["state"] == "disconnected" and a["desired"] == "down" and a["kind_label"] == "WireGuard"
            assert a["config_summary"]["endpoint"] == "203.0.113.5:51820" and a["config_summary"]["public_key"] != K1
            assert "config_enc" not in a and K1 not in r.text and "private_key" not in r.text
            assert fake.calls == [] or all(p != "/connect" for p, _ in fake.calls)   # auto_connect false: nothing sent
            assert (await c.post("/api/v1/vpn/connections", headers=env.H, json=base)).status_code == 409
            # another connection with an overlapping route
            r = await c.post("/api/v1/vpn/connections", headers=env.H, json={**base, "name": f"it-{env.tag}-dup", "routes": ["10.10.5.0/24"]})
            assert r.status_code == 409 and "one tunnel only" in r.json()["detail"]
            # stored encrypted, decrypts to the parsed secret
            async with get_async_session() as db:
                row = await db.get(VpnConnections, a["id"])
                assert K1 not in row.config_enc and json.loads(decrypt(row.config_enc))["private_key"] == K1
            # edit: routes + dns + fields merge (blank private key keeps the stored one)
            r = await c.patch(f"/api/v1/vpn/connections/{a['id']}", headers=env.H,
                              json={"routes": ["10.10.0.0/16", "10.30.0.0/16"], "dns": ["10.10.0.53"],
                                    "fields": {"private_key": "", "endpoint": "203.0.113.6:51820", "persistent_keepalive": 15}})
            assert r.status_code == 200, r.text
            b = r.json()["data"]
            assert b["routes"] == ["10.10.0.0/16", "10.30.0.0/16"] and b["dns"] == ["10.10.0.53"] and b["config_summary"]["endpoint"] == "203.0.113.6:51820"
            assert b["config_summary"]["keepalive"] == 15
            async with get_async_session() as db:
                row = await db.get(VpnConnections, a["id"])
                assert json.loads(decrypt(row.config_enc))["private_key"] == K1
            r = await c.patch(f"/api/v1/vpn/connections/{a['id']}", headers=env.H, json={"routes": ["172.18.1.0/24"]})
            assert r.status_code == 400 and "overlaps" in r.json()["detail"]
            # OpenVPN with user/password; the password never comes back
            ovpn = ("client\nremote vpn.bank.example 1194\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n</ca>\n")
            r = await c.post("/api/v1/vpn/connections", headers=env.H, json={"name": f"it-{env.tag}-ovpn", "kind": "openvpn", "config_text": ovpn,
                                                                          "username": "glx", "password": "Sup3r-secret", "routes": ["10.40.0.0/16"],
                                                                          "auto_connect": False})
            assert r.status_code == 201, r.text
            o = r.json()["data"]
            assert "Sup3r" not in r.text and o["config_summary"]["auth"] == "user/password" and o["config_summary"]["username"] == "glx"
            r = await c.patch(f"/api/v1/vpn/connections/{o['id']}", headers=env.H, json={"password": "N3w-secret"})
            assert r.status_code == 200 and "N3w" not in r.text
            async with get_async_session() as db:
                row = await db.get(VpnConnections, o["id"])
                assert json.loads(decrypt(row.config_enc))["password"] == "N3w-secret"
            # IPsec by fields
            r = await c.post("/api/v1/vpn/connections", headers=env.H, json={"name": f"it-{env.tag}-ipsec", "kind": "ipsec", "auto_connect": False,
                                                                          "fields": {"remote_gateway": "gw.bank.example", "auth": "psk", "psk": "long-enough-psk",
                                                                                     "local_id": "glx@bank"}, "routes": ["10.50.0.0/16"]})
            assert r.status_code == 201, r.text
            i = r.json()["data"]
            assert "long-enough" not in r.text and i["config_summary"]["auth"] == "pre-shared key"
            r = await c.patch(f"/api/v1/vpn/connections/{i['id']}", headers=env.H, json={"fields": {"psk": "", "ike_proposal": "aes128-sha256-modp2048"}})
            assert r.status_code == 200 and r.json()["data"]["config_summary"]["ike"] == "aes128-sha256-modp2048"
            async with get_async_session() as db:
                row = await db.get(VpnConnections, i["id"])
                assert json.loads(decrypt(row.config_enc))["psk"] == "long-enough-psk"
            # list + one + events; audit has no secrets
            r = await c.get("/api/v1/vpn/connections", headers=env.H)
            assert r.status_code == 200 and {x["name"] for x in r.json()["data"]["connections"]} >= {a["name"], o["name"], i["name"]}
            assert r.json()["data"]["sidecar"]["reachable"] is True and K1 not in r.text
            r = await c.get(f"/api/v1/vpn/connections/{a['id']}", headers=env.H)
            assert r.status_code == 200 and [e["event"] for e in r.json()["data"]["events"]][-1] == "saved"
            async with get_async_session() as db:
                rows = (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == env.email))).scalars().all()
                assert {x.action for x in rows} >= {"vpn.connection.create", "vpn.connection.update"}
                assert K1 not in json.dumps([x.detail for x in rows], default=str) and "N3w" not in json.dumps([x.detail for x in rows], default=str)
                evs = (await db.execute(select(VpnEvents).where(VpnEvents.connection_id == o["id"]))).scalars().all()
                assert "N3w" not in json.dumps([e.detail for e in evs])
            for x in (a, o, i):
                assert (await c.delete(f"/api/v1/vpn/connections/{x['id']}", headers=env.H)).status_code == 200
            assert (await c.get(f"/api/v1/vpn/connections/{a['id']}", headers=env.H)).status_code == 404
    _run(env, body, capsys)


@IT
def test_connect_status_test_disconnect_and_manager(monkeypatch, capsys):
    env, fake = Env(), FakeSidecar()
    _setup(monkeypatch, fake)

    async def body():
        from sqlalchemy import select
        from db.db import get_async_session
        from models.vpn_model import VpnConnections, VpnEvents
        from models.security_alert_model import SecurityAlerts
        from vpn import service as S
        from detections import engine as DE
        async with env.client() as c:
            # auto-connect: created → connected at once; the sidecar received the rendered file, not the raw paste
            r = await c.post("/api/v1/vpn/connections", headers=env.H, json={"name": f"it-{env.tag}-hq", "kind": "wireguard", "config_text": WG})
            assert r.status_code == 201, r.text
            a = r.json()["data"]
            assert a["state"] == "connected" and a["desired"] == "up" and a["assigned_ip"] == "10.200.0.2/32" and a["endpoint"] == "203.0.113.5:51820"
            assert a["last_status"]["rx_bytes"] == 1234 and a["last_status"]["handshake_age_s"] == 5 and a["last_connected_at"]
            assert set(fake.received_files) == {"gl%d.conf" % a["id"]} and "AllowedIPs = 10.10.0.0/16" in fake.received_files["gl%d.conf" % a["id"]]
            # status for everyone, with the host lookup
            r = await c.get("/api/v1/vpn/status", headers=env.HU, params={"host": "10.10.4.4"})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["summary"]["connected"] >= 1 and d["host"]["tunnel"]["name"] == a["name"] and d["host"]["tunnel"]["down"] is False
            assert K1 not in r.text and "config_enc" not in r.text
            r = await c.get("/api/v1/vpn/status", headers=env.HU, params={"host": "192.168.99.1"})
            assert r.json()["data"]["host"]["tunnel"] is None
            assert "reached through VPN" in S.hint_for_host("10.10.0.9")
            # test
            r = await c.post(f"/api/v1/vpn/connections/{a['id']}/test", headers=env.H, json={"host": "10.10.0.9", "port": 1521})
            assert r.status_code == 200, r.text
            t = r.json()["data"]
            assert t["ok"] and t["in_route"] and t["note"] is None and t["tcp"]["ok"] and "ping ok 2.5 ms" in r.json()["message"]
            r = await c.post(f"/api/v1/vpn/connections/{a['id']}/test", headers=env.H, json={"host": "192.168.1.1"})
            assert not r.json()["data"]["ok"] and "not inside this connection's routes" in r.json()["data"]["note"]
            r = await c.get(f"/api/v1/vpn/connections/{a['id']}", headers=env.H)
            assert r.json()["data"]["last_test"]["target"] == "192.168.1.1" and r.json()["data"]["last_test"]["ok"] is False
            # the manager sees the handshake break → error + event + hint says down
            fake.up[a["id"]]["broken"] = True
            async with get_async_session() as db:
                assert await S.refresh(db) == 1
                await db.commit()
                row = await db.get(VpnConnections, a["id"])
                assert row.state == "error" and "peer does not answer" in row.last_error and "public key" in row.last_fix
                evs = [e.event for e in (await db.execute(select(VpnEvents).where(VpnEvents.connection_id == a["id"]).order_by(VpnEvents.id))).scalars().all()]
                assert evs[-1] == "handshake_lost"
            assert "which is error" in S.hint_for_host("10.10.0.9") and "Connect" in S.hint_for_host("10.10.0.9")
            r = await c.get("/api/v1/vpn/status", headers=env.HU, params={"host": "10.10.4.4"})
            assert r.json()["data"]["host"]["tunnel"]["down"] is True
            # VPN-DOWN after N minutes
            async with get_async_session() as db:
                row = await db.get(VpnConnections, a["id"])
                row.state_since = datetime.now(timezone.utc) - timedelta(minutes=6)
                await db.commit()
                rules = await DE.load_rules(db, force=True)
                assert "VPN-DOWN" in rules
                from detections.vpn_checks import check_vpn
                assert await check_vpn(db, rules, DE.raise_alert) == 1
                assert await check_vpn(db, rules, DE.raise_alert) == 0        # de-duplicated
                await db.commit()
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "VPN-DOWN",
                                                                    SecurityAlerts.agent_name == f"vpn:{a['name']}"))).scalars().first()
                assert al and "10.10.0.0/16" in al.detail and "peer does not answer" in al.detail
            # reconcile reconnects (desired up, auto-connect) — the fake comes back healthy
            fake.up[a["id"]]["broken"] = False
            fake.up.pop(a["id"])
            async with get_async_session() as db:
                await S.refresh(db)
                n = await S.reconcile(db)
                await db.commit()
                row = await db.get(VpnConnections, a["id"])
                assert n == 1 and row.state == "connected"
            # a failed connect sets a back-off: the next reconcile does not hammer the sidecar
            fake.fail_next = "AUTH_FAILED: the peer rejected us"
            fake.up.pop(a["id"])
            async with get_async_session() as db:
                await S.refresh(db)
                assert await S.reconcile(db) == 1
                row = await db.get(VpnConnections, a["id"])
                assert row.state == "error" and "AUTH_FAILED" in row.last_error and "credentials" in row.last_fix
                assert await S.reconcile(db) == 0
                await db.commit()
            # explicit disconnect: desired down, reconcile leaves it alone
            fake.up[a["id"]] = {"since": 1, "routes": ["10.10.0.0/16"], "handshake": 1}
            r = await c.post(f"/api/v1/vpn/connections/{a['id']}/disconnect", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["state"] == "disconnected" and r.json()["data"]["desired"] == "down"
            assert a["id"] not in fake.up
            async with get_async_session() as db:
                S._BACKOFF.clear()
                assert await S.reconcile(db) == 0
            r = await c.post(f"/api/v1/vpn/connections/{a['id']}/connect", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["state"] == "connected" and r.json()["data"]["desired"] == "up"
            # sidecar gone: connect → 503 with the fix; refresh marks the tunnel as error with the reason
            fake.reachable = False
            r = await c.post(f"/api/v1/vpn/connections/{a['id']}/connect", headers=env.H)
            assert r.status_code == 503 and "sentinel-vpn" in r.json()["detail"]
            async with get_async_session() as db:
                await S.refresh(db)
                await db.commit()
                row = await db.get(VpnConnections, a["id"])
                assert row.state == "error" and "sidecar unreachable" in row.last_error
            r = await c.get("/api/v1/vpn/connections", headers=env.H)
            assert r.json()["data"]["sidecar"]["reachable"] is False and "bash update.sh --enable-vpn" in r.json()["data"]["sidecar"]["error"]
            # Integrations section lists it as error with the sidecar item
            r = await c.get("/api/v1/integrations/summary", headers=env.H)
            sec = next(s for s in r.json()["data"]["sections"] if s["id"] == "vpn")
            assert sec["state"] == "error" and any(i["kind"] == "sidecar" for i in sec["items"]) and sec["page"] == "/app/vpn"
            # sidecar back (restarted, knows nothing): reconcile brings it up again
            fake.reachable = True
            fake.up.clear()
            S._BACKOFF.clear()
            async with get_async_session() as db:
                await S.refresh(db)
                assert await S.reconcile(db) == 1
                await db.commit()
                row = await db.get(VpnConnections, a["id"])
                assert row.state == "connected"
            r = await c.post("/api/v1/vpn/sidecar/check", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["health"]["kernel_wireguard"] is False
            # wrong token → clear message
            monkeypatch.setattr(__import__("core.settings", fromlist=["settings"]).settings, "vpn_control_token", "bad")
            r = await c.post("/api/v1/vpn/sidecar/check", headers=env.H)
            assert "VPN_CONTROL_TOKEN differs" in (r.json()["data"]["error"] or "")
            monkeypatch.setattr(__import__("core.settings", fromlist=["settings"]).settings, "vpn_control_token", "tok")
            # delete while connected disconnects first
            assert (await c.delete(f"/api/v1/vpn/connections/{a['id']}", headers=env.H)).status_code == 200
            assert a["id"] not in fake.up
            assert S.hint_for_host("10.10.0.9") is None
    _run(env, body, capsys)
