"""v9.13.0 - restart a WAF gateway node from the console, and its containers / logs over SSH
  * waf_engine/node_ssh: the fixed command lines (nothing typed reaches a shell), secrets replaced,
    and a REAL SSH connection against an SSH server started inside the test (asyncssh)
  * gateway/agent.py: the command `restart` (answer first, nginx stopped, program started again)
  * waf_engine/node_restart + /waf/admin/...: routes sync / cloud / ssh, the acknowledgement, the last
    healthy node, the outcome, audit

    cd src && WAF_IT_DB=1 python -m pytest tests/test_node_ops9130.py -q
"""
import asyncio
import importlib
import json
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"

from waf_engine import node_ssh as SSH  # noqa: E402

asyncssh = pytest.importorskip("asyncssh")

INSPECT = json.dumps([{"Name": "/sentinel-waf", "RestartCount": 3,
                       "State": {"Status": "running", "Running": True, "StartedAt": "2026-11-18T16:45:00Z", "ExitCode": 0, "OOMKilled": False,
                                 "Health": {"Status": "healthy"}},
                       "Config": {"Image": "guardlynx/waf-gateway:9.13.0",
                                  "Env": ["GUARDLYNX_URL=https://80.225.239.163:8000", "GATEWAY_TOKEN=glx_gw_SECRETSECRET", "NODE_NAME=Allatone-WAF-Cloud-01"],
                                  "Labels": {"api_secret": "hunter2"}},
                       "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}, "NetworkMode": "sentinel-waf-net"},
                       "Mounts": [{"Source": "/var/lib/sentinel-waf", "Destination": "/var/lib/sentinel-waf"}]}])
LOGS = ("2026-11-18T16:45:02Z 2026-11-18T16:45:02 [waf-gateway] RADIS WAF gateway 9.13.0 starting\n"
        "2026-11-18T16:45:12Z [waf-gateway] status failed: refused (https://80.225.239.163:8000) GATEWAY_TOKEN=glx_gw_SECRETSECRET\n")


def acc(**kw):
    d = dict(host="127.0.0.1", port=22, username="guardlynx", use_sudo=True, runtime="podman", container="sentinel-waf",
             host_key=None, host_key_fp=None, host_key_at=None, last_test_at=None, last_test_ok=None, last_test_error=None)
    d.update(kw)
    return SimpleNamespace(**d)


# ── the command lines ────────────────────────────────────────────────────────
def test_only_fixed_command_lines_and_nothing_typed_reaches_a_shell():
    a = acc()
    assert SSH.build("ps", a) == "sudo -n podman ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}'"
    assert SSH.build("logs", a, tail=50) == "sudo -n podman logs --timestamps --tail 50 sentinel-waf 2>&1"
    assert SSH.build("logs", a, container="other_1", tail=999999).startswith("sudo -n podman logs --timestamps --tail 2000 other_1")
    assert SSH.build("logs", a, tail="x").split("--tail ")[1].startswith("200 ")
    assert SSH.build("inspect", a) == "sudo -n podman inspect sentinel-waf"
    assert SSH.build("journal", a, unit="keepalived", tail=1) == "sudo -n journalctl -u keepalived -n 10 --no-pager -o short-iso 2>&1"
    assert SSH.build("restart", a) == "sudo -n podman restart sentinel-waf"
    d = acc(use_sudo=False, runtime="docker")
    assert SSH.build("ps", d).startswith("docker ps -a") and SSH.build("journal", d, unit="docker").startswith("journalctl -u docker")
    for bad in ("x; rm -rf /", "$(id)", "a b", "`id`", "-rf", "a|b", "x\nid", ""):
        with pytest.raises(SSH.SshError):
            SSH.build("logs", a, container=bad) if bad else SSH.build("journal", a, unit=bad)
        with pytest.raises(SSH.SshError):
            SSH.build("journal", a, unit=bad)
    for action in ("exec", "rm", "sh", "run", "bash -c id", ""):
        with pytest.raises(SSH.SshError):
            SSH.build(action, a)
    assert set(SSH.READ_ACTIONS) == {"ps", "logs", "inspect", "journal"} and "restart" not in SSH.READ_ACTIONS


def test_access_is_validated_and_root_is_refused():
    assert SSH.validate_access(" 10.0.0.5 ", 22, "guardlynx", "") == {"host": "10.0.0.5", "port": 22, "username": "guardlynx", "container": "sentinel-waf"}
    assert SSH.validate_access("waf-1.example.com", 2222, "opc", "sentinel-waf")["port"] == 2222
    for host, port, user, cont in (("10.0.0.5; id", 22, "u", "c"), ("", 22, "u", "c"), ("h", 0, "u", "c"), ("h", 70000, "u", "c"),
                                   ("h", 22, "Root User", "c"), ("h", 22, "u", "c d"), ("h", 22, "-oProxyCommand=x", "c")):
        with pytest.raises(SSH.SshError):
            SSH.validate_access(host, port, user, cont)
    with pytest.raises(SSH.SshError, match="root is not allowed"):
        SSH.validate_access("h", 22, "root", "c")


def test_secrets_are_replaced_before_anything_is_shown():
    assert "SECRETSECRET" not in SSH.redact(LOGS) and "GATEWAY_TOKEN=***" in SSH.redact(LOGS) and "status failed: refused" in SSH.redact(LOGS)
    assert SSH.redact('db_password: "p w"  API_KEY=abc next') == "db_password:***  API_KEY=*** next"
    v = SSH.inspect_view(INSPECT)
    s = v["summary"]
    assert s["name"] == "sentinel-waf" and s["status"] == "running" and s["restart_count"] == 3 and s["health"] == "healthy"
    assert s["restart_policy"] == "unless-stopped" and s["mounts"] == ["/var/lib/sentinel-waf -> /var/lib/sentinel-waf"]
    assert "GATEWAY_TOKEN=***" in s["env"] and "NODE_NAME=Allatone-WAF-Cloud-01" in s["env"]
    assert "SECRETSECRET" not in json.dumps(v) and "hunter2" not in json.dumps(v) and "80.225.239.163" in v["json"]
    assert SSH.inspect_view("Error: no such object")["summary"] is None
    assert SSH.ps_rows("sentinel-waf|guardlynx/waf:9.13.0|Up 2 hours (healthy)\nbad line\nx|img|Exited (1) 3 days ago") == [
        {"name": "sentinel-waf", "image": "guardlynx/waf:9.13.0", "status": "Up 2 hours (healthy)"},
        {"name": "x", "image": "img", "status": "Exited (1) 3 days ago"}]
    lines = SSH.setup_lines("guardlynx", "ssh-ed25519 AAAA guardlynx-console")
    assert "authorized_keys" in lines and "NOPASSWD" in lines and "restart sentinel-waf" in lines and "ALL=(ALL)" not in lines
    assert lines.startswith("# bash, as root, on the gateway host")


# ── a real SSH connection ────────────────────────────────────────────────────
class Host:
    """An SSH server inside the test: it accepts one public key and answers the command lines."""

    def __init__(self, sudo_ok=True, runtime="podman"):
        self.commands, self.sudo_ok, self.runtime, self.restarted = [], sudo_ok, runtime, 0

    def answer(self, cmd: str):
        self.commands.append(cmd)
        if "sudo -n" in cmd and not self.sudo_ok:
            return "", "sudo: a password is required\n", 1
        if cmd.startswith("for r in podman docker"):
            return f"found:{self.runtime}\n", "", 0
        if " ps -a" in cmd:
            return "sentinel-waf|guardlynx/waf-gateway:9.13.0|Up 3 hours (healthy)\n", "", 0
        if " logs " in cmd:
            if "nothere" in cmd:
                return "Error: no container with name or ID \"nothere\" found: no such container\n", "", 125
            return LOGS, "", 0
        if " inspect " in cmd:
            return INSPECT, "", 0
        if "journalctl" in cmd:
            return "2026-11-18T22:15:00+0530 host keepalived[1]: Entering BACKUP STATE\n", "", 0
        if " restart " in cmd:
            self.restarted += 1
            return "sentinel-waf\n", "", 0
        return "", "unknown\n", 127

    async def start(self, public_key: str):
        self.key = asyncssh.generate_private_key("ssh-ed25519")

        def proc(p):
            out, err, code = self.answer(p.command or "")
            p.stdout.write(out)
            p.stderr.write(err)
            p.exit(code)
        self.srv = await asyncssh.listen("127.0.0.1", 0, server_host_keys=[self.key], process_factory=proc,
                                         authorized_client_keys=asyncssh.import_authorized_keys(public_key))
        self.port = self.srv.sockets[0].getsockname()[1]
        return self

    def stop(self):
        self.srv.close()


def test_a_real_ssh_connection_host_key_and_failures():
    async def go():
        me, other = SSH.generate_identity(), SSH.generate_identity()
        assert me["public_key"].startswith("ssh-ed25519 ") and me["fingerprint"].startswith("SHA256:") and "PRIVATE KEY" in me["private"]
        ident = SimpleNamespace(private_enc="x")
        import utils.crypto as CR
        real = CR.decrypt
        CR.decrypt = lambda _: me["private"]
        h = await Host().start(me["public_key"])
        try:
            a = acc(port=h.port)
            with pytest.raises(SSH.SshError, match="press Test first"):          # no host key stored yet: nothing is run
                await SSH.run(a, me["private"], SSH.build("ps", a))
            t = await SSH.test(None, a, ident)
            assert t == {"ok": True, "note": None, "runtime": "podman", "host_key_fingerprint": h.key.get_fingerprint("sha256"),
                         "host_key_first_seen": True, "container_found": True}
            assert a.host_key.startswith("ssh-ed25519 ") and a.last_test_ok is True
            r = await SSH.run(a, me["private"], SSH.build("ps", a))
            assert r["exit"] == 0 and SSH.ps_rows(r["out"])[0]["name"] == "sentinel-waf"
            r = await SSH.run(a, me["private"], SSH.build("logs", a, container="nothere"))
            assert "no container of that name" in SSH.command_failure("logs", a, r)
            # another key is refused, with what to do
            with pytest.raises(SSH.SshError, match="refused the console's key for user guardlynx"):
                await SSH.run(a, other["private"], SSH.build("ps", a))
            # the same address answers with another host key: refused
            h.stop()
            h2 = Host()
            h2.key = None
            key2 = asyncssh.generate_private_key("ssh-ed25519")
            srv2 = await asyncssh.listen("127.0.0.1", h.port, server_host_keys=[key2], process_factory=lambda p: p.exit(0),
                                         authorized_client_keys=asyncssh.import_authorized_keys(me["public_key"]))
            try:
                with pytest.raises(SSH.SshError) as e:
                    await SSH.run(a, me["private"], SSH.build("ps", a))
                assert e.value.code == "host_key" and "Forget the host key" in str(e.value)
            finally:
                srv2.close()
                await srv2.wait_closed()
            # nothing listens: a sentence, not a traceback
            with pytest.raises(SSH.SshError) as e:
                await SSH.run(a, me["private"], SSH.build("ps", a))
            assert e.value.code in ("refused", "network") and "127.0.0.1" in str(e.value)
            # sudo asks for a password: Test says so and the action explains it
            h3 = await Host(sudo_ok=False, runtime="docker").start(me["public_key"])
            try:
                b = acc(port=h3.port)
                t = await SSH.test(None, b, ident)
                assert t["ok"] is False and "may not use sudo without a password" in t["note"] and b.host_key and b.last_test_ok is False
                r = await SSH.run(b, me["private"], SSH.build("ps", b))
                assert "may not run this without a password" in SSH.command_failure("ps", b, r)
            finally:
                h3.stop()
            # first contact with a wrong key: the host answered, so its key is kept, and the test failed
            h4 = await Host().start(other["public_key"])
            try:
                c = acc(port=h4.port)
                with pytest.raises(SSH.SshError, match="authorized_keys"):
                    await SSH.test(None, c, ident)
                assert c.last_test_ok is False and c.host_key
            finally:
                h4.stop()
        finally:
            CR.decrypt = real
    asyncio.run(go())


# ── the gateway agent ────────────────────────────────────────────────────────
def test_gateway_restart_command_answers_first_then_starts_again(tmp_path, monkeypatch):
    GW = os.path.join(os.path.dirname(SRC), "gateway")
    sys.path.insert(0, GW)
    for k, v in (("CONF_DIR", "sentinel"), ("STATE_DIR", "state"), ("LOG_DIR", "logs"), ("NODE_DIR", "node")):
        monkeypatch.setenv(k, str(tmp_path / v))
    monkeypatch.setenv("GUARDLYNX_URL", "http://10.0.0.20:8000")
    sys.modules.pop("agent", None)
    a = importlib.import_module("agent")
    assert a.AGENT_VERSION == "9.14.0"
    order, running = [], {"v": True}
    monkeypatch.setattr(a, "nginx", lambda *args: (order.append("nginx " + " ".join(args)), running.update(v=False), (0, ""))[2])
    monkeypatch.setattr(a, "nginx_running", lambda: running["v"])
    monkeypatch.setattr(a, "glog", lambda *x, **k: None)
    monkeypatch.setattr(a, "log", lambda *x: None)
    monkeypatch.setattr(a, "save_spool", lambda: order.append("spool"))
    monkeypatch.setattr(a, "save_log_spool", lambda force=False: None)
    monkeypatch.setattr(a, "_EXEC", lambda exe, argv: order.append(("exec", exe, argv[1])))
    a.CMD_RESULTS.clear(); a.CMD_ACKED.clear(); a.CMD_SEEN.clear()
    done = []
    real = a.restart_self
    monkeypatch.setattr(a, "restart_self", lambda cid, hard=False: done.append(real(cid, wait=3.0, pause=0.0, hard=hard)))
    a.run_command({"id": "c1", "cmd": "restart", "reason": "console: admin@example.com"})
    res = list(a.CMD_RESULTS)
    assert res[0]["id"] == "c1" and res[0]["ok"] is True and "restarting" in res[0]["output"]
    time.sleep(0.5)
    assert order == []                                   # the console does not have the answer yet: nothing is stopped
    a.CMD_ACKED.append("c1")
    for _ in range(40):
        if done:
            break
        time.sleep(0.1)
    assert done and order[0] == "spool" and order[1] == "nginx -s quit" and order[2][0] == "exec" and order[2][2].endswith("gateway/agent.py")
    assert a.STATE["stop"] is True
    a.run_command({"id": "c1", "cmd": "restart"})          # the same command twice is run once
    assert len(a.CMD_RESULTS) == 1
    sys.modules.pop("agent", None)


# ── the API ──────────────────────────────────────────────────────────────────
def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@v9130.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_restart_routes_acknowledgement_outcome_and_remote_logs(monkeypatch):
    import httpx
    from cloud import multicloud as MC
    from cloud import provision as PV
    tag = uuid.uuid4().hex[:6]
    now = datetime.now(timezone.utc)
    cloud_calls = []

    async def linode(c, method, path, body=None, op="", x_filter=None):
        cloud_calls.append((method, path))
        return {}

    class FakeMc:
        pass

    async def client_for(acct):
        return FakeMc()

    class FakeOci:
        async def instance_action(self, iid, action, retry_token=None):
            cloud_calls.append(("oci", iid, action))
            if iid == "ocid1.instance.fail":
                from cloud import oci
                raise oci.OciError(409, "IncorrectState", "the instance is being terminated")
            return {}

    async def oci_client(self, account_id):
        return FakeOci()
    monkeypatch.setattr(MC, "_linode", linode)
    monkeypatch.setattr(MC, "client_for", client_for)
    monkeypatch.setattr(PV.Ctx, "client", oci_client)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import select
        from models.audit_log_model import AuditLogs
        from models.cloud_model import WafCloudNodes
        from models.cloudmon_model import CloudMonAccounts
        from models.waf_gateway_model import WafGatewayGroups as G, WafGatewayLogs
        from models.waf_model import WafGateways as W
        from models.waf_ops_model import WafNodeAccess, WafNodeRestarts
        await create_db_and_tables()
        A, V = _tok(), _tok("viewer")

        def gw(name, grp, version="9.13.0", seen=0, **kw):
            return W(name=f"{name}-{tag}", token_sha256=uuid.uuid4().hex + uuid.uuid4().hex, status="online", group_id=grp,
                     agent_version=version, last_seen=now - timedelta(seconds=seen) if seen is not None else None,
                     node={"started_at": "2026-11-18T10:00:00Z"}, **kw)

        async with get_async_session() as db:
            acct = CloudMonAccounts(provider="linode", name=f"lin-{tag}")
            grp, solo = G(name=f"cloud-{tag}", mode="active_active"), G(name=f"solo-{tag}", mode="active_active")
            db.add_all([acct, grp, solo])
            await db.commit()
            n1, n2 = gw("n1", grp.id), gw("n2", grp.id)
            old = gw("old", grp.id, version="9.6.3")
            off_lin = gw("offlin", grp.id, seen=7200, last_error="refused")
            off_oci = gw("offoci", grp.id, seen=7200)
            off_bad = gw("offbad", grp.id, seen=7200)
            off_self = gw("offself", grp.id, seen=7200)
            only = gw("only", solo.id)
            parked = gw("parked", grp.id, seen=7200, standby=True)
            db.add_all([n1, n2, old, off_lin, off_oci, off_bad, off_self, only, parked])
            await db.commit()
            db.add_all([
                WafCloudNodes(mode="automatic", gateway_id=off_lin.id, state="done", instance_ocid="4711", provider="linode",
                              cm_account_id=acct.id, provider_spec={"region": "in-maa"}, public_ip="172.105.1.9"),
                WafCloudNodes(mode="automatic", gateway_id=off_oci.id, state="done", instance_ocid="ocid1.instance.ok", account_id=1),
                WafCloudNodes(mode="automatic", gateway_id=off_bad.id, state="done", instance_ocid="ocid1.instance.fail", account_id=1),
                WafCloudNodes(mode="manual", gateway_id=off_self.id, state="done", public_ip="203.0.113.7")])
            await db.commit()
            ids = {k: g.id for k, g in dict(n1=n1, n2=n2, old=old, lin=off_lin, oci=off_oci, bad=off_bad, self=off_self, only=only, parked=parked).items()}
            names = {k: g.name for k, g in dict(n1=n1, lin=off_lin, only=only).items()}

        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        host = None
        try:
            # ---- not an admin
            for call in (c.get(f"/waf/admin/nodes/{ids['n1']}/restart-plan", headers=V), c.get("/waf/admin/ssh-identity", headers=V),
                         c.post(f"/waf/admin/nodes/{ids['n1']}/restart", headers=V, json={"acknowledged": True}),
                         c.post(f"/waf/admin/nodes/{ids['n1']}/remote", headers=V, json={"action": "ps"}), c.get("/waf/admin/restarts", headers=V)):
                assert (await call).status_code == 403
            assert (await c.get("/waf/admin/nodes/999999999/restart-plan", headers=A)).status_code == 404

            # ---- a connected node: through its own connection, acknowledged
            p = (await c.get(f"/waf/admin/nodes/{ids['n1']}/restart-plan", headers=A)).json()["data"]
            by = {r["route"]: r for r in p["routes"]}
            assert p["chosen"] == "sync" and by["sync"]["available"] and not by["cloud"]["available"] and not by["ssh"]["available"]
            assert "not a virtual machine RADIS created" in by["cloud"]["why_not"] and "SSH access to this host is not set up" in by["ssh"]["why_not"]
            assert p["last_healthy"] is False and f"n2-{tag}" in p["healthy_peers"] and "drops the connections" in p["acknowledge"]
            assert "sudo podman restart sentinel-waf" in p["host_commands"] and p["host_commands"].startswith("# bash, on the gateway host")
            r = await c.post(f"/waf/admin/nodes/{ids['n1']}/restart", headers=A, json={})
            assert r.status_code == 400 and "acknowledged" in r.text
            async with get_async_session() as db:
                assert not (await db.get(W, ids["n1"])).pending_commands
            r = await c.post(f"/waf/admin/nodes/{ids['n1']}/restart", headers=A, json={"acknowledged": True})
            assert r.status_code == 202, r.text
            rs = r.json()["data"]["restart"]
            assert rs["route"] == "sync" and rs["state"] == "sent" and rs["actor"] == "super_admin@v9130.test" and rs["status_before"] == "online"
            async with get_async_session() as db:
                g = await db.get(W, ids["n1"])
                cmd = g.pending_commands[-1]
                assert cmd["cmd"] == "restart" and "super_admin@v9130.test" in cmd["reason"]
                au = (await db.execute(select(AuditLogs).where(AuditLogs.action == "waf.gateway.restart", AuditLogs.target_id == names["n1"]))).scalars().all()
                assert len(au) == 1 and au[0].detail["route"] == "sync" and au[0].detail["acknowledged"] is True and au[0].detail["last_healthy"] is False
                lg = (await db.execute(select(WafGatewayLogs).where(WafGatewayLogs.gateway_id == ids["n1"]))).scalars().all()
                assert any("restart asked from the console by super_admin@v9130.test" in x.message for x in lg)
            # a second one while the first is under way
            assert (await c.post(f"/waf/admin/nodes/{ids['n1']}/restart", headers=A, json={"acknowledged": True})).status_code == 409
            lst = (await c.get("/waf/admin/restarts", headers=A, params={"node_id": ids["n1"]})).json()["data"]
            assert lst[0]["state"] == "sent" and "waiting" in lst[0]["outcome"]
            # the node reports again with the SAME start time: not back yet
            async with get_async_session() as db:
                g = await db.get(W, ids["n1"]); g.last_seen = datetime.now(timezone.utc)
                await db.commit()
            assert (await c.get("/waf/admin/restarts", headers=A, params={"node_id": ids["n1"]})).json()["data"][0]["state"] == "sent"
            # ... and then with a new start time: back
            async with get_async_session() as db:
                g = await db.get(W, ids["n1"])
                g.node = {"started_at": "2026-11-19T16:00:07Z"}; g.last_seen = datetime.now(timezone.utc) + timedelta(seconds=31)
                await db.commit()
            b = (await c.get("/waf/admin/restarts", headers=A, params={"node_id": ids["n1"]})).json()["data"][0]
            assert b["state"] == "back" and 28 <= b["took_s"] <= 36 and b["outcome"].startswith("back after") and "longer" not in b["outcome"]

            # ---- the gateway refuses (a result with ok false) -> failed
            await c.post(f"/waf/admin/nodes/{ids['n2']}/restart", headers=A, json={"acknowledged": True})
            async with get_async_session() as db:
                g = await db.get(W, ids["n2"])
                g.command_results = [{"id": g.pending_commands[-1]["id"], "cmd": "restart", "ok": False, "output": "unknown command restart"}]
                await db.commit()
            f = (await c.get("/waf/admin/restarts", headers=A, params={"node_id": ids["n2"]})).json()["data"][0]
            assert f["state"] == "failed" and "unknown command restart" in f["error"]

            # ---- an older gateway: said so, nothing is queued
            p = (await c.get(f"/waf/admin/nodes/{ids['old']}/restart-plan", headers=A)).json()["data"]
            assert p["chosen"] is None and "needs 9.13.0" in p["routes"][0]["why_not"] and "update-gateway.sh" in p["routes"][0]["why_not"]
            r = await c.post(f"/waf/admin/nodes/{ids['old']}/restart", headers=A, json={"acknowledged": True})
            assert r.status_code == 400 and "no route can reach this node" in r.text and "host commands" in r.text

            # ---- the only healthy node of its group
            p = (await c.get(f"/waf/admin/nodes/{ids['only']}/restart-plan", headers=A)).json()["data"]
            assert p["last_healthy"] is True and "only healthy node" in p["acknowledge"] and "NOTHING serves them" in p["acknowledge"]
            r = await c.post(f"/waf/admin/nodes/{ids['only']}/restart", headers=A, json={"acknowledged": True})
            assert r.status_code == 202 and r.json()["data"]["restart"]["last_healthy"] is True
            async with get_async_session() as db:
                au = (await db.execute(select(AuditLogs).where(AuditLogs.action == "waf.gateway.restart", AuditLogs.target_id == names["only"]))).scalars().one()
                assert au.detail["last_healthy"] is True

            # ---- offline cloud nodes: the virtual machine is restarted
            p = (await c.get(f"/waf/admin/nodes/{ids['lin']}/restart-plan", headers=A)).json()["data"]
            by = {r["route"]: r for r in p["routes"]}
            assert p["node"]["status"] == "offline" and p["chosen"] == "cloud" and by["cloud"]["provider"] == "linode"
            assert "not connected to the console" in by["sync"]["why_not"] and "is offline and serves nothing now" in p["acknowledge"]
            r = await c.post(f"/waf/admin/nodes/{ids['lin']}/restart", headers=A, json={"acknowledged": True})
            assert r.status_code == 202 and ("POST", "/linode/instances/4711/reboot") in cloud_calls
            rs = r.json()["data"]["restart"]
            assert rs["route"] == "cloud" and rs["provider"] == "linode" and rs["error_before"] == "refused" and "Linode 4711" in rs["provider_said"] and rs["what"] == "restart"
            r = await c.post(f"/waf/admin/nodes/{ids['oci']}/restart", headers=A, json={"acknowledged": True})
            assert r.status_code == 202 and ("oci", "ocid1.instance.ok", "SOFTRESET") in cloud_calls
            r = await c.post(f"/waf/admin/nodes/{ids['bad']}/restart", headers=A, json={"acknowledged": True})
            assert r.status_code == 502 and "the cloud refused the restart" in r.text and "being terminated" in r.text
            async with get_async_session() as db:
                assert not (await db.execute(select(WafNodeRestarts).where(WafNodeRestarts.gateway_id == ids["bad"]))).scalars().all()
                au = (await db.execute(select(AuditLogs).where(AuditLogs.action == "waf.gateway.restart", AuditLogs.outcome == "failure"))).scalars().all()
                assert any("being terminated" in (x.detail or {}).get("error", "") for x in au)
            # a sync restart cannot be chosen for an offline node
            r = await c.post(f"/waf/admin/nodes/{ids['lin']}/restart", headers=A, json={"acknowledged": True, "route": "sync"})
            assert r.status_code in (400, 409)
            # not back in time
            async with get_async_session() as db:
                row = (await db.execute(select(WafNodeRestarts).where(WafNodeRestarts.gateway_id == ids["oci"]))).scalars().one()
                row.requested_at = datetime.now(timezone.utc) - timedelta(minutes=16)
                await db.commit()
            nb = (await c.get("/waf/admin/restarts", headers=A, params={"node_id": ids["oci"]})).json()["data"][0]
            assert nb["state"] == "not_back" and nb["outcome"] == "NOT back" and "15 minutes" in nb["error"]

            # ---- a stopped standby is not restarted
            r = await c.post(f"/waf/admin/nodes/{ids['parked']}/restart", headers=A, json={"acknowledged": True})
            assert r.status_code == 400 and "off on purpose" in r.text

            # ---- a self-managed offline node: nothing reaches it until SSH is set up
            p = (await c.get(f"/waf/admin/nodes/{ids['self']}/restart-plan", headers=A)).json()["data"]
            assert p["chosen"] is None
            ac = (await c.get(f"/waf/admin/nodes/{ids['self']}/access", headers=A)).json()["data"]
            assert ac["access"] is None and ac["suggested_host"] == "203.0.113.7" and "keepalived" in ac["units"]
            r = await c.post(f"/waf/admin/nodes/{ids['self']}/remote", headers=A, json={"action": "ps"})
            assert r.status_code == 400 and "not set up" in r.text
            for bad in ({"host": "h", "username": "root"}, {"host": "h; id", "username": "u"}, {"host": "h", "username": "u", "container": "a b"}):
                assert (await c.put(f"/waf/admin/nodes/{ids['self']}/access", headers=A, json=bad)).status_code == 400

            # the console's key: created with the first access, the private half never leaves
            r = await c.post("/waf/admin/ssh-identity", headers=A, json={})
            idn = r.json()["data"]["identity"]
            assert idn["public_key"].startswith("ssh-ed25519 ") and idn["fingerprint"].startswith("SHA256:")
            assert "PRIVATE" not in r.text and "private" not in json.dumps(idn)
            again = (await c.post("/waf/admin/ssh-identity", headers=A, json={})).json()["data"]["identity"]
            assert again["fingerprint"] == idn["fingerprint"]                    # not made twice
            g = (await c.get("/waf/admin/ssh-identity", headers=A, params={"username": "opc"})).json()["data"]
            assert idn["public_key"] in g["setup"] and "/home/opc/.ssh/authorized_keys" in g["setup"] and "PRIVATE" not in json.dumps(g)

            host = await Host().start(idn["public_key"])
            r = await c.put(f"/waf/admin/nodes/{ids['self']}/access", headers=A, json={"host": "127.0.0.1", "port": host.port, "username": "guardlynx"})
            assert r.status_code == 200 and r.json()["data"]["access"]["ready"] is False
            assert (await c.post(f"/waf/admin/nodes/{ids['self']}/remote", headers=A, json={"action": "ps"})).json()["data"]["error"].startswith("this host was not tested yet")
            t = (await c.post(f"/waf/admin/nodes/{ids['self']}/access/test", headers=A)).json()["data"]
            assert t["ok"] is True and t["runtime"] == "podman" and t["host_key_first_seen"] is True and t["access"]["ready"] is True

            # ---- read-only actions
            d = (await c.post(f"/waf/admin/nodes/{ids['self']}/remote", headers=A, json={"action": "ps"})).json()["data"]
            assert d["ok"] and d["containers"][0] == {"name": "sentinel-waf", "image": "guardlynx/waf-gateway:9.13.0", "status": "Up 3 hours (healthy)"}
            d = (await c.post(f"/waf/admin/nodes/{ids['self']}/remote", headers=A, json={"action": "logs", "tail": 50})).json()["data"]
            assert d["ok"] and d["tail"] == 50 and d["lines"] == 2 and "status failed: refused" in d["text"] and "SECRETSECRET" not in d["text"]
            assert host.commands[-1] == "sudo -n podman logs --timestamps --tail 50 sentinel-waf 2>&1"
            d = (await c.post(f"/waf/admin/nodes/{ids['self']}/remote", headers=A, json={"action": "inspect"})).json()["data"]
            assert d["ok"] and d["summary"]["restart_count"] == 3 and "SECRETSECRET" not in json.dumps(d)
            d = (await c.post(f"/waf/admin/nodes/{ids['self']}/remote", headers=A, json={"action": "journal", "unit": "keepalived"})).json()["data"]
            assert d["ok"] and "Entering BACKUP STATE" in d["text"]
            d = (await c.post(f"/waf/admin/nodes/{ids['self']}/remote", headers=A, json={"action": "logs", "container": "nothere"})).json()["data"]
            assert d["ok"] is False and "no container of that name" in d["error"]
            n = len(host.commands)
            for bad in ({"action": "restart"}, {"action": "exec"}, {"action": "logs", "container": "x; id"}, {"action": "journal", "unit": "$(id)"},
                        {"action": "journal"}):
                assert (await c.post(f"/waf/admin/nodes/{ids['self']}/remote", headers=A, json=bad)).status_code in (400, 422)
            assert len(host.commands) == n and host.restarted == 0               # nothing of that reached the host
            async with get_async_session() as db:
                au = (await db.execute(select(AuditLogs).where(AuditLogs.action == "waf.gateway.remote"))).scalars().all()
                mine = [x for x in au if (x.detail or {}).get("host") == "127.0.0.1" and tag in (x.target_id or "")]
                assert {x.detail["action"] for x in mine} == {"ps", "logs", "inspect", "journal"}
                assert all("status failed" not in json.dumps(x.detail) and "GATEWAY_TOKEN" not in json.dumps(x.detail) for x in mine)

            # ---- now the offline self-managed node has a route: the container is restarted over SSH
            p = (await c.get(f"/waf/admin/nodes/{ids['self']}/restart-plan", headers=A)).json()["data"]
            assert p["chosen"] == "ssh" and "podman restart sentinel-waf" in {r["route"]: r for r in p["routes"]}["ssh"]["does"]
            assert (await c.post(f"/waf/admin/nodes/{ids['self']}/restart", headers=A, json={})).status_code == 400 and host.restarted == 0
            r = await c.post(f"/waf/admin/nodes/{ids['self']}/restart", headers=A, json={"acknowledged": True})
            assert r.status_code == 202 and host.restarted == 1 and host.commands[-1] == "sudo -n podman restart sentinel-waf"
            assert r.json()["data"]["restart"]["route"] == "ssh"

            # ---- the host key changed: refused until it is forgotten on purpose
            port = host.port
            host.stop(); await host.srv.wait_closed()
            host = Host()
            host.key = asyncssh.generate_private_key("ssh-ed25519")
            host.srv = await asyncssh.listen("127.0.0.1", port, server_host_keys=[host.key],
                                             process_factory=lambda pr: (pr.stdout.write("found:docker\n"), pr.exit(0)),
                                             authorized_client_keys=asyncssh.import_authorized_keys(idn["public_key"]))
            d = (await c.post(f"/waf/admin/nodes/{ids['self']}/remote", headers=A, json={"action": "ps"})).json()["data"]
            assert d["ok"] is False and d["code"] == "host_key"
            assert (await c.post(f"/waf/admin/nodes/{ids['self']}/access/forget-host-key", headers=A, json={})).status_code == 400
            assert (await c.post(f"/waf/admin/nodes/{ids['self']}/access/forget-host-key", headers=A, json={"acknowledged": True})).status_code == 200
            t = (await c.post(f"/waf/admin/nodes/{ids['self']}/access/test", headers=A)).json()["data"]
            assert t["ok"] is True and t["runtime"] == "docker" and t["host_key_first_seen"] is True

            # ---- replacing the console's key: super admin, acknowledged; every host must be tested again
            assert (await c.post("/waf/admin/ssh-identity", headers=_tok("admin"), json={"replace": True, "acknowledged": True})).status_code == 403
            assert (await c.post("/waf/admin/ssh-identity", headers=A, json={"replace": True})).status_code == 400
            new = (await c.post("/waf/admin/ssh-identity", headers=A, json={"replace": True, "acknowledged": True})).json()["data"]["identity"]
            assert new["fingerprint"] != idn["fingerprint"]
            ac = (await c.get(f"/waf/admin/nodes/{ids['self']}/access", headers=A)).json()["data"]
            assert ac["access"]["ready"] is False and "key was replaced" in ac["access"]["last_test_error"] and new["public_key"] in ac["setup"]
            assert (await c.delete(f"/waf/admin/nodes/{ids['self']}/access", headers=A)).status_code == 200
            async with get_async_session() as db:
                assert not (await db.execute(select(WafNodeAccess).where(WafNodeAccess.gateway_id == ids["self"]))).scalars().all()
        finally:
            if host is not None:
                host.srv.close()
            await c.aclose()
            from sqlalchemy import delete                 # leave no online gateway behind for the other tests
            async with get_async_session() as db:
                gids = list(ids.values())
                await db.execute(delete(WafNodeRestarts).where(WafNodeRestarts.gateway_id.in_(gids)))
                await db.execute(delete(WafNodeAccess).where(WafNodeAccess.gateway_id.in_(gids)))
                await db.execute(delete(WafCloudNodes).where(WafCloudNodes.gateway_id.in_(gids)))
                await db.execute(delete(W).where(W.id.in_(gids)))
                await db.execute(delete(G).where(G.name.in_([f"cloud-{tag}", f"solo-{tag}"])))
                await db.commit()
    asyncio.run(go())


def test_cloud_reboot_calls(monkeypatch):
    from cloud import multicloud as MC
    calls = []

    class C:
        async def request(self, method, url, **kw):
            calls.append((method, url.split("?")[0]))
            return {}

    async def aws(c, service, region, action, params, version):
        calls.append((action, region, params))

    async def lin(c, method, path, body=None, op="", x_filter=None):
        calls.append((method, path))
    monkeypatch.setattr(MC, "_aws", aws)
    monkeypatch.setattr(MC, "_linode", lin)

    async def go():
        assert "i-0abc" in await MC.reboot(C(), "aws", {"region": "ap-south-1"}, "i-0abc", {})
        await MC.reboot(C(), "azure", {}, "/subscriptions/s/resourceGroups/r/providers/Microsoft.Compute/virtualMachines/vm1", {})
        await MC.reboot(C(), "gcp", {"project": "p", "zone": "asia-south1-a"}, "vm1", {})
        await MC.reboot(C(), "linode", {}, "4711", {})
        with pytest.raises(MC.CloudError):
            await MC.reboot(C(), "other", {}, "x", {})
    asyncio.run(go())
    assert calls[0] == ("RebootInstances", "ap-south-1", {"InstanceId.1": "i-0abc"})
    assert calls[1][0] == "POST" and calls[1][1].endswith("/virtualMachines/vm1/restart")
    assert calls[2][0] == "POST" and calls[2][1].endswith("/projects/p/zones/asia-south1-a/instances/vm1/reset")
    assert calls[3] == ("POST", "/linode/instances/4711/reboot")
