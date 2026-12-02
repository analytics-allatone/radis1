"""v9.15.1
  * update-gateway.sh on a host where systemd runs the gateway (after a reboot): the container is created
    with --rm, so stopping it removes it - the report "Error: no container with name or ID sentinel-waf
    found / could not stop the running gateway". The REAL script, run by bash, against stand-ins for
    podman and systemctl that behave that way.
  * SSH with the key that was attached when the gateway machine was created: its private half is stored
    encrypted, checked against the public key, never returned; the update button prepares the host itself.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_v9151.py -q
"""
import asyncio
import io
import json
import os
import subprocess
import sys
import tarfile
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
GW = os.path.join(os.path.dirname(SRC), "gateway")
DB = os.getenv("WAF_IT_DB") == "1"

FAKE_CT = r'''#!/bin/bash
# stand-in for podman: containers are files in $FAKE (content = the version they run)
F=$FAKE; echo "podman $*" >> "$F/calls"
fmt=""; args=()
while [ $# -gt 0 ]; do case "$1" in -f) fmt="${2:-}"; shift; [ $# -gt 0 ] && shift;; -t|--tail) shift; [ $# -gt 0 ] && shift;; *) args+=("$1"); shift;; esac; done
set -- "${args[@]}"
case "$1" in
  --version) echo "podman version 4.9.4";;
  info|build|image) exit 0;;
  inspect) [ -f "$F/c_$2" ] || { echo "Error: no such object: \"$2\"" >&2; exit 125; }
    case "$fmt" in *PODMAN_SYSTEMD_UNIT*) cat "$F/label" 2>/dev/null;; *.HostConfig.AutoRemove*) cat "$F/autorm";; *.State.Running*) echo true;; *.Config.Image*) echo "localhost/sentinel-waf-gateway:latest";;
      *.Image*) echo "sha256old0123456789";; *) echo "{}";; esac;;
  exec) [ -f "$F/c_$2" ] || exit 125
    case "$3" in cat) cat "$F/c_$2";; curl) [ ! -f "$F/unhealthy" ];; *) exit 0;; esac;;
  logs) echo "[waf-gateway] applied configuration v412";;
  stop) [ -f "$F/c_$1" ] || [ -f "$F/c_$2" ] || { echo "Error: no container with name or ID \"$2\" found: no such container" >&2; exit 125; }
    { [ "$(cat "$F/autorm")" = true ] || [ -f "$F/vanishes" ]; } && rm -f "$F/c_$2"; exit 0;;
  rename) [ -f "$F/c_$2" ] || { echo "Error: no container with name or ID \"$2\" found: no such container" >&2; exit 125; }; mv "$F/c_$2" "$F/c_$3";;
  rm) for n in "$@" "$fmt"; do [ -n "$n" ] && rm -f "$F/c_$n"; done; exit 0;;       # (rm -f NAME: the name landed in $fmt)
  start) [ -f "$F/c_$2" ] || exit 125;;
  *) exit 0;;
esac
'''
FAKE_SYSTEMCTL = r'''#!/bin/bash
F=$FAKE; echo "systemctl $*" >> "$F/calls"
case "$1" in
  is-active) if [ -f "$F/unit_active" ]; then echo active; else echo inactive; exit 3; fi;;
  stop) rm -f "$F/unit_active" "$F/c_sentinel-waf";;                       # ExecStopPost: podman rm
  start) [ -f "$F/unit_broken" ] && exit 1; grep -q "Image=old" /dev/null 2>&1; echo 9.13.0 > "$F/c_sentinel-waf"; touch "$F/unit_active";;
  *) exit 0;;
esac
'''


def _host(tmp_path, managed: bool, new_setup_ok: bool = True):
    """A gateway host: the real update-gateway.sh (only its two fixed folders moved into the test folder)."""
    fake, gwdir, work, etc, unitdir = (tmp_path / n for n in ("fake", "gateway", "work", "etc", "units"))
    for d in (fake, gwdir, work, etc, unitdir, tmp_path / "bin"):
        d.mkdir()
    for name, body in (("podman", FAKE_CT), ("docker", FAKE_CT), ("systemctl", FAKE_SYSTEMCTL)):
        p = tmp_path / "bin" / name
        p.write_text(body); p.chmod(0o755)
    (fake / "c_sentinel-waf").write_text("9.13.0\n")
    (fake / "autorm").write_text("true\n" if managed else "false\n")
    if managed:
        (fake / "unit_active").write_text("")
        (unitdir / "container-sentinel-waf.service").write_text("[Service]\nExecStart=podman run --rm --replace --name sentinel-waf old\n")
    script = open(os.path.join(GW, "update-gateway.sh")).read()
    assert "CONF_FILE=/etc/sentinel-waf/gateway.env" in script and "WORK=/var/lib/sentinel-waf-update" in script and "/etc/systemd/system/$UNIT" in script
    script = (script.replace("CONF_FILE=/etc/sentinel-waf/gateway.env", f"CONF_FILE={etc}/gateway.env").replace("WORK=/var/lib/sentinel-waf-update", f"WORK={work}")
              .replace("/etc/systemd/system/$UNIT", f"{unitdir}/$UNIT"))
    (gwdir / "update-gateway.sh").write_text(script)
    (etc / "gateway.env").write_text(f"URL=http://127.0.0.1:1\nTOKEN=glx_gw_x\nGATEWAY_DIR={gwdir}\n")
    # the host's own (old) setup-waf.sh: the roll-back of last resort starts the old image with it
    (gwdir / "setup-waf.sh").write_text('#!/bin/bash\necho "host-setup $*" >> "$FAKE/calls"\n[ -f "$FAKE/host_setup_fails" ] && exit 1\necho 9.13.0 > "$FAKE/c_sentinel-waf"\n')
    # the new package: the real agent.py (its version) and Dockerfile, a setup-waf.sh that starts the new container - or fails
    new_version = [ln.split('"')[1] for ln in open(os.path.join(GW, "agent.py"), encoding="utf-8") if ln.startswith("AGENT_VERSION")][0]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name in ("agent.py", "Dockerfile", "mmdb.py", "glx_captcha.py", "glx_captcha_server.py", "update-gateway.sh"):
            t.add(os.path.join(GW, name), arcname=f"gateway/{name}")
        body = ('#!/bin/bash\necho "new-setup $*" >> "$FAKE/calls"\n' + (f'echo {new_version} > "$FAKE/c_sentinel-waf"\n' if new_setup_ok else 'echo "   ✘ port 443 is taken"; exit 1\n')).encode()
        ti = tarfile.TarInfo("gateway/setup-waf.sh"); ti.size = len(body); ti.mode = 0o755
        t.addfile(ti, io.BytesIO(body))
    (tmp_path / "pkg.tar.gz").write_bytes(buf.getvalue())

    def run():
        env = {**os.environ, "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "FAKE": str(fake)}
        r = subprocess.run(["bash", str(gwdir / "update-gateway.sh"), "--zip", str(tmp_path / "pkg.tar.gz")], capture_output=True, text=True, timeout=120, env=env)
        return r, (fake / "calls").read_text()
    return fake, unitdir, new_version, run


@pytest.mark.skipif(os.geteuid() != 0, reason="update-gateway.sh insists on root")
def test_update_of_a_gateway_that_systemd_runs(tmp_path):
    """The report: stopping the container removed it, the rename failed, the update ended."""
    fake, unitdir, new, run = _host(tmp_path, managed=True)
    r, calls = run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "no container with name or ID" not in r.stdout + r.stderr and "could not stop" not in r.stdout
    assert "run by systemd; kept as image" in r.stdout and f"Updated 9.13.0 → {new}" in r.stdout
    assert (fake / "c_sentinel-waf").read_text().strip() == new
    assert "systemctl stop container-sentinel-waf.service" in calls and "podman rename" not in calls
    assert f"new-setup --reuse-config --image sentinel-waf-gateway:{new} --skip-build --no-ha-config" in calls


@pytest.mark.skipif(os.geteuid() != 0, reason="update-gateway.sh insists on root")
def test_a_failed_update_of_a_systemd_gateway_rolls_back(tmp_path):
    # the new version cannot start: the unit is started again, with its old unit file
    fake, unitdir, new, run = _host(tmp_path, managed=True, new_setup_ok=False)
    r, calls = run()
    assert r.returncode == 1 and "rolling back to 9.13.0" in r.stdout and "port 443 is taken" in r.stdout
    assert "rolled back: sentinel-waf runs 9.13.0 again" in r.stdout and "ROLL-BACK FAILED" not in r.stdout
    assert (fake / "c_sentinel-waf").read_text().strip() == "9.13.0" and (fake / "unit_active").exists()
    assert "systemctl start container-sentinel-waf.service" in calls and "host-setup" not in calls
    assert "--rm --replace" in (unitdir / "container-sentinel-waf.service").read_text()


@pytest.mark.skipif(os.geteuid() != 0, reason="update-gateway.sh insists on root")
def test_roll_back_of_last_resort_starts_the_old_image(tmp_path):
    # the unit does not start either: the host's own setup-waf.sh starts the OLD image
    fake, unitdir, new, run = _host(tmp_path, managed=True, new_setup_ok=False)
    (fake / "unit_broken").write_text("")
    r, calls = run()
    assert r.returncode == 1 and "rolled back: sentinel-waf runs 9.13.0 again" in r.stdout
    assert "host-setup --reuse-config --image sha256old0123456789 --skip-build --no-ha-config" in calls
    assert (fake / "c_sentinel-waf").read_text().strip() == "9.13.0"
    # and when even that fails, the command to run by hand is printed
    fake2, _, _, run2 = _host(tmp_path / "second" if (tmp_path / "second").mkdir() is None else tmp_path, managed=True, new_setup_ok=False)
    (fake2 / "unit_broken").write_text(""); (fake2 / "host_setup_fails").write_text("")
    r, _ = run2()
    assert r.returncode == 1 and "ROLL-BACK FAILED" in r.stdout and "setup-waf.sh --reuse-config --image sha256old0123456789" in r.stdout


@pytest.mark.skipif(os.geteuid() != 0, reason="update-gateway.sh insists on root")
def test_a_gateway_that_is_not_run_by_systemd_updates_as_before(tmp_path):
    fake, unitdir, new, run = _host(tmp_path, managed=False)
    r, calls = run()
    assert r.returncode == 0 and "kept as container sentinel-waf-previous" in r.stdout and f"Updated 9.13.0 → {new}" in r.stdout
    assert "podman rename sentinel-waf sentinel-waf-previous" in calls and "systemctl stop" not in calls
    assert not (fake / "c_sentinel-waf-previous").exists()                 # removed after the health check
    # and its roll-back is the old container
    fake, unitdir, new, run = _host(tmp_path / "b" if (tmp_path / "b").mkdir() is None else tmp_path, managed=False, new_setup_ok=False)
    r, calls = run()
    assert r.returncode == 1 and "rolled back: sentinel-waf runs 9.13.0 again" in r.stdout
    assert "podman rename sentinel-waf-previous sentinel-waf" in calls and (fake / "c_sentinel-waf").read_text().strip() == "9.13.0"


# ── the key the machine was created with ─────────────────────────────────────
asyncssh = pytest.importorskip("asyncssh")
from waf_engine import gateway_update as GU  # noqa: E402
from waf_engine import node_ssh as SSH  # noqa: E402
from test_node_ops9130 import acc  # noqa: E402
from test_v9150 import UpdHost  # noqa: E402


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@v9151.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


def test_a_pasted_private_key_is_read_checked_and_never_echoed():
    k = asyncssh.generate_private_key("ssh-ed25519")
    plain = k.export_private_key("openssh").decode()
    got = SSH.load_private_key(plain)
    assert got["fingerprint"] == k.get_fingerprint("sha256") and got["private"].startswith("-----BEGIN OPENSSH PRIVATE KEY-----")
    locked = k.export_private_key("openssh", passphrase="s3cret-pass").decode()
    with pytest.raises(SSH.SshError, match="protected by a passphrase"):
        SSH.load_private_key(locked)
    with pytest.raises(SSH.SshError, match="not the one of this key"):
        SSH.load_private_key(locked, "wrong")
    assert SSH.load_private_key(locked, "s3cret-pass")["fingerprint"] == got["fingerprint"]
    rsa = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
    assert SSH.load_private_key(rsa.export_private_key("pkcs8-pem").decode())["fingerprint"] == rsa.get_fingerprint("sha256")   # a PEM from a cloud console
    for bad, word in ((k.export_public_key("openssh").decode(), "not a private key"), ("PuTTY-User-Key-File-3: ssh-ed25519\nPRIVATE KEY", "PuTTY"),
                      ("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAnotakey\n-----END OPENSSH PRIVATE KEY-----", "could not be read"), ("", "not a private key")):
        with pytest.raises(SSH.SshError, match=word) as e:
            SSH.load_private_key(bad)
        assert "AAAAnotakey" not in str(e.value)
    assert [SSH.default_user(p, i) for p, i in (("oci", "Oracle-Linux-9"), ("oci", "Canonical-Ubuntu-24.04"), ("linode", "linode/ubuntu24.04"), (None, None),
                                                ("azure", ""), ("aws", "al2023"))] == ["opc", "ubuntu", "root", "opc", "azureuser", "ec2-user"]
    # root only with such a key; the update command of root needs no sudo; the console writes the host script itself
    with pytest.raises(SSH.SshError, match="root is not allowed with the console's own key"):
        SSH.validate_access("h", 22, "root", "c")
    assert SSH.validate_access("h", 22, "root", "c", allow_root=True)["username"] == "root"
    root = acc(username="root", use_sudo=False)
    assert "sudo" not in SSH.build("update", root) and "sudo" not in SSH.build("update_prepare", root).split("RADIS_EOF")[0]
    prep = SSH.build("update_prepare", acc())
    assert prep.startswith("sudo -n tee /usr/local/sbin/radis-gateway-update >/dev/null <<'RADIS_EOF'\n#!/bin/bash") and prep.endswith("echo radis-update:prepared")
    assert "/api/v1/waf-gateway/update-script" in prep and SSH.WRAPPER_BODY in SSH.setup_lines("guardlynx", "ssh-ed25519 AAAA c")
    assert "update_prepare" not in SSH.READ_ACTIONS


def test_the_host_script_takes_the_consoles_update_script_first(tmp_path):
    """The script on the host, by a real bash, against a real HTTP server standing in for the console."""
    import http.server
    import threading
    gw = tmp_path / "gateway"
    gw.mkdir()
    (gw / "update-gateway.sh").write_text('echo "OLD script"; exit 1\n')
    seen = []

    class Console(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("X-Gateway-Token")))
            body = b'# sentinel-waf\necho "NEW script in $(pwd)"; exit 0\n' if self.headers.get("X-Gateway-Token") == "glx_gw_ok" else b"denied"
            self.send_response(200 if body != b"denied" else 401); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Console)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    env = tmp_path / "gateway.env"
    script = tmp_path / "wrapper"
    script.write_text(SSH.WRAPPER_BODY.replace("/etc/sentinel-waf/gateway.env", str(env)))
    try:
        env.write_text(f"GATEWAY_DIR={gw}\nURL=http://127.0.0.1:{srv.server_address[1]}\nTOKEN=glx_gw_ok\n")
        r = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=30, env={**os.environ, "no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"})
        assert r.returncode == 0 and "using the update script of the console" in r.stdout and f"NEW script in {gw}" in r.stdout and r.stdout.strip().endswith("RADIS-UPDATE-EXIT=0")
        assert seen == [("/api/v1/waf-gateway/update-script", "glx_gw_ok")] and "NEW script" in (gw / "update-gateway.sh").read_text()
        # the console refuses or cannot be reached: the host's own script runs
        (gw / "update-gateway.sh").write_text('echo "OLD script"; exit 1\n')
        env.write_text(f"GATEWAY_DIR={gw}\nURL=http://127.0.0.1:{srv.server_address[1]}\nTOKEN=wrong\n")
        r = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=30, env={**os.environ, "no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"})
        assert r.returncode == 1 and "OLD script" in r.stdout and "RADIS-UPDATE-EXIT=1" in r.stdout and "OLD script" in (gw / "update-gateway.sh").read_text()
    finally:
        srv.shutdown()


class KeyHost(UpdHost):
    def answer(self, cmd):
        if cmd == SSH.build("update_prepare", acc()):
            self.commands.append(cmd)
            if self.mode == "no-sudo":
                return "", "sudo: a password is required\n", 1
            self.prepared = getattr(self, "prepared", 0) + 1
            return "radis-update:prepared\n", "", 0
        return super().answer(cmd)


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_the_console_signs_in_with_the_key_the_machine_was_created_with(monkeypatch):
    import hashlib
    import httpx
    from api.v1 import waf_gateway_api as GA
    tag = uuid.uuid4().hex[:6]
    now = datetime.now(timezone.utc)
    monkeypatch.setattr(GA, "package_version", lambda: "9.99.0")
    real_start = GU.start
    monkeypatch.setattr(GU, "start", lambda job_id: real_start(job_id, poll_s=0.05, script_max=20, report_max=1.0))
    mine, other = asyncssh.generate_private_key("ssh-ed25519"), asyncssh.generate_private_key("ssh-ed25519")
    PRIV = mine.export_private_key("openssh").decode()

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from models.audit_log_model import AuditLogs
        from models.cloud_model import SshKeys, WafCloudNodes
        from models.waf_gateway_model import WafGatewayGroups as G
        from models.waf_model import WafGateways as W
        from models.waf_ops_model import WafGatewayUpdateJobs as J, WafNodeAccess
        from utils.crypto import decrypt
        await create_db_and_tables()
        A, V = _tok(), _tok("viewer")
        token = "gw" + uuid.uuid4().hex
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        host = None
        ids, kid, grp_id = {}, None, None
        try:
            # ---- the key: the public half as before, the private half checked against it
            r = await c.post("/cloud/ssh-keys", headers=A, json={"name": f"ha-{tag}", "public_key": mine.export_public_key("openssh").decode(), "add_to_gateways": False})
            assert r.status_code == 201 and r.json()["data"]["has_private_key"] is False
            kid = r.json()["data"]["id"]
            assert (await c.put(f"/cloud/ssh-keys/{kid}/private-key", headers=V, json={"private_key": PRIV})).status_code == 403
            assert (await c.put("/cloud/ssh-keys/999999999/private-key", headers=A, json={"private_key": PRIV})).status_code == 404
            r = await c.put(f"/cloud/ssh-keys/{kid}/private-key", headers=A, json={"private_key": other.export_private_key("openssh").decode()})
            assert r.status_code == 400 and "is not the pair of" in r.text and "PRIVATE KEY" not in r.text
            r = await c.put(f"/cloud/ssh-keys/{kid}/private-key", headers=A, json={"private_key": "x" * 120})
            assert r.status_code == 400 and "not a private key" in r.text
            locked = mine.export_private_key("openssh", passphrase="pp-12345").decode()
            r = await c.put(f"/cloud/ssh-keys/{kid}/private-key", headers=A, json={"private_key": locked})
            assert r.status_code == 400 and "passphrase" in r.text
            r = await c.put(f"/cloud/ssh-keys/{kid}/private-key", headers=A, json={"private_key": locked, "passphrase": "pp-12345"})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["has_private_key"] is True and d["private_by"] == "super_admin@v9151.test" and d["private_at"]
            assert "PRIVATE KEY" not in r.text and "private_enc" not in r.text and "pp-12345" not in r.text
            lst = await c.get("/cloud/ssh-keys", headers=A)
            assert "PRIVATE KEY" not in lst.text and "private_enc" not in lst.text and any(k["id"] == kid and k["has_private_key"] for k in lst.json()["data"])
            async with get_async_session() as db:
                k = await db.get(SshKeys, kid)
                assert "PRIVATE KEY" not in k.private_enc and decrypt(k.private_enc).startswith("-----BEGIN OPENSSH PRIVATE KEY-----")
                assert SSH.load_private_key(decrypt(k.private_enc))["fingerprint"] == k.fingerprint          # stored without the passphrase
                au = (await db.execute(select(AuditLogs).where(AuditLogs.action == "cloud.ssh_key.private.store", AuditLogs.target_id == f"ha-{tag}"))).scalars().all()
                assert len(au) == 1 and au[0].detail == {"fingerprint": k.fingerprint}

            # ---- a gateway machine RADIS created with that key; the host knows ONLY that key
            async with get_async_session() as db:
                grp = G(name=f"ck-{tag}", mode="active_active")
                db.add(grp)
                await db.commit()
                grp_id = grp.id
                n1 = W(name=f"ck1-{tag}", token_sha256=hashlib.sha256(token.encode()).hexdigest(), status="online", group_id=grp.id, agent_version="9.13.0",
                       last_seen=now + timedelta(minutes=30), node={})
                n2 = W(name=f"ck2-{tag}", token_sha256=uuid.uuid4().hex * 2, status="online", group_id=grp.id, agent_version="9.13.0", last_seen=now + timedelta(minutes=30), node={})
                db.add_all([n1, n2])
                await db.commit()
                ids.update(n1=n1.id, n2=n2.id)
                db.add(WafCloudNodes(mode="automatic", gateway_id=n1.id, state="done", instance_ocid="ocid1.instance.ck", account_id=1, public_ip="127.0.0.1",
                                     ssh_key_ids=[kid]))
                await db.execute(delete(J))
                await db.commit()

            def bump():
                async def do():
                    async with get_async_session() as db:
                        (await db.get(W, ids["n1"])).agent_version = "9.99.0"
                        await db.commit()
                asyncio.get_event_loop().create_task(do())
            host = await KeyHost("ok", on_done=bump).start(mine.export_public_key("openssh").decode())

            ac = (await c.get(f"/waf/admin/nodes/{ids['n1']}/access", headers=A)).json()["data"]
            assert ac["access"] is None and ac["creation_key"]["id"] == kid and ac["suggested_user"] == "opc" and ac["suggested_host"] == "127.0.0.1" and ac["cloud"] is True
            assert any(k["id"] == kid and k["attached"] and k["has_private_key"] for k in ac["keys"]) and "PRIVATE" not in json.dumps(ac)
            other_ac = (await c.get(f"/waf/admin/nodes/{ids['n2']}/access", headers=A)).json()["data"]
            assert other_ac["creation_key"] is None and other_ac["cloud"] is False                        # a machine RADIS did not create
            up = (await c.get("/waf/admin/gateway-updates", headers=A)).json()["data"]
            mine_row = next(n for n in up["nodes"] if n["id"] == ids["n1"])
            assert mine_row["can_update"] is False and mine_row["creation_key"] == {"id": kid, "name": f"ha-{tag}"} and "Set up with the creation key" in mine_row["why_not"]
            assert next(n for n in up["nodes"] if n["id"] == ids["n2"])["creation_key"] is None

            # ---- one step: access stored and tested, nothing run on the host by hand
            assert (await c.post(f"/waf/admin/nodes/{ids['n1']}/access/creation-key", headers=V, json={})).status_code == 403
            r = await c.post(f"/waf/admin/nodes/{ids['n2']}/access/creation-key", headers=A, json={})
            assert r.status_code == 400 and "Cloud & SSH keys" in r.text
            r = await c.post(f"/waf/admin/nodes/{ids['n1']}/access/creation-key", headers=A, json={"port": host.port})
            assert r.status_code == 200, r.text
            t = r.json()["data"]
            assert t["ok"] is True and t["host_key_first_seen"] is True and t["access"]["ready"] is True and t["access"]["ssh_key_id"] == kid
            assert t["access"]["username"] == "opc" and t["access"]["use_sudo"] is True and t["key"]["name"] == f"ha-{tag}" and "signed in to 127.0.0.1 as opc" in r.json()["message"]
            d = (await c.post(f"/waf/admin/nodes/{ids['n1']}/remote", headers=A, json={"action": "ps"})).json()["data"]
            assert d["ok"] and d["containers"][0]["name"] == "sentinel-waf"

            # ---- the update button: the console writes the host script itself, then updates
            r = await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["n1"]], "acknowledged": True})
            assert r.status_code == 202, r.text
            for _ in range(400):
                d = (await c.get("/waf/admin/gateway-updates", headers=A)).json()["data"]
                if not d["running"]:
                    break
                await asyncio.sleep(0.05)
            j = d["job"]
            assert j["state"] == "done" and j["nodes"][0]["state"] == "done" and j["nodes"][0]["to"] == "9.99.0", j
            prep, upd = host.commands.index(SSH.build("update_prepare", acc())), host.commands.index(SSH.build("update", acc()))
            assert prep < upd and host.prepared == 1 and host.started == 1
            # a user without sudo rights: said so, nothing started
            async with get_async_session() as db:
                (await db.get(W, ids["n1"])).agent_version = "9.13.0"
                await db.commit()
            host.mode = "no-sudo"
            await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["n1"]], "acknowledged": True})
            for _ in range(400):
                d = (await c.get("/waf/admin/gateway-updates", headers=A)).json()["data"]
                if not d["running"]:
                    break
                await asyncio.sleep(0.05)
            assert d["job"]["state"] == "failed" and "could not write the update script" in d["job"]["nodes"][0]["message"] and host.started == 1
            host.mode = "ok"

            # ---- choosing the key by hand; root only with such a key
            body = {"host": "127.0.0.1", "port": host.port, "username": "root", "use_sudo": False}
            r = await c.put(f"/waf/admin/nodes/{ids['n2']}/access", headers=A, json=body)
            assert r.status_code == 400 and "root is not allowed with the console's own key" in r.text
            assert (await c.put(f"/waf/admin/nodes/{ids['n2']}/access", headers=A, json={**body, "ssh_key_id": 999999999})).status_code == 400
            r = await c.put(f"/waf/admin/nodes/{ids['n2']}/access", headers=A, json={**body, "ssh_key_id": kid})
            assert r.status_code == 200 and r.json()["data"]["access"]["ssh_key_id"] == kid and r.json()["data"]["access"]["username"] == "root"
            assert (await c.post(f"/waf/admin/nodes/{ids['n2']}/access/test", headers=A)).json()["data"]["ok"] is True
            # back to the console's own key: this host does not know it - refused, with the advice for that key
            r = await c.put(f"/waf/admin/nodes/{ids['n2']}/access", headers=A, json={"host": "127.0.0.1", "port": host.port, "username": "guardlynx"})
            assert r.status_code == 200 and r.json()["data"]["access"]["ssh_key_id"] is None and r.json()["data"]["access"]["ready"] is False
            t = (await c.post(f"/waf/admin/nodes/{ids['n2']}/access/test", headers=A)).json()["data"]
            assert t["ok"] is False and t["code"] == "denied"

            # ---- the private half removed: the host cannot be reached, and the reason is said
            assert (await c.delete(f"/cloud/ssh-keys/{kid}/private-key", headers=V)).status_code == 403
            r = await c.delete(f"/cloud/ssh-keys/{kid}/private-key", headers=A)
            assert r.status_code == 200 and r.json()["data"]["has_private_key"] is False and r.json()["data"]["private_by"] is None
            r = await c.post(f"/waf/admin/nodes/{ids['n1']}/remote", headers=A, json={"action": "ps"})
            assert r.status_code == 400 and "no longer stored" in r.text
            t = (await c.post(f"/waf/admin/nodes/{ids['n1']}/access/test", headers=A)).json()["data"]
            assert t["ok"] is False and t["code"] == "no_key" and t["access"]["ready"] is False
            ac = (await c.get(f"/waf/admin/nodes/{ids['n1']}/access", headers=A)).json()["data"]
            assert ac["creation_key"] is None and ac["attached_without_private"] == [f"ha-{tag}"]

            # ---- a node fetches the console's update script with its token
            r = await c.get("/waf-gateway/update-script", headers={"X-Gateway-Token": token})
            assert r.status_code == 200 and r.text == open(os.path.join(GW, "update-gateway.sh"), encoding="utf-8").read() and "container-sentinel-waf.service" in r.text
            assert (await c.get("/waf-gateway/update-script", headers={"X-Gateway-Token": "wrong"})).status_code in (401, 403)
        finally:
            if host is not None:
                host.srv.close()
            await c.aclose()
            for t in list(GU._TASKS.values()):
                t.cancel()
            async with get_async_session() as db:
                gids = list(ids.values())
                await db.execute(delete(J))
                await db.execute(delete(WafNodeAccess).where(WafNodeAccess.gateway_id.in_(gids)))
                await db.execute(delete(WafCloudNodes).where(WafCloudNodes.gateway_id.in_(gids)))
                await db.execute(delete(W).where(W.id.in_(gids)))
                if grp_id:
                    await db.execute(delete(G).where(G.id == grp_id))
                if kid:
                    await db.execute(delete(SshKeys).where(SshKeys.id == kid))
                await db.commit()
    asyncio.run(go())


@pytest.mark.skipif(os.geteuid() != 0, reason="update-gateway.sh insists on root")
def test_v9152_a_container_that_vanishes_on_stop_without_any_sign_and_one_known_by_its_label(tmp_path):
    # nothing says systemd runs it (unit not active, no --rm), yet the stop removes the container: go on with the image
    fake, unitdir, new, run = _host(tmp_path, managed=False)
    (fake / "vanishes").write_text("")
    r, calls = run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "could not stop" not in r.stdout and "the container was removed by the stop" in r.stdout and f"Updated 9.13.0 → {new}" in r.stdout
    assert "(update-gateway.sh of 9.15.2)" in r.stdout
    # the unit is not reported active, but the container carries the unit's label: stopped through the unit
    d = tmp_path / "lab"; d.mkdir()
    fake, unitdir, new, run = _host(d, managed=False)
    (fake / "label").write_text("container-sentinel-waf.service\n"); (fake / "vanishes").write_text("")
    r, calls = run()
    assert r.returncode == 0 and "run by systemd; kept as image" in r.stdout and "systemctl stop container-sentinel-waf.service" in calls
