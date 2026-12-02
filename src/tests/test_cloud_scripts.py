"""The scripts a new gateway node runs (v9.0): cloud-init user data and the one-line installer.

    cd src && python -m pytest tests/test_cloud_scripts.py -q                     # bash -n
    set -a && . ../../cloud.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_cloud_scripts.py -q

The IT part starts the real API (uvicorn, own port, provisioning loop off) with a fake gateway
package (its setup-waf.sh records its arguments) and a fake GeoIP file, then runs the scripts
with bash and a PATH holding only basic tools plus mocked dnf / apt-get (which "install" a
podman stub): the scripts fetch the token with the one-time code, download the package and
the GeoIP database, call setup-waf.sh with the right arguments and report every phase.
"""
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = ("bash", "sh", "curl", "tar", "gzip", "mktemp", "date", "tee", "sed", "tr", "tail", "head", "grep", "cat", "dirname",
         "hostname", "id", "mkdir", "rm", "sleep", "env", "chmod", "ls", "touch")


def test_scripts_parse_with_bash_n(tmp_path):
    from cloud import bootstrap as BS
    for name, text in (("cloud-init.sh", BS.cloud_init("http://140.238.1.1:8000", "gbc_" + "A" * 43)),
                       ("install.sh", BS.installer("http://140.238.1.1:8000", "gbc_" + "b-" * 20))):
        p = tmp_path / name
        p.write_text(text)
        r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
        assert r.returncode == 0, (name, r.stderr)
        assert "@GL_" not in text and "GL_URL=http://140.238.1.1:8000" in text
    # the code is shell-quoted; a hostile value cannot break out
    assert "GL_CODE='gbc_x;rm -rf /'" in BS.installer("http://a:1", "gbc_x;rm -rf /")
    ud = BS.cloud_init("http://140.238.1.1:8000", "gbc_abc")
    assert "gwt_" not in ud and len(ud.encode()) < 16000                       # OCI user_data limit is 32 KB


def test_env_answer_is_only_assignments():
    from cloud import bootstrap as BS
    txt = BS.env_answer("gwt_x", "gbk_y", "edge-01", ["--ha-vip", "10.0.0.9/24", "--open-firewall"])
    assert txt.splitlines() == ["GL_TOKEN=gwt_x", "GL_KEY=gbk_y", "GL_NODE_NAME=edge-01",
                                "GL_SETUP_ARGS=(--ha-vip 10.0.0.9/24 --open-firewall)"]
    with pytest.raises(ValueError):
        BS.safe_args(["--url", "http://evil"])
    with pytest.raises(ValueError):
        BS.safe_args(["--ha-vip", "$(reboot)"])


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="module")
def api(tmp_path_factory):
    if os.getenv("WAF_IT_DB") != "1":
        pytest.skip("needs WAF_IT_DB=1")
    root = tmp_path_factory.mktemp("cloudscripts")
    pkg = root / "pkg"
    pkg.mkdir()
    (pkg / "agent.py").write_text('AGENT_VERSION = "9.0.0"\n')
    (pkg / "Dockerfile").write_text("FROM scratch\n")
    (pkg / "setup-waf.sh").write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$GL_TEST_ARGS"\n'
                                      'echo "WAF_HA_AUTH_PASS=${WAF_HA_AUTH_PASS:-}" >> "$GL_TEST_ARGS"\n'
                                      'echo "running in $(pwd)"\nexit "${GL_TEST_SETUP_RC:-0}"\n')
    geo = root / "geo"
    geo.mkdir()
    (geo / "GeoLite2-Country.mmdb").write_bytes(b"MMDB-country")
    port = _free_port()
    env = {**os.environ, "WAF_GATEWAY_PACKAGE_DIR": str(pkg), "WAF_GEOIP_DIR": str(geo), "CLOUD_PROVISIONING": "0",
           "DETECTIONS_ENABLED": "false"}
    log = open(root / "api.log", "w")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", str(port)],
                            cwd=SRC, env=env, stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    for _ in range(120):
        try:
            if httpx.get(f"{base}/api/health", timeout=2).status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(0.5)
    else:
        proc.terminate()
        pytest.fail("API did not start: " + (root / "api.log").read_text()[-2000:])
    from auth.jwt_auth import create_access_token
    tag = uuid.uuid4().hex[:6]
    H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': f'it-{tag}@bank.in', 'role': 'super_admin'})}"}
    yield {"base": base, "root": root, "H": H, "tag": tag}
    try:
        c = httpx.Client(base_url=base, headers=H, timeout=30)
        for j in c.get("/api/v1/waf-cloud/jobs").json()["data"]:
            if (j["group"]["name"] or "").startswith(f"it-{tag}") and j["actions"]["remove"]:
                c.post(f"/api/v1/waf-cloud/jobs/{j['id']}/remove")
    finally:
        proc.terminate()
        proc.wait(10)
        log.close()
        import asyncio
        from sqlalchemy import delete
        from db.db import get_async_session, async_engine
        from models.cloud_model import WafCloudNodes
        from models.waf_gateway_model import WafGatewayGroups
        from models.waf_model import WafGateways

        async def clean():
            async with get_async_session() as db:
                from sqlalchemy import select
                gids = [g.id for g in (await db.execute(select(WafGatewayGroups).where(WafGatewayGroups.name.like(f"it-{tag}%")))).scalars().all()]
                await db.execute(delete(WafCloudNodes).where(WafCloudNodes.group_id.in_(gids or [-1])))
                await db.execute(delete(WafGateways).where(WafGateways.name.like(f"it-{tag}%")))
                await db.execute(delete(WafGatewayGroups).where(WafGatewayGroups.id.in_(gids or [-1])))
                await db.commit()
            await async_engine.dispose()
        asyncio.run(clean())


def _paths(root, manager: str):
    """PATH = mocked package manager + basic tools only (no podman / docker on it)."""
    fake, tools = root / f"fake-{manager}", root / "tools"
    if fake.exists():
        shutil.rmtree(fake)
    fake.mkdir()
    tools.mkdir(exist_ok=True)
    for t in TOOLS:
        w = shutil.which(t)
        if w and not (tools / t).exists():
            os.symlink(w, tools / t)
    (fake / manager).write_text(f'#!/bin/bash\necho "{manager} $*" >> "$GL_TEST_PM"\n'
                                f'printf "#!/bin/bash\\necho podman-stub\\n" > "{fake}/podman"; chmod +x "{fake}/podman"\n')
    (fake / manager).chmod(0o755)
    return f"{fake}:{tools}"


def _new_node(api, name, mode="active_passive"):
    c = httpx.Client(base_url=api["base"], headers=api["H"], timeout=30)
    body = {"name": name, "mode": mode, "nodes": [{"name": f"{name}-a"}]}
    if mode == "active_passive":
        body["virtual_ip"] = "203.0.113.9/24"
    r = c.post("/api/v1/waf/admin/enable-ha", json=body)
    assert r.status_code == 201, r.text
    n = r.json()["data"]["nodes"][0]
    return c, n, re.search(r"code=(gbc_[A-Za-z0-9_-]+)", n["installer"]["command"]).group(1), n["installer"]["job_id"]


def _run(cmd, root, path, extra=None, tag="x"):
    work = root / f"run-{tag}"
    work.mkdir(exist_ok=True)
    env = {"PATH": path, "HOME": str(root), "GL_INSTALL_DIR": str(work / "inst"), "GL_LOG": str(work / "bootstrap.log"),
           "GL_TEST_ARGS": str(work / "setup-args"), "GL_TEST_PM": str(work / "pm.log"), **(extra or {})}
    r = subprocess.run(["bash", "-c", cmd], env=env, capture_output=True, text=True, timeout=180)
    return r, work


@IT
def test_one_liner_installs_with_dnf(api):
    c, n, code, jid = _new_node(api, f"it-{api['tag']}-dnf")
    one = n["installer"]["command"]
    assert one.startswith(f"curl -fsSL '{api['base']}/api/v1/waf-cloud/bootstrap.sh?code={code}' | sudo WAF_HA_AUTH_PASS=")
    cmd = one.replace("sudo WAF_HA_AUTH_PASS='<VRRP password, 1-8 characters, the SAME on every node>' bash", "WAF_HA_AUTH_PASS=vrrp1234 bash")
    r, work = _run(cmd, api["root"], _paths(api["root"], "dnf"), tag="dnf")
    assert r.returncode == 0, r.stdout + r.stderr
    assert (work / "pm.log").read_text().strip() == "dnf -y install --setopt=install_weak_deps=False --nodocs podman"
    args = (work / "setup-args").read_text().splitlines()
    assert args[:2] == ["--url", api["base"]] and args[2] == "--token" and args[3].startswith("gwt_")
    assert args[4:] == ["--node-name", f"it-{api['tag']}-dnf-a", "--ha-vip", "203.0.113.9/24", "--ha-priority", "150",
                        "--ha-router-id", "51", "--open-firewall", "WAF_HA_AUTH_PASS=vrrp1234"]
    assert (work / "inst" / "gateway" / "geoip" / "GeoLite2-Country.mmdb").read_bytes() == b"MMDB-country"
    assert (work / "inst" / "gateway" / "agent.py").exists()
    # the token the script received works for the gateway API
    assert httpx.get(f"{api['base']}/api/v1/waf-gateway/version", headers={"X-Gateway-Token": args[3]}).status_code == 200
    j = c.get(f"/api/v1/waf-cloud/jobs/{jid}").json()["data"]
    msgs = [t["message"] for t in reversed(j["timeline"])]
    for ph in ("packages", "package", "geoip", "setup", "done"):
        assert any(m.startswith(f"installer: {ph}") for m in msgs), msgs
    assert "installer: geoip — 1 GeoIP database(s) downloaded" in msgs
    assert j["installer"]["state"] == "used" and j["phase"] == "done" and j["state"] == "running" and j["step"] == "gateway"
    # the code is burnt: the same one-liner is refused
    r2, work2 = _run(cmd, api["root"], _paths(api["root"], "dnf"), tag="dnf2")
    assert "returned error: 404" in r2.stderr and not (work2 / "setup-args").exists()     # curl says why, nothing runs
    assert httpx.get(f"{api['base']}/api/v1/waf-cloud/bootstrap.sh", params={"code": code}).status_code == 404


@IT
def test_one_liner_with_apt_and_setup_failure(api):
    c, n, code, jid = _new_node(api, f"it-{api['tag']}-apt", mode="active_active")
    r, work = _run(n["installer"]["command"].replace("sudo bash", "bash"), api["root"], _paths(api["root"], "apt-get"),
                   extra={"GL_TEST_SETUP_RC": "3"}, tag="apt")
    assert r.returncode == 1
    assert "apt-get update -q" in (work / "pm.log").read_text() and "apt-get install -y -q --no-install-recommends podman" in (work / "pm.log").read_text()
    args = (work / "setup-args").read_text().splitlines()
    assert args[4:] == ["--node-name", f"it-{api['tag']}-apt-a", "--open-firewall", "WAF_HA_AUTH_PASS="]
    j = c.get(f"/api/v1/waf-cloud/jobs/{jid}").json()["data"]
    assert j["state"] == "failed" and "installer failed during setup: setup-waf.sh exited with 3" in j["error"]
    assert f"running in {work / 'inst' / 'gateway'}" in j["error"]                       # the tail of setup-waf.sh's output


@IT
def test_cloud_init_fetches_installer_and_handles_refusal(api):
    from cloud import bootstrap as BS
    c, n, code, jid = _new_node(api, f"it-{api['tag']}-ci", mode="active_active")
    ud = api["root"] / "user-data.sh"
    ud.write_text(BS.cloud_init(api["base"], code))
    r, work = _run(f"bash {ud}", api["root"], _paths(api["root"], "dnf"), extra={"GL_WAIT_TRIES": "2", "GL_WAIT_SLEEP": "0"}, tag="ci")
    assert r.returncode == 0, (work / "bootstrap.log").read_text()
    args = (work / "setup-args").read_text().splitlines()
    assert args[3].startswith("gwt_") and args[4:6] == ["--node-name", f"it-{api['tag']}-ci-a"]
    log = (work / "bootstrap.log").read_text()
    assert "installer downloaded" in log and "setup-waf.sh finished" in log
    # used code → refused, the script stops at once with the reason
    ud.write_text(BS.cloud_init(api["base"], code))
    r, work = _run(f"bash {ud}", api["root"], _paths(api["root"], "dnf"), extra={"GL_WAIT_TRIES": "3", "GL_WAIT_SLEEP": "0"}, tag="ci2")
    assert r.returncode == 1 and "refused the bootstrap code (HTTP 404" in (work / "bootstrap.log").read_text()
    # RADIS unreachable → retries, then gives up with the hint
    ud.write_text(BS.cloud_init(f"http://127.0.0.1:{_free_port()}", code))
    r, work = _run(f"bash {ud}", api["root"], _paths(api["root"], "dnf"), extra={"GL_WAIT_TRIES": "2", "GL_WAIT_SLEEP": "0"}, tag="ci3")
    log = (work / "bootstrap.log").read_text()
    assert r.returncode == 1 and "attempt 2/2" in log and "check egress / route table / NAT" in log and "gave up" in log
