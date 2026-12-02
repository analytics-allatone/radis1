"""HA host helper (gateway/ha/sentinel-waf-ha-helper.sh) + the agent's side of it:
priority change validated by the real `keepalived -t`, restore from gateway.env,
request/result hand-over through the shared directory, heartbeat gating. Skipped
without keepalived.

    cd src && python -m pytest tests/test_waf_ha_helper.py -q
"""
import importlib
import os
import shutil
import subprocess
import sys
import threading
import time

import pytest

GW = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "gateway")
sys.path.insert(0, GW)
HELPER = os.path.join(GW, "ha", "sentinel-waf-ha-helper.sh")
needs_keepalived = pytest.mark.skipif(shutil.which("keepalived") is None, reason="keepalived not installed")


def nic() -> str:
    """keepalived -t refuses loopback: use the first real interface of this machine."""
    for n in sorted(os.listdir("/sys/class/net")):
        if n != "lo":
            return n
    pytest.skip("no network interface for keepalived -t")


def render_conf(tmp_path, priority=150) -> str:
    """keepalived.conf exactly as setup-waf.sh renders it (its template + sed)."""
    tmpl = open(os.path.join(GW, "ha", "keepalived.conf.tmpl")).read()
    conf = (tmpl.replace("@ROUTER_ID@", "sentinel_waf_test").replace("@STATE@", "MASTER").replace("@INTERFACE@", nic())
            .replace("@VRID@", "51").replace("@PRIORITY@", str(priority)).replace("@AUTH_PASS@", "s3cret")
            .replace("@VIP@", "203.0.113.10/24").replace("@UNICAST@    virtual_ipaddress {", "    virtual_ipaddress {"))
    p = tmp_path / "keepalived.conf"
    p.write_text(conf)
    return str(p)


@pytest.fixture()
def env(tmp_path):
    kc = render_conf(tmp_path)
    ha = tmp_path / "ha"
    ha.mkdir()
    (tmp_path / "gateway.env").write_text(f"HA_VIP=203.0.113.10/24\nHA_PRIO=150\nHA_RID=51\nHA_IF={nic()}\n")
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "systemctl").write_text("#!/bin/sh\necho \"$@\" >> \"$FAKE_LOG\"\nexit 0\n")
    (fake / "systemctl").chmod(0o755)
    e = {**os.environ, "SENTINEL_HA_DIR": str(ha), "KEEPALIVED_CONF": kc, "SENTINEL_GATEWAY_ENV": str(tmp_path / "gateway.env"),
         "PATH": f"{fake}:{os.environ['PATH']}", "FAKE_LOG": str(tmp_path / "systemctl.log")}
    return {"env": e, "kc": kc, "ha": ha, "tmp": tmp_path}


def run(env, *args):
    return subprocess.run(["bash", HELPER, *args], env=env["env"], capture_output=True, text=True, timeout=30)


@needs_keepalived
def test_set_priority_and_restore(env):
    r = run(env, "--set-priority", "10")
    assert r.returncode == 0 and "150 → 10" in r.stdout, r.stdout + r.stderr
    assert "    priority 10\n" in open(env["kc"]).read()
    assert "reload keepalived" in open(env["tmp"] / "systemctl.log").read()
    assert open(env["ha"] / "priority").read().strip() == "10"
    r = run(env, "--restore")
    assert r.returncode == 0 and "10 → 150" in r.stdout
    assert "    priority 150\n" in open(env["kc"]).read()
    assert subprocess.run(["keepalived", "-t", "-f", env["kc"]], capture_output=True).returncode == 0   # still valid
    r = run(env, "--set-priority", "999")
    assert r.returncode == 1 and "1-254" in r.stdout


@needs_keepalived
def test_once_writes_config_and_answers_a_request(env):
    (env["ha"] / "request").write_text("id=abc\naction=priority\nvalue=20\n")
    r = run(env, "--once")
    assert r.returncode == 0
    cfg = dict(ln.split("=", 1) for ln in open(env["ha"] / "config").read().splitlines())
    assert cfg == {"VIP": "203.0.113.10/24", "ROUTER_ID": "51", "PRIORITY": "150", "INTERFACE": nic()}
    res = dict(ln.split("=", 1) for ln in open(env["ha"] / "result").read().splitlines())
    assert res["id"] == "abc" and res["ok"] == "1" and "→ 20" in res["msg"]
    assert not (env["ha"] / "request").exists() and open(env["ha"] / "helper").read().strip().isdigit()


def test_agent_side(tmp_path, monkeypatch):
    """The agent only accepts HA commands while the helper heartbeat is fresh, hands the
    request over and reads the answer; ha_report() mirrors the shared files."""
    ha = tmp_path / "ha"
    ha.mkdir()
    monkeypatch.setenv("WAF_HA_STATE_FILE", str(ha / "state"))
    monkeypatch.setenv("WAF_HA_VIP", "203.0.113.10")
    monkeypatch.setenv("CONF_DIR", str(tmp_path / "c")); monkeypatch.setenv("NODE_DIR", str(tmp_path / "n"))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "l")); monkeypatch.setenv("STATE_DIR", str(tmp_path / "s"))
    monkeypatch.setenv("GUARDLYNX_URL", "http://127.0.0.1:1")
    sys.modules.pop("agent", None)
    a = importlib.import_module("agent")
    rep = a.ha_report()
    assert rep["configured"] and rep["commands"] is False and rep["state"] is None      # no helper heartbeat yet
    ok, msg = a.ha_request("x1", "priority", 10, timeout=1)
    assert not ok and "helper" in msg
    (ha / "state").write_text("MASTER\n"); (ha / "priority").write_text("150\n")
    (ha / "config").write_text("VIP=203.0.113.10/24\nROUTER_ID=51\nPRIORITY=150\nINTERFACE=eth0\n")
    (ha / "helper").write_text(str(int(time.time())))
    rep = a.ha_report()
    assert rep == {**rep, "configured": True, "state": "MASTER", "priority": 150, "router_id": 51, "interface": "eth0", "commands": True}

    def fake_helper():                                      # what sentinel-waf-ha-helper.sh does on the host
        for _ in range(50):
            if (ha / "request").exists():
                kv = dict(ln.split("=", 1) for ln in (ha / "request").read_text().splitlines())
                (ha / "request").unlink()
                (ha / "result").write_text(f"id={kv['id']}\nok=1\nmsg=priority 150 → {kv['value']}, keepalived reloaded\n")
                return
            time.sleep(0.05)
    threading.Thread(target=fake_helper, daemon=True).start()
    ok, msg = a.ha_request("x2", "priority", 10, timeout=5)
    assert ok and "→ 10" in msg
    a.run_command({"id": "c9", "cmd": "ha_priority", "restore": True})            # no helper answer → honest failure
    r = [x for x in a.CMD_RESULTS if x["id"] == "c9"][0]
    assert r["cmd"] == "ha_priority" and not r["ok"]
