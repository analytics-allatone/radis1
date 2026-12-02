"""Gateway agent 8.9 additions that need no nginx: the load meter (CPU / memory /
requests per second between two reports), ha_report without keepalived, probe state
machine (rise / fall), include files resumed after a container restart, and the status
payload shape the server expects.

    cd src && python -m pytest tests/test_waf_agent_89.py -q
"""
import importlib
import json
import os
import sys
import time

import pytest

GW = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "gateway")
sys.path.insert(0, GW)


@pytest.fixture()
def agent(tmp_path, monkeypatch):
    for k, v in (("CONF_DIR", "sentinel"), ("STATE_DIR", "state"), ("LOG_DIR", "logs"), ("NODE_DIR", "node")):
        monkeypatch.setenv(k, str(tmp_path / v))
    monkeypatch.setenv("WAF_HA_STATE_FILE", str(tmp_path / "ha" / "state"))
    monkeypatch.setenv("GUARDLYNX_URL", "http://127.0.0.1:1")
    sys.modules.pop("agent", None)
    a = importlib.import_module("agent")
    a.LOGBUF.clear()
    return a


def test_load_meter_between_reports(agent, monkeypatch):
    m = agent.LoadMeter()
    clock = [1000.0]
    monkeypatch.setattr(agent.time, "time", lambda: clock[0])
    monkeypatch.setattr(agent, "cpu_usage_us", lambda: 5_000_000.0)
    monkeypatch.setattr(agent, "memory_mb", lambda: (800.0, 1600.0))
    monkeypatch.setattr(agent.os, "cpu_count", lambda: 2)
    first = m.sample({"active_connections": 10, "requests_total": 1000})
    assert first["mem_pct"] == 50.0 and first["connections"] == 10 and "cpu_pct" not in first   # no interval yet
    clock[0] = 1010.0
    monkeypatch.setattr(agent, "cpu_usage_us", lambda: 5_000_000.0 + 4_000_000.0)             # 4 s of CPU in 10 s on 2 cores
    second = m.sample({"active_connections": 12, "requests_total": 1600})
    assert second["cpu_pct"] == 20.0 and second["rps"] == 60.0 and second["requests"] == 600 and second["interval_s"] == 10.0


def test_probe_state_machine_rise_fall(agent, tmp_path):
    ups = {"upstreams": [{"name": "s1_p1", "scheme": "http", "include": True, "max_fails": 3, "fail_timeout_s": 30,
                          "servers": [{"addr": "10.0.0.5:80", "host": "10.0.0.5", "port": 80, "weight": 1, "backup": False, "enabled": True}],
                          "health": {"enabled": True, "path": "/h", "interval_s": 5, "timeout_s": 2, "expected": "200", "rise": 2, "fall": 2}}]}
    agent.PROBER.load_bundle(json.dumps(ups))
    inc = os.path.join(agent.UPSTREAM_DIR, "s1_p1.conf")
    assert os.path.exists(inc) and "down" not in open(inc).read()
    ok = {"ok": True, "status": 200, "latency_ms": 1.0, "error": None}
    bad = {"ok": False, "status": 503, "latency_ms": 1.0, "error": "HTTP 503"}
    now = time.time()
    assert agent.PROBER._apply("s1_p1", "10.0.0.5:80", ok, now) is True          # unknown → up counts as a change
    assert agent.PROBER._apply("s1_p1", "10.0.0.5:80", bad, now) is False        # 1 failure < fall 2
    assert agent.PROBER._apply("s1_p1", "10.0.0.5:80", bad, now) is True         # flipped to down
    rep = agent.PROBER.report()[0]
    assert rep["up"] is False and rep["fails"] == 2 and rep["error"] == "HTTP 503"
    with agent.PROBER.lock:
        agent.PROBER._write_includes()
    assert open(inc).read().rstrip().endswith("down;") is False                  # the only origin: never marked down
    assert agent.PROBER._apply("s1_p1", "10.0.0.5:80", ok, now) is False         # 1 success < rise 2
    assert agent.PROBER._apply("s1_p1", "10.0.0.5:80", ok, now) is True
    assert any("DOWN" in e["message"] for e in agent.LOGBUF) and any("UP" in e["message"] for e in agent.LOGBUF)
    # the due list honours interval_s
    assert agent.PROBER._due(now) == [] and len(agent.PROBER._due(now + 6)) == 1


def test_restart_resumes_probes_from_the_applied_bundle(agent, tmp_path):
    conf = tmp_path / "sentinel"
    conf.mkdir()
    (conf / "VERSION").write_text("abc\n")
    (conf / "upstreams.json").write_text(json.dumps({"upstreams": [{"name": "bg3", "scheme": "http", "include": True,
        "servers": [{"addr": "10.0.0.9:80", "host": "10.0.0.9", "port": 80, "weight": 2, "backup": False, "enabled": True}],
        "health": {"enabled": True, "path": "/", "interval_s": 10, "timeout_s": 3, "expected": "200-399", "rise": 2, "fall": 3}}]}))
    agent.restore_last_good()
    assert agent.STATE["version"] == "abc"
    assert os.path.exists(os.path.join(agent.UPSTREAM_DIR, "bg3.conf"))
    assert [r["addr"] for r in agent.PROBER.report()] == ["10.0.0.9:80"]


def test_ha_report_without_keepalived(agent):
    rep = agent.ha_report()
    assert rep["configured"] is False and rep["commands"] is False and rep["state"] is None
