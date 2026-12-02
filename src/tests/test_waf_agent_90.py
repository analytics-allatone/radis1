"""Gateway agent 9.0 (gateway/agent.py), no nginx needed: container lines folded into
WAF → Logs (kind container), the persisted log queue (bounded, dropped counter, survives a
restart), classification of failed calls to RADIS, the outage record shipped on the
first success, `serving` after an apply and after restoring the last good configuration,
and stdout/stderr capture of the agent process.

    cd src && python -m pytest tests/test_waf_agent_90.py -q
"""
import importlib
import json
import os
import socket
import ssl
import subprocess
import sys
import textwrap
import urllib.error

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GW = os.path.join(os.path.dirname(SRC), "gateway")
sys.path.insert(0, GW)
sys.path.insert(0, SRC)


def _load(tmp_path, monkeypatch, **env):
    for k, v in (("CONF_DIR", "sentinel"), ("STATE_DIR", "state"), ("LOG_DIR", "logs"), ("NODE_DIR", "node")):
        monkeypatch.setenv(k, str(tmp_path / v))
    monkeypatch.setenv("WAF_HA_STATE_FILE", str(tmp_path / "ha" / "state"))
    monkeypatch.setenv("GUARDLYNX_URL", "http://10.0.0.20:8000")
    for k, v in env.items():
        monkeypatch.setenv(k, str(v))
    sys.modules.pop("agent", None)
    a = importlib.import_module("agent")
    a.LOGBUF.clear()
    return a


@pytest.fixture()
def agent(tmp_path, monkeypatch):
    return _load(tmp_path, monkeypatch)


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def container(a):
    return [e for e in a.LOGBUF if e["kind"] == "container"]


# ── container lines ──────────────────────────────────────────────────────────
def test_key_and_level(agent):
    k = agent.container_key
    assert k("upload paused 5 s: x; buffered events=0 rollups=12 logs=221") == \
        k("upload paused 5 s: x; buffered events=3 rollups=99 logs=4410")
    assert k("at 2026-11-01T10:00:00Z took 1.5 s") == k("at 2026-11-02T11:22:33Z took 20 s")
    assert k("bundle request failed: timed out") != k("bundle request failed: [Errno 113] No route to host")
    lv = agent.container_level
    assert lv("bundle request failed: RADIS unreachable: timed out") == "error"
    assert lv("configuration abc rejected, kept previous") == "error"
    assert lv("RADIS unreachable") == "error"
    assert lv("upload paused 5 s; buffered events=0") == "warn"
    assert lv("nginx -t: nginx: [warn] protocol options redefined") == "warn"
    assert lv("retrying in 5 s") == "warn"
    assert lv("applied configuration abc") == "info"


def test_outage_lines_fold_into_one_entry_while_unsent(agent, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(agent.time, "time", clock)
    monkeypatch.setattr(agent, "_emit", lambda text: None)
    for i in range(19 * 720):                               # 19 h of "upload paused" every 5 s
        agent.log(f"upload paused 5 s: /logs: HTTP 0 timed out; buffered events=0 rollups={i} logs={i * 2}")
        clock.t += 5
        if i % 60 == 0:
            agent.CONTAINER.flush(clock.t)
    rows = container(agent)
    assert len(rows) == 1
    e = rows[0]
    assert e["count"] == 19 * 720 and e["level"] == "warn"             # "paused" → warn
    assert e["detail"]["first_ts"] == agent._iso(1_800_000_000.0)
    assert e["detail"]["last_ts"] == agent._iso(1_800_000_000.0 + 5 * (19 * 720 - 1))
    assert e["detail"]["last"].endswith(f"logs={(19 * 720 - 1) * 2}")
    assert e["message"].endswith("rollups=0 logs=0")


def test_repeats_after_upload_are_held_and_queued_once_per_window(agent, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(agent.time, "time", clock)
    monkeypatch.setattr(agent, "_emit", lambda text: None)
    sent = []
    monkeypatch.setattr(agent, "safe_call", lambda m, p, body=None, timeout=20: (sent.extend(body), (200, {}))[1])
    agent.log("bundle request failed: HTTP 500: render error 1")
    agent._post_logs()
    assert len(sent) == 1 and "_q" not in sent[0] and "_k" not in sent[0]           # private fields stay local
    for i in range(30):                                      # every 10 s for 5 min, RADIS reachable
        clock.t += 10
        agent.log(f"bundle request failed: HTTP 500: render error {i}")
        agent.CONTAINER.flush(clock.t)
    agent._post_logs()
    assert len(sent) == 2 and sent[1]["count"] == 30
    assert sent[1]["detail"]["first_ts"] == agent._iso(1_800_000_010.0)
    agent.log("something else entirely")
    agent._post_logs()
    assert sent[-1]["message"] == "something else entirely" and sent[-1]["count"] == 1


def test_failed_upload_puts_the_batch_back_and_folds_held_repeats(agent, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(agent.time, "time", clock)
    monkeypatch.setattr(agent, "_emit", lambda text: None)

    def slow_fail(m, p, body=None, timeout=20):              # repeats arrive while the upload is in flight
        for _ in range(3):
            clock.t += 5
            agent.log("upload paused 5 s: x logs=9")
        return 0, "timed out"
    monkeypatch.setattr(agent, "safe_call", slow_fail)
    agent.log("upload paused 5 s: x logs=1")
    with pytest.raises(ConnectionError):
        agent._post_logs()
    rows = container(agent)
    assert len(rows) == 1 and rows[0]["count"] == 4 and rows[0]["_q"] is True


def test_timeout_outage_with_uploads_in_flight_still_folds_to_one_entry_per_line(agent, monkeypatch):
    """Each upload attempt hangs 20 s (timeout) — repeats arriving meanwhile must not open new entries."""
    clock = Clock()
    monkeypatch.setattr(agent.time, "time", clock)
    monkeypatch.setattr(agent, "_emit", lambda text: None)

    def hang(m, p, body=None, timeout=20):
        for _ in range(4):                                  # 20 s in flight, a line every 5 s
            clock.t += 5
            agent.log("bundle request failed: RADIS unreachable: timed out")
            agent.CONTAINER.flush(clock.t)
        return 0, "timed out"
    monkeypatch.setattr(agent, "safe_call", hang)
    agent.log("bundle request failed: RADIS unreachable: timed out")
    for _ in range(2 * 3600 // 25):                         # 2 h: attempt (20 s) + backoff (5 s)
        with pytest.raises(ConnectionError):
            agent._post_logs()
        clock.t += 5
        agent.log("upload paused 5 s: /logs: HTTP 0 timed out; buffered events=0 rollups=0 logs=2")
        agent.CONTAINER.flush(clock.t)
    rows = container(agent)
    assert sorted(e["message"][:20] for e in rows) == ["bundle request faile", "upload paused 5 s: /"]
    assert next(e for e in rows if e["message"].startswith("bundle"))["count"] == 1 + 4 * (2 * 3600 // 25)
    assert all(e["_q"] and not e["_f"] for e in rows)


def test_spool_written_during_an_upload_keeps_the_batch(agent, monkeypatch, tmp_path):
    monkeypatch.setattr(agent, "_emit", lambda text: None)
    for i in range(3):
        agent.glog("nginx", "error", f"line {i}")
    seen = {}

    def mid_upload(m, p, body=None, timeout=20):
        assert len(agent.LOGBUF) == 0                       # all 3 in flight
        agent.save_log_spool(force=True)                    # e.g. the periodic save or a stop right now
        seen["spool"] = json.load(open(tmp_path / "state" / "logspool.json"))["logs"]
        return 0, "timed out"
    monkeypatch.setattr(agent, "safe_call", mid_upload)
    with pytest.raises(ConnectionError):
        agent._post_logs()
    assert [e["message"] for e in seen["spool"]] == ["line 0", "line 1", "line 2"]
    assert [e["message"] for e in agent.LOGBUF] == ["line 0", "line 1", "line 2"] and agent.INFLIGHT == []


def test_queue_is_bounded_with_a_dropped_counter_reported_once(tmp_path, monkeypatch):
    a = _load(tmp_path, monkeypatch, LOG_BUFFER=50)
    for i in range(80):
        a.glog("nginx", "error", f"distinct line {chr(65 + i % 26)}{i}")
    assert len(a.LOGBUF) == 50 and a.STATE["dropped_logs"] == 30
    sent = []
    monkeypatch.setattr(a, "safe_call", lambda m, p, body=None, timeout=20: (sent.extend(body), (200, {}))[1])
    a._post_logs()
    notes = [e for e in a.LOGBUF if "dropped" in e["message"]]
    assert len(notes) == 1 and notes[0]["detail"]["dropped"] == 30
    a._post_logs()
    a._post_logs()
    assert len([e for e in sent if "dropped" in e["message"]]) == 1


def test_spool_survives_a_restart_and_is_bounded_on_disk(tmp_path, monkeypatch):
    a = _load(tmp_path, monkeypatch, LOG_SPOOL_MB="0.02")       # 20 KB on disk
    monkeypatch.setattr(a, "_emit", lambda text: None)
    for i in range(400):
        a.glog("nginx", "error", f"upstream line {i} " + "x" * 60)
    a.log("bundle request failed: RADIS unreachable: timed out")
    a.CONN.failure("timeout", "timed out", "/bundle")
    written = a.save_log_spool()
    assert 0 < written <= 20 * 1024
    raw = json.load(open(tmp_path / "state" / "logspool.json"))
    assert raw["dropped"] == a.STATE["dropped_logs"] > 0 and raw["connectivity"]["cur"]["attempts"] == 1
    kept = len(raw["logs"])
    assert kept == len(a.LOGBUF) - 1 < 401                                  # + the "dropped" notice logged after the trim
    assert a.LOGBUF[-1]["message"].startswith("log queue over 0.02 MB: dropped the")
    assert [e for e in raw["logs"] if e["kind"] == "nginx"][-1]["message"].startswith("upstream line 399")   # newest kept
    assert raw["logs"][-1]["message"].startswith("cannot reach RADIS")     # the diagnosis printed at the first failure
    assert not os.path.exists(tmp_path / "state" / "logspool.json.tmp")
    assert a.save_log_spool() > 0                                          # the trim notice is new
    assert a.save_log_spool() == 0                                         # unchanged: no rewrite
    # restart: a fresh module reads the queue back, the outage continues, repeats keep folding
    b = _load(tmp_path, monkeypatch, LOG_SPOOL_MB="0.02")
    monkeypatch.setattr(b, "_emit", lambda text: None)
    b.load_spool()
    assert b.STATE["dropped_logs"] == raw["dropped"]
    assert b.CONN.report()["current_failure_s"] >= 0 and b.CONN.cur["attempts"] == 1
    assert len([e for e in b.LOGBUF if e["kind"] != "container" or "restored" not in e["message"]]) == kept + 1
    b.log("bundle request failed: RADIS unreachable: timed out")
    folded = [e for e in b.LOGBUF if e["kind"] == "container" and e["message"].startswith("bundle request failed")]
    assert len(folded) == 1 and folded[0]["count"] == 2                   # merged into the restored entry


def test_v89_spool_with_logs_is_read(agent, tmp_path):
    os.makedirs(tmp_path / "state", exist_ok=True)
    json.dump({"events": [{"site_id": 1}], "rollups": [], "logs": [{"ts": "2026-11-01T00:00:00Z", "kind": "sync", "level": "info",
                                                                     "message": "old", "detail": None, "count": 1}]},
              open(tmp_path / "state" / "spool.json", "w"))
    agent.load_spool()
    assert any(e["message"] == "old" for e in agent.LOGBUF) and len(agent.QUEUE) == 1
    assert not os.path.exists(tmp_path / "state" / "spool.json")


# ── connectivity ─────────────────────────────────────────────────────────────
def test_error_classification(agent):
    c = agent.classify_error
    assert c(urllib.error.URLError(socket.timeout("timed out"))) == "timeout"
    assert c(TimeoutError("The read operation timed out")) == "timeout"
    assert c(urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))) == "refused"
    assert c(urllib.error.URLError(OSError(113, "No route to host"))) == "no_route"
    assert c(urllib.error.URLError(socket.gaierror(-2, "Name or service not known"))) == "dns"
    assert c(urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed"))) == "tls"
    assert c(ConnectionResetError(104, "Connection reset by peer")) == "reset"
    assert c(urllib.error.URLError("unknown url type")) == "other"


def test_safe_call_feeds_the_tracker(agent, monkeypatch):
    monkeypatch.setattr(agent, "_emit", lambda text: None)
    answers = iter([(401, "unknown gateway token"), (503, "busy"), (500, "render error")])
    monkeypatch.setattr(agent, "call", lambda *a, **k: next(answers))
    agent.safe_call("GET", "/bundle?node=1")
    agent.safe_call("POST", "/status", {})
    assert agent.CONN.cur["errors"] == {"http_401": 1, "http_5xx": 1}
    assert agent.CONN.cur["url"].endswith("/api/v1/waf-gateway/status")
    agent.safe_call("GET", "/bundle")                      # HTTP 500: RADIS answers — the outage ends
    assert agent.CONN.cur is None and agent.CONN.last_outage["attempts"] == 2

    def boom(*a, **k):
        raise urllib.error.URLError(OSError(113, "No route to host"))
    monkeypatch.setattr(agent, "call", boom)
    assert agent.safe_call("GET", "/bundle") == (0, "[Errno 113] No route to host")
    assert agent.CONN.cur["errors"] == {"no_route": 1}


def test_outage_record_on_recovery(agent, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(agent.time, "time", clock)
    printed = []
    monkeypatch.setattr(agent, "_emit", printed.append)
    start = clock.t
    for i in range(19 * 360):                              # 19 h, an attempt every 10 s
        agent.CONN.failure("timeout" if i % 3 else "no_route", "timed out", "/bundle")
        clock.t += 10
    diag = [p for p in printed if "RADIS" in p and "Fix:" in p]
    assert len(diag) == 1 + (19 * 3600 - 10) // 600                 # first failure + every 10 min, not every attempt
    assert "cannot reach RADIS at http://10.0.0.20:8000/api/v1/waf-gateway/bundle" in diag[0]
    rep = agent.CONN.report()
    assert rep["current_failure_s"] == 19 * 3600 and rep["current"]["cause"] == "timeout"
    agent.CONN.success()
    rows = [e for e in agent.LOGBUF if e["kind"] == "connectivity"]
    assert len(rows) == 1
    e = rows[0]
    assert e["level"] == "error"
    assert e["message"].startswith(f"RADIS was unreachable from {agent._iso(start)} to {agent._iso(clock.t)} (19 h 0 min; 6840 attempt(s): "
                                   "4560 timeout, 2280 no route to host)")
    assert "firewall drops the container's outbound traffic" in e["message"]
    assert "sudo bash waf-firewall.sh apply" in e["detail"]["fix"] and "OCI security list" in e["detail"]["fix"]
    assert e["detail"]["errors"] == {"timeout": 4560, "no_route": 2280} and e["detail"]["cause"] == "timeout"
    rep = agent.CONN.report()
    assert rep["outages_24h"] == 1 and rep["current_failure_s"] == 0 and rep["last_outage"]["duration_s"] == 19 * 3600
    agent.CONN.success()                                   # no outage open: nothing more
    assert len([e for e in agent.LOGBUF if e["kind"] == "connectivity"]) == 1


@pytest.mark.parametrize("cls,needle", [("refused", "RADIS is down or restarting"), ("http_401", "Rotate token"),
                                        ("dns", "cannot resolve 10.0.0.20"), ("tls", "--ca"), ("no_route", "waf-firewall.sh apply")])
def test_short_outage_is_a_warning_with_the_right_fix(agent, monkeypatch, cls, needle):
    clock = Clock()
    monkeypatch.setattr(agent.time, "time", clock)
    monkeypatch.setattr(agent, "_emit", lambda text: None)
    agent.CONN.failure(cls, "x", "/status")
    clock.t += 30
    agent.CONN.success()
    [e] = [e for e in agent.LOGBUF if e["kind"] == "connectivity"]
    assert e["level"] == "warn" and needle in (e["message"] + e["detail"]["fix"])


# ── deployment truth: serving ────────────────────────────────────────────────
def _bundle(version="v1"):
    from waf_engine import gateway_render as G
    pool = {"id": 1, "name": "default", "servers": [{"host": "127.0.0.1", "port": 8099, "scheme": "http"}]}
    sites = []
    for sid, host, cert in ((5, "allatone.tech", {"fullchain": "-----BEGIN CERTIFICATE-----\nx\n", "key": "k"}), (7, "shop.bank.in", None)):
        sites.append({"id": sid, "name": host, "hostname": host, "mode": "enforce", "tls": bool(cert), "rules": [], "pools": [pool],
                      "routes": [], "default_pool_id": 1, "cert": cert, "redirects": [], "acme": {}})
    out = G.render({"sites": sites, "blocklist": [], "settings": {"node_local": True}})
    files = {**out["files"], "VERSION": version + "\n"}            # as in a real bundle: VERSION = its version
    return {"version": version, "files": files, "warnings": [],
            "manifest": [{"site_id": 5, "hostname": "allatone.tech", "served": True, "https": True},
                         {"site_id": 7, "hostname": "shop.bank.in", "served": True, "https": False},
                         {"site_id": 9, "hostname": "dnsonly.bank.in", "served": False, "reason": "DNS only"}]}


EXPECT = [{"site_id": 5, "hostname": "allatone.tech", "https": True}, {"site_id": 7, "hostname": "shop.bank.in", "https": False}]


def test_serving_is_read_from_the_configuration_files(agent):
    b = _bundle()
    assert agent.serving_from_files(b["files"]) == EXPECT
    assert agent.bundle_serving({"files": {}, "manifest": b["manifest"]}) == EXPECT     # fallback: manifest


def _sync_fakes(agent, monkeypatch, bundle, posted):
    def fake_call(method, path, body=None, timeout=20):
        if path.startswith("/bundle"):
            return (200, bundle) if bundle else (304, None)
        posted.append(body)
        return 200, {"ok": True}
    monkeypatch.setattr(agent, "call", fake_call)
    monkeypatch.setattr(agent, "ensure_nginx", lambda: None)
    monkeypatch.setattr(agent, "refresh_geo", lambda force=False: False)
    monkeypatch.setattr(agent, "nginx_version", lambda: "1.24.0")
    monkeypatch.setattr(agent, "stub_stats", lambda: {})
    monkeypatch.setattr(agent, "_emit", lambda text: None)


def test_serving_after_apply_and_after_restore(tmp_path, monkeypatch):
    a = _load(tmp_path, monkeypatch)
    posted = []
    _sync_fakes(a, monkeypatch, _bundle("v1"), posted)
    monkeypatch.setattr(a, "apply_bundle", lambda b: ("applied", ""))
    a.sync_once()
    st = posted[-1]
    assert st["serving"] == EXPECT and st["serving_version"] == "v1" and st["version"] == "v1"
    assert st["connectivity"] == {"last_outage": None, "outages_24h": 0, "current_failure_s": 0}
    assert json.load(open(tmp_path / "state" / "last-bundle.json"))["serving"] == EXPECT
    # a rejected newer bundle: nginx keeps running v1, so serving stays v1
    _sync_fakes(a, monkeypatch, {**_bundle("v2"), "files": {"VERSION": "v2\n"}}, posted)
    monkeypatch.setattr(a, "apply_bundle", lambda b: ("rejected", "nginx: [emerg] x"))
    a.sync_once()
    assert posted[-1]["serving"] == EXPECT and posted[-1]["serving_version"] == "v1"

    # restart with an empty configuration directory: the last good bundle is restored
    b = _load(tmp_path, monkeypatch)
    monkeypatch.setattr(b, "_emit", lambda text: None)
    monkeypatch.setattr(b, "apply_bundle", lambda bb: ("applied", ""))
    b.restore_last_good()
    assert b.STATE["serving"] == EXPECT and b.STATE["serving_version"] == "v1"
    assert any(e["message"].startswith("restored the last good configuration v1") for e in b.LOGBUF)

    # restart with the configuration still in place, saved by an 8.9 agent (no serving in the file)
    c = _load(tmp_path, monkeypatch)
    conf = tmp_path / "sentinel"
    for rel, content in _bundle("v1")["files"].items():
        p = conf / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    lb = json.load(open(tmp_path / "state" / "last-bundle.json"))
    lb.pop("serving")
    json.dump(lb, open(tmp_path / "state" / "last-bundle.json", "w"))
    c.restore_last_good()
    assert c.STATE["version"] == "v1" and c.STATE["serving"] == EXPECT
    assert c.serving_report() == {"serving": EXPECT, "serving_version": "v1"}


def test_serving_report_without_configuration(agent):
    assert agent.serving_report() == {"serving": [], "serving_version": None}


def test_agent_version(agent):
    assert agent.AGENT_VERSION == "9.14.0"


# ── stdout / stderr capture ──────────────────────────────────────────────────
def test_output_capture_ships_everything_on_stdout_and_stderr(tmp_path):
    script = tmp_path / "run.py"
    out = tmp_path / "buf.json"
    script.write_text(textwrap.dedent(f"""
        import json, os, subprocess, sys, threading, time
        sys.path.insert(0, {GW!r})
        os.environ.update(STATE_DIR={str(tmp_path / 's')!r}, GUARDLYNX_URL="http://x:1")
        import agent
        assert agent.capture_output()
        agent.log("agent line 1")
        print("plain print"); sys.stdout.flush()
        print("nginx: [emerg] bind() to 0.0.0.0:443 failed", file=sys.stderr); sys.stderr.flush()
        subprocess.run(["sh", "-c", "echo child says hello >&2"])
        def bad():
            raise ValueError("boom in thread")
        t = threading.Thread(target=bad); t.start(); t.join()
        time.sleep(0.5)
        json.dump([{{k: v for k, v in e.items() if not k.startswith("_")}} for e in agent.LOGBUF], open({str(out)!r}, "w"))
    """))
    p = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    for s in ("agent line 1", "plain print", "bind() to 0.0.0.0:443 failed", "child says hello", "boom in thread"):
        assert s in p.stdout                                         # still printed (podman logs)
    rows = json.load(open(out))
    msgs = {e["message"]: e for e in rows if e["kind"] == "container"}
    assert msgs["agent line 1"]["detail"]["source"] == "agent"
    assert msgs["plain print"]["detail"]["source"] == "output" and msgs["plain print"]["level"] == "info"
    assert msgs["nginx: [emerg] bind() to 0.0.0.0:443 failed"]["level"] == "error"
    assert "child says hello" in msgs
    tb = [m for m in msgs if "Traceback" in m]
    assert len(tb) == 1 and tb[0].rstrip().endswith("ValueError: boom in thread") and msgs[tb[0]]["level"] == "error"
    assert sum(1 for e in rows if e["message"] == "agent line 1") == 1          # never shipped twice
