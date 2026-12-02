"""v9.6.2 code-level profiling on the agent: the parsers against REAL tool output (fixtures taken
from py-spy 0.4, JDK 21 jfr / jcmd, Node 22's inspector, phpspy and a .NET 8 EventPipe stream),
process classification, the session / always-on runtime with a fake sampler, and - when the
tools are on this machine (GLX_PROFILE_LIVE=1) - a real profile of a small Python program.

    cd agent && python -m pytest tests/test_profiler962.py -q
"""
import gzip
import json
import os
import subprocess
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from collectors.profiler import detect, dotnetipc, fold, nodecdp, runtime, samplers   # noqa: E402

FX = os.path.join(os.path.dirname(__file__), "fixtures", "profiler")


def fx(name, mode="r"):
    with open(os.path.join(FX, name), mode) as f:
        return f.read()


def top(stacks):
    return max(stacks.items(), key=lambda kv: kv[1])


# -- parsers ---------------------------------------------------------------------------------
def test_pyspy_raw():
    st = fold.parse_pyspy_raw(fx("pyspy.raw"))
    assert st and all(k.startswith("<module> (shop.py);main (shop.py)") for k in st)
    assert "<module> (shop.py);main (shop.py);checkout (shop.py);price_rules (shop.py)" in st
    assert not any(":" in f.split("(")[-1] for k in st for f in k.split(";"))          # line numbers are gone
    assert any("(json/encoder.py)" in k for k in st)                                   # long paths keep their last two parts
    assert fold.parse_pyspy_raw("garbage\n\nfoo;bar x\n") == {}


def test_jfr_text():
    st, n = fold.parse_jfr_text(fx("jfr.txt"))
    assert n >= 5 and sum(st.values()) == n
    k, _ = top(st)
    assert k.startswith("Shop.main;Shop.checkout;") and "(" not in k and "line:" not in k
    assert any(k.endswith("jdk.internal.misc.Unsafe.convEndian") for k in st)          # leaf last


def test_thread_dump_counts_only_working_threads():
    txt = fx("threaddump.txt")
    st, n = fold.parse_thread_dump(txt)
    assert n == sum(st.values()) and 1 <= n <= 2
    assert any(k.startswith("Shop.main;") for k in st)
    assert not any("Reference" in k or "Finalizer" in k or "sleep" in k.lower() for k in st)   # parked JVM threads, the sleeper
    allst, m = fold.parse_thread_dump(txt, include_idle=True)
    assert m > n and any(k.endswith("[waiting]") or k.endswith("[timed_waiting]") for k in allst)
    blocked = ('"worker-1" #12 prio=5 tid=0x1 nid=0x2 waiting for monitor entry\n   java.lang.Thread.State: BLOCKED (on object monitor)\n'
               "\tat com.shop.Cart.add(Cart.java:10)\n\t- waiting to lock <0x1> (a java.lang.Object)\n\tat com.shop.Api.post(Api.java:5)\n\n")
    st2, n2 = fold.parse_thread_dump(blocked)
    assert st2 == {"com.shop.Api.post;com.shop.Cart.add;[blocked on a lock]": 1} and n2 == 1


def test_cpuprofile():
    st, n, iv = fold.parse_cpuprofile(json.loads(fx("node.cpuprofile")))
    assert n == sum(st.values()) and n > 20 and 5 < iv < 20
    assert any("checkout (app/shop.js);priceRules (app/shop.js)" in x for x in st)
    assert not any("(idle)" in x or "(root)" in x for x in st)
    old = {"nodes": [{"id": 1, "callFrame": {"functionName": "(root)"}, "hitCount": 0, "children": [2, 3]},
                     {"id": 2, "callFrame": {"functionName": "work", "url": "file:///srv/a/b.js"}, "hitCount": 7},
                     {"id": 3, "callFrame": {"functionName": "(idle)"}, "hitCount": 50}]}
    assert fold.parse_cpuprofile(old) == ({"work (a/b.js)": 7}, 7, 0.0)


def test_phpspy():
    st, n = fold.parse_phpspy(fx("phpspy.txt"))
    assert n == sum(st.values()) and n >= 3
    assert "<main> (shop.php);checkout (shop.php);price_rules (shop.php)" in st
    assert "<main> (shop.php);usleep" in st                                             # internal functions carry no file


def test_dotnet_nettrace():
    st, n, info = dotnetipc.parse(gzip.decompress(fx("dotnet.nettrace.gz", "rb")))
    assert n == sum(st.values()) and n > 50 and info["methods"] > 100 and info["managed"] > 0
    k, _ = top(st)
    assert k.startswith("Shop.Main;Shop.Checkout;")
    assert not any("Thread.Sleep" in x for x in st)                                     # parked threads are not counted
    with pytest.raises(ValueError):
        dotnetipc.parse(b"not a trace")
    cut = gzip.decompress(fx("dotnet.nettrace.gz", "rb"))[:60000]                        # a stream cut in the middle still parses
    dotnetipc.parse(cut)


def test_fold_helpers():
    st = {}
    fold.add(st, ["a;b", "c\nd", "é" * 300])
    (k,) = st
    assert k.count(";") == 2 and "\n" not in k and len(k.split(";")[2]) == fold.MAX_FRAME and k.isascii()
    deep = {}
    fold.add(deep, [f"f{i}" for i in range(400)])
    (k,) = deep
    fr = k.split(";")
    assert len(fr) == fold.MAX_DEPTH and fr[0] == "f0" and fr[-1] == "f399" and "..." in fr
    many = {f"s{i}": i + 1 for i in range(50)}
    capped, trunc = fold.cap(dict(many), 10)
    assert trunc and len(capped) == 10 and sum(capped.values()) == sum(many.values()) and fold.OTHER in capped
    assert fold.cap(dict(many), 100) == (many, False)
    assert fold.merge({"a": 1}, {"a": 2, "b": 3}) == {"a": 3, "b": 3}


# -- which processes, which tool -------------------------------------------------------------
@pytest.mark.parametrize("name,cmd,want", [
    ("java", ["java", "-Xmx2g", "-jar", "/opt/app/orders-service.jar", "--port=8080"], ("java", "orders-service.jar")),
    ("java", ["/usr/lib/jvm/bin/java", "-cp", "a.jar:b.jar", "-Dx=y", "com.shop.Main", "arg"], ("java", "com.shop.Main")),
    ("java", ["java", "-Dcatalina.base=/opt/tomcat", "-classpath", "x", "org.apache.catalina.startup.Bootstrap", "start"], ("java", "Tomcat")),
    ("java.exe", ["C:\\jdk\\bin\\java.exe", "-jar", "C:\\apps\\api.jar"], ("java", "api.jar")),
    ("javac", ["javac", "A.java"], None),
    ("python3", ["python3", "/srv/shop/app.py"], ("python", "app.py")),
    ("python3.12", ["python3.12", "-m", "gunicorn", "-w", "4", "shop.wsgi:application"], ("python", "gunicorn shop.wsgi:application")),
    ("python", ["python", "manage.py", "runserver"], ("python", "manage.py runserver")),
    ("python3", ["python3", "-c", "print(1)"], None),
    ("python3", ["python3", "--socket", "mgmt.sock"], None),
    ("gunicorn", ["/venv/bin/python", "/venv/bin/gunicorn", "app:app"], ("python", "gunicorn app:app")),
    ("node", ["node", "--max-old-space-size", "4096", "/srv/api/server.js"], ("nodejs", "api/server.js")),
    ("node", ["node", "/usr/lib/node_modules/npm/bin/npm-cli.js", "start"], None),
    ("node", ["node", "-e", "1"], None),
    ("php-fpm8.3", ["php-fpm: pool www"], ("php", "php-fpm pool www")),
    ("php", ["php", "artisan", "queue:work"], ("php", "artisan")),
    ("dotnet", ["dotnet", "/app/ShopApi.dll"], ("dotnet", "ShopApi.dll")),
    ("dotnet", ["dotnet", "build"], None),
    ("nginx", ["nginx: worker process"], None),
])
def test_classify(name, cmd, want):
    got = detect.classify(name, cmd[0] if "/" in cmd[0] or "\\" in cmd[0] else "", cmd)
    assert (got and (got["language"], got["label"])) == want


def test_tool_for(monkeypatch):
    monkeypatch.setattr(detect, "which", lambda *names, near=None: None)
    for lang in ("python", "java", "php"):
        t = detect.tool_for(lang)
        assert t["ready"] is False and t["hint"] and t["hint"].isascii()
    assert detect.tool_for("dotnet")["ready"] is True and detect.tool_for("nodejs")["ready"] is True
    monkeypatch.setattr(detect, "which", lambda *names, near=None: "/usr/bin/" + names[0] if names[0] in ("jcmd",) else None)
    t = detect.tool_for("java")
    assert t["ready"] and t["name"] == "thread dumps" and "jfr" in t["hint"]
    monkeypatch.setattr(detect, "which", lambda *names, near=None: "/usr/bin/" + names[0])
    assert detect.tool_for("java")["name"] == "JDK Flight Recorder" and detect.tool_for("python")["path"] == "/usr/bin/py-spy"


def test_websocket_frames():
    """The WebSocket client masks what it sends and reassembles fragmented frames."""
    import socket
    a, b = socket.socketpair()
    ws = nodecdp.WS.__new__(nodecdp.WS)
    ws.s, ws.buf = a, b""
    ws.send("x" * 300)
    raw = b.recv(4096)
    assert raw[0] == 0x81 and raw[1] == (0x80 | 126) and int.from_bytes(raw[2:4], "big") == 300
    mask, body = raw[4:8], raw[8:]
    assert bytes(c ^ mask[i % 4] for i, c in enumerate(body)) == b"x" * 300
    b.sendall(bytes([0x01, 3]) + b"abc" + bytes([0x89, 0]) + bytes([0x80, 2]) + b"de")   # text fragment, ping, final continuation
    assert ws.recv(2) == "abcde"
    assert b.recv(16)[0] == 0x8A                                                       # the pong
    a.close(); b.close()


# -- runtime (fake sampler) -------------------------------------------------------------------
@pytest.fixture
def rt(monkeypatch):
    target = {"key": "python:app.py", "language": "python", "label": "app.py", "pids": [1], "tool": {"name": "py-spy", "ready": True}}
    monkeypatch.setattr(detect, "find", lambda key: dict(target, key=key, language=key.split(":")[0]) if not key.endswith("Gone") else None)
    calls = []

    def fake(t, seconds, hz=None, stop=None, log=None):
        calls.append((t["key"], seconds, hz))
        end = time.time() + min(seconds, 0.2)
        while time.time() < end and not (stop and stop()):
            time.sleep(0.02)
        if t["key"].endswith("Broken"):
            raise samplers.ProfError("tool failed", "do this")
        return {"stacks": {"main;work": 10}, "samples": 10, "interval_ms": 20.0, "tool": "py-spy", "notes": [], "pids": [1], "truncated": False}
    monkeypatch.setattr(samplers, "run", fake)
    monkeypatch.setattr(runtime, "SLICE_SECONDS", 0.2)
    monkeypatch.setattr(runtime, "MIN_DURATION", 0.2)
    monkeypatch.setattr(runtime, "MIN_SLICE", 0.05)
    r = runtime.Runtime()
    r.calls = calls
    yield r
    for s in r.sessions.values():
        s.stop_flag.set()
    for w in list(r.always.values()):
        w.stop_flag.set()


def wait(cond, seconds=5.0):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def test_session_slices_progress_and_ack(rt):
    assert rt.start({"session_id": "", "key": "x"})["success"] is False
    r = rt.start({"session_id": "s1", "key": "python:app.py", "duration_s": 0.7, "hz": 100})
    assert r["success"] and r["state"] == "running" and r["tool"] == "py-spy"
    assert rt.start({"session_id": "s1", "key": "python:app.py"})["already"] is True
    assert "already being profiled" in rt.start({"session_id": "s2", "key": "python:app.py", "duration_s": 1})["error"]
    assert rt.start({"session_id": "s3", "key": "java:Gone"})["error"].startswith("no running process")
    assert wait(lambda: rt.status({"session_id": "s1"})["state"] == "done")
    st = rt.status({"session_id": "s1", "after": 0})
    assert st["progress"] == 100 and st["samples"] == 10 * st["last_seq"] and len(st["slices"]) == st["last_seq"] >= 2
    assert st["slices"][0]["stacks"] == {"main;work": 10} and st["slices"][0]["seq"] == 1 and st["slices"][0]["start"] < st["slices"][0]["end"]
    again = rt.status({"session_id": "s1", "after": 1})                       # acknowledging slice 1 frees it on the agent
    assert [s["seq"] for s in again["slices"]] == list(range(2, st["last_seq"] + 1)) and again["samples"] == st["samples"]
    assert rt.calls[0] == ("python:app.py", 0.2, 100)
    assert rt.status({"session_id": "nope"})["state"] == "lost"


def test_session_cancel_and_failure(rt):
    rt.start({"session_id": "c1", "key": "python:app.py", "duration_s": 30})
    assert wait(lambda: rt.status({"session_id": "c1"})["samples"] > 0)
    assert rt.cancel({"session_id": "c1"})["state"] == "cancelling"
    assert wait(lambda: rt.status({"session_id": "c1"})["state"] == "cancelled")
    rt.start({"session_id": "f1", "key": "python:Broken", "duration_s": 30})
    assert wait(lambda: rt.status({"session_id": "f1"})["state"] == "failed", 10)
    st = rt.status({"session_id": "f1"})
    assert st["error"] == "tool failed" and st["hint"] == "do this" and st["slices"] == []


def test_always_on_follows_the_server_list(rt, monkeypatch):
    want = [{"key": "python:app.py", "every_s": 20, "slice_s": 2}, {"key": "java:Gone"}]
    r = rt.pull({"targets": want, "after": {}})
    assert {t["key"] for t in r["targets"]} == {"python:app.py", "java:Gone"}
    assert wait(lambda: rt.always["python:app.py"].seq >= 1)
    r = rt.pull({"targets": want, "after": {}})
    by = {t["key"]: t for t in r["targets"]}
    assert [s["seq"] for s in by["python:app.py"]["slices"]] == [1] and by["python:app.py"]["error"] is None
    assert by["java:Gone"]["slices"] == [] and "no running process" in by["java:Gone"]["error"]
    assert rt.calls[0][1] == 2.0 and rt.calls[0][2] == runtime.ALWAYS_HZ["python"]
    r = rt.pull({"targets": want, "after": {"python:app.py": 1}})             # acknowledged: not sent again
    assert {t["key"]: len(t["slices"]) for t in r["targets"]}["python:app.py"] == 0
    r = rt.pull({"targets": want, "after": {"python:app.py": 99}})            # the server is ahead (agent restarted): start over
    assert r["success"]
    w = rt.always["java:Gone"]
    r = rt.pull({"targets": [want[0]], "after": {}})                          # removed from the list -> its thread ends
    assert list(rt.always) == ["python:app.py"] and w.stop_flag.is_set()
    # a session on the same target has priority: the always-on slice is skipped, not queued
    rt.pull({"targets": [], "after": {}})
    assert rt.always == {}
    # no pull for IDLE_STOP seconds -> the sampler ends by itself
    monkeypatch.setattr(runtime, "IDLE_STOP", 0.1)
    rt.pull({"targets": [{"key": "python:app.py", "every_s": 20, "slice_s": 2}], "after": {}})
    w = rt.always["python:app.py"]
    rt.last_pull = time.time() - 5
    w.stop_flag.set(); w.thread.join(2)
    w.stop_flag.clear()
    w.run(rt)
    assert "python:app.py" not in rt.always


def test_commands_registered():
    from utils import commands
    commands.load()
    for c in ("apm_profile_targets", "apm_profile_start", "apm_profile_status", "apm_profile_cancel", "apm_profile_pull"):
        assert c in commands.REGISTRY
    r = commands.dispatch("apm_profile_targets", {"sample": 0})
    assert r["success"] and isinstance(r["targets"], list) and r["languages"] == list(detect.LANGUAGES)
    assert all("exe" not in t and json.dumps(t).isascii() for t in r["targets"])


# -- live: a real profile --------------------------------------------------------------------
@pytest.mark.skipif(os.getenv("GLX_PROFILE_LIVE") != "1" or not detect.which("py-spy"), reason="needs py-spy and GLX_PROFILE_LIVE=1")
def test_live_python_profile(tmp_path, monkeypatch):
    monkeypatch.setattr(detect, "_own_pids", lambda: {os.getpid()})          # the test's own child is the application here
    app = tmp_path / "glxliveapp.py"
    app.write_text("def burn(n):\n    s = 0\n    for i in range(n):\n        s += i % 7\n    return s\n\nwhile True:\n    burn(300000)\n")
    p = subprocess.Popen([sys.executable, str(app)])
    try:
        time.sleep(0.5)
        t = detect.find("python:glxliveapp.py")
        assert t and t["pids"] == [p.pid] and t["tool"]["ready"]
        r = samplers.run(t, 2, 50)
        assert r["samples"] > 20 and r["tool"] == "py-spy"
        assert any(k.endswith("burn (glxliveapp.py)") for k in r["stacks"])
    finally:
        p.kill()
