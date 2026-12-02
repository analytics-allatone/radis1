"""APM - reading a JVM thread dump of a WebLogic server (v9.11.0).

analyse(dump)  the dump text (JVMRuntime.threadStackDump, jstack, kill -3 - HotSpot or JRockit layout) as:
    {threads: N, by_state, by_pool, stuck: [...], hogging: [...], blocked: [...], hot_spots: [...],
     locks: [...], deadlock: bool, findings: [{title, why, do}]}
  a thread = {name, pool (STUCK | ACTIVE | STANDBY | HOGGING | None), state, waits_on, what, app_frame,
              top, frames: [first 40], lock_wanted, locks_held}
  waits_on:  database | network | lock | file | idle | running | sleeping | other
  app_frame: the first frame that is the application's own code (not java.*, weblogic.*, the JDBC driver ...)
             - the line of the application that the thread is in.
  hot_spots: threads grouped by the same top frames: where the server's work is right now.

Nothing is guessed: `what` quotes the frame the classification rests on.
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Optional

HEAD = re.compile(r'^"(?P<name>.+)"(?P<rest>.*)$')
FRAME = re.compile(r"^\s*at\s+(?P<f>[\w.$<>/\[\]-]+(?:\((?P<src>[^)]*)\))?)")
STATE = re.compile(r"java\.lang\.Thread\.State:\s*([A-Z_]+)")
POOL = re.compile(r"^\[(STUCK|ACTIVE|STANDBY|HOGGING)\]")
LOCK_WANT = re.compile(r"-+\s*(?:waiting to lock|Blocked trying to get lock:?)\s*<?([0-9a-fx@\w.$/]+)>?", re.I)
LOCK_HELD = re.compile(r"(?:-\s*locked|\^--\s*Holding lock:?)\s*<?([0-9a-fx@\w.$/]+)>?", re.I)
PLATFORM = ("java.", "javax.", "jdk.", "sun.", "com.sun.", "weblogic.", "com.bea.", "com.oracle.", "oracle.jdbc.", "oracle.net.",
            "oracle.security.", "oracle.dms.", "oracle.ucp.", "oracle.jrockit.", "jrockit.", "org.apache.", "org.jboss.", "com.mysql.",
            "org.postgresql.", "org.mariadb.", "com.microsoft.sqlserver.", "org.eclipse.", "com.tangosol.", "kodo.", "org.glassfish.",
            "com.rsa.", "netscape.", "antlr.", "org.springframework.", "org.hibernate.", "oracle.toplink.", "org.eclipse.persistence.")
DB = ("oracle.jdbc.", "oracle.net.ns.", "java.sql.", "com.mysql.", "org.postgresql.", "org.mariadb.", "com.microsoft.sqlserver.", "weblogic.jdbc.")
NET = ("java.net.SocketInputStream", "java.net.PlainSocketImpl", "sun.nio.ch.", "java.net.Socket", "sun.security.ssl.", "weblogic.socket.",
       "java.net.DualStackPlainSocketImpl", "java.net.SocketOutputStream", "sun.net.www.")
FILE_IO = ("java.io.FileInputStream", "java.io.FileOutputStream", "java.io.RandomAccessFile", "sun.nio.fs.", "java.io.WinNTFileSystem",
           "java.io.UnixFileSystem")
IDLE = ("weblogic.work.ExecuteThread.waitForRequest", "weblogic.kernel.ExecuteThread.waitForRequest", "weblogic.socket.NIOSocketMuxer",
        "weblogic.socket.EPollSocketMuxer", "weblogic.socket.PosixSocketMuxer", "weblogic.socket.NTSocketMuxer", "weblogic.timers.",
        "java.util.concurrent.ThreadPoolExecutor.getTask", "java.lang.ref.ReferenceQueue.remove", "weblogic.utils.concurrent.")


def _is_app(frame: str) -> bool:
    f = frame.split("(")[0]
    return "." in f and not f.startswith(PLATFORM)


def _classify(frames: list[str], state: str, lock_wanted: Optional[str]) -> tuple[str, Optional[str]]:
    top = frames[:12]
    names = [f.split("(")[0] for f in frames]
    if not frames:
        return ("other", None)
    if state == "BLOCKED" or lock_wanted:
        return ("lock", frames[0])
    for f in top:
        if f.startswith(DB):
            return ("database", f)
    if any(n.startswith(IDLE) for n in names[:6]) and not any(_is_app(f) for f in frames):
        return ("idle", frames[0])
    for f in top[:6]:
        if f.startswith(NET):
            return ("network", f)
    for f in top[:4]:
        if f.startswith(FILE_IO):
            return ("file", f)
    if names[0].startswith("java.lang.Thread.sleep"):
        return ("sleeping", frames[0])
    if state in ("WAITING", "TIMED_WAITING"):
        return ("idle" if not any(_is_app(f) for f in frames) else "other", frames[0])
    return ("running", frames[0])


def parse(dump: Optional[str]) -> list[dict]:
    threads, cur = [], None
    for raw in str(dump or "").splitlines():
        line = raw.rstrip()
        if cur is not None and not (line.strip().startswith('"') and HEAD.match(line.strip())):
            cur["raw"].append(line)
        m = HEAD.match(line.strip()) if line.strip().startswith('"') else None
        if m:
            name = m.group("name")
            rest = m.group("rest")
            st = "UNKNOWN"
            low = rest.lower()
            for word, val in (("runnable", "RUNNABLE"), ("waiting for monitor entry", "BLOCKED"), ("blocked", "BLOCKED"),
                              ("in object.wait", "WAITING"), ("waiting on condition", "WAITING"), ("parked", "WAITING"),
                              ("sleeping", "TIMED_WAITING"), ("waiting", "WAITING"), ("native", "RUNNABLE")):
                if word in low:
                    st = val
                    break
            pool = POOL.match(name)
            cur = {"name": name[:300], "pool": pool.group(1) if pool else None, "state": st, "frames": [], "lock_wanted": None,
                   "locks_held": [], "daemon": "daemon" in low, "raw": [line]}
            threads.append(cur)
            continue
        if cur is None:
            continue
        s = STATE.search(line)
        if s:
            cur["state"] = s.group(1)
            continue
        f = FRAME.match(line)
        if f:
            if len(cur["frames"]) < 120:
                cur["frames"].append(f.group("f")[:300])
            continue
        w = LOCK_WANT.search(line)
        if w:
            if cur["lock_wanted"] is None:
                cur["lock_wanted"] = w.group(1)
                if cur["state"] in ("UNKNOWN", "RUNNABLE"):
                    cur["state"] = "BLOCKED"
            continue
        h = LOCK_HELD.search(line)
        if h:
            cur["locks_held"].append(h.group(1))
    for t in threads:
        t["waits_on"], t["what"] = _classify(t["frames"], t["state"], t["lock_wanted"])
        t["app_frame"] = next((f for f in t["frames"] if _is_app(f)), None)
        t["top"] = t["frames"][0] if t["frames"] else None
    return threads


def _view(t: dict, frames: int = 40) -> dict:
    return {"name": t["name"], "pool": t["pool"], "state": t["state"], "waits_on": t["waits_on"], "what": t["what"],
            "app_frame": t["app_frame"], "top": t["top"], "frames": t["frames"][:frames], "more_frames": max(0, len(t["frames"]) - frames),
            "lock_wanted": t["lock_wanted"], "locks_held": t["locks_held"][:6]}


WAIT_TEXT = {
    "database": ("waits for the database", "The thread sent a statement and waits for the answer (or waits to get a connection)."),
    "network": ("waits for another system over the network", "The thread reads from a socket: a remote service, LDAP, a web service or a slow client."),
    "lock": ("waits for a lock another thread holds", "The thread cannot enter a synchronized block: another thread is inside it."),
    "file": ("reads or writes a file", "The thread is in file I/O: a slow disk, a network drive or a very large file."),
    "running": ("is executing code", "The thread is on the CPU in the frame shown: a long loop or heavy computation."),
    "sleeping": ("sleeps", "The application called Thread.sleep."),
    "idle": ("is idle", "The thread waits for work."),
    "other": ("waits", "The thread waits in the frame shown."),
}
WAIT_DO = {
    "database": ["Open DB health -> Sessions for the application's database: the running statement and any session that blocks it are listed there.",
                 "If the statement is slow by itself: Show execution plan (APM -> the request -> Database).",
                 "Set a statement timeout on the data source so a stuck statement frees its thread."],
    "network": ["The frames below the socket read name what is called (a web service client, LDAP, mail): check that system answers.",
                "Give the call a read timeout: without one a thread waits for ever."],
    "lock": ["Find the thread that holds the lock (listed under Locks): what it waits for is the real cause.",
             "A lock held during a database or network call serialises every request: the application should hold it for less time."],
    "file": ["Check the disk the file is on (space, a network drive that hangs)."],
    "running": ["The application frame shown is where the CPU time goes: take a second dump in 10 seconds - a thread in the same frame is in a loop.",
                "Hand the application frame to its developer."],
}


def analyse(dump: Optional[str]) -> dict:
    th = parse(dump)
    by_state = Counter(t["state"] for t in th)
    by_pool = Counter(t["pool"] or "other" for t in th)
    by_wait = Counter(t["waits_on"] for t in th if t["pool"] in ("STUCK", "ACTIVE", "HOGGING"))
    stuck = [t for t in th if t["pool"] == "STUCK"]
    hogging = [t for t in th if t["pool"] == "HOGGING"]
    blocked = [t for t in th if t["state"] == "BLOCKED"]
    holders = {}
    for t in th:
        for lk in t["locks_held"]:
            holders.setdefault(lk, t)
    locks = []
    for lk, n in Counter(t["lock_wanted"] for t in th if t["lock_wanted"]).most_common(8):
        h = holders.get(lk)
        if h is not None and h["lock_wanted"] == lk:
            h = None
        locks.append({"lock": lk, "waiting": n, "held_by": h["name"] if h else None, "holder_waits_on": h["waits_on"] if h else None,
                      "holder_what": h["what"] if h else None, "holder_app_frame": h["app_frame"] if h else None})
    groups: dict = {}
    for t in th:
        if t["waits_on"] == "idle" or not t["frames"]:
            continue
        key = tuple(t["frames"][:6])
        g = groups.setdefault(key, {"count": 0, "frames": t["frames"][:10], "waits_on": t["waits_on"], "app_frame": t["app_frame"],
                                    "threads": [], "stuck": 0})
        g["count"] += 1
        g["stuck"] += 1 if t["pool"] == "STUCK" else 0
        if len(g["threads"]) < 5:
            g["threads"].append(t["name"])
    hot = sorted(groups.values(), key=lambda g: (-g["stuck"], -g["count"]))[:8]
    text = str(dump or "")
    deadlock = bool(re.search(r"Found (one|\d+) Java-level deadlock|DEADLOCK DETECTED|Circular \(deadlocked\) lock chains", text, re.I))

    findings = []
    if deadlock:
        findings.append({"title": "Java threads block each other (deadlock)",
                         "why": "The JVM itself reports a deadlock in this dump: the threads in it never continue.",
                         "do": ["Only a restart of the server frees them (APM -> WebLogic -> Servers -> Restart).",
                                "Keep this dump for the application's developer: the two lock orders are in it."]})
    for kind, n in Counter(t["waits_on"] for t in stuck).most_common():
        ex = next(t for t in stuck if t["waits_on"] == kind)
        title, why = WAIT_TEXT.get(kind, WAIT_TEXT["other"])
        findings.append({"title": f"{n} stuck thread(s): {title}",
                         "why": why + (f" Frame: {ex['what']}." if ex["what"] else "")
                                + (f" In the application: {ex['app_frame']}." if ex["app_frame"] else ""),
                         "do": list(WAIT_DO.get(kind, ["Read the stack of the thread below: the first application frame is where it waits."]))})
    for lk in locks:
        if lk["waiting"] >= 3:
            findings.append({"title": f"{lk['waiting']} threads wait for the same lock",
                             "why": (f"The lock {lk['lock']} is held by \"{lk['held_by']}\", which {WAIT_TEXT.get(lk['holder_waits_on'] or 'other', WAIT_TEXT['other'])[0]}"
                                     + (f" in {lk['holder_app_frame']}" if lk["holder_app_frame"] else "") + "."
                                     if lk["held_by"] else f"The dump does not show which thread holds the lock {lk['lock']}."),
                             "do": WAIT_DO["lock"]})
    if not stuck and not deadlock and not findings:
        work = sum(by_wait.values())
        findings.append({"title": "No stuck thread and no deadlock in this dump",
                         "why": f"{len(th)} threads; {work} are working on requests"
                                + (": " + ", ".join(f"{n} {WAIT_TEXT[k][0].replace('waits for ', 'waiting for ')}" for k, n in by_wait.most_common(3)) if work else "") + ".",
                         "do": ["A dump is one moment. If requests are slow, take a second one in 10 seconds and compare the hot spots."]})
    return {"threads": len(th), "by_state": dict(by_state), "by_pool": dict(by_pool), "working_by_wait": dict(by_wait),
            "stuck": [_view(t) for t in stuck[:40]], "hogging": [_view(t) for t in hogging[:20]],
            "blocked": [_view(t, 15) for t in blocked[:20]], "hot_spots": hot, "locks": locks, "deadlock": deadlock,
            "findings": findings[:8], "parsed": bool(th)}


def as_text(server: str, a: dict, taken_at: Optional[str] = None) -> str:
    """A plain-text summary to send: the findings, the stuck threads with the application line, the hot spots."""
    out = [f"WebLogic thread dump - {server}" + (f" - {taken_at}" if taken_at else ""),
           f"{a['threads']} threads; stuck {len(a['stuck'])}, hogging {len(a['hogging'])}, blocked {len(a['blocked'])}"
           + ("; DEADLOCK reported" if a["deadlock"] else ""), ""]
    for f in a["findings"]:
        out += [f"* {f['title']}", f"  {f['why']}"] + [f"  - {d}" for d in f["do"]] + [""]
    for t in a["stuck"][:10]:
        out += [f"STUCK: {t['name']}", f"  {WAIT_TEXT.get(t['waits_on'], WAIT_TEXT['other'])[0]}"
                + (f" - application line: {t['app_frame']}" if t["app_frame"] else "")] + [f"    at {x}" for x in t["frames"][:12]] + [""]
    if a["hot_spots"]:
        out.append("Where the threads are:")
        for g in a["hot_spots"][:5]:
            out.append(f"  {g['count']} thread(s) - {g['frames'][0]}" + (f" <- {g['app_frame']}" if g["app_frame"] else ""))
    return "\n".join(out)[:12000]


# -- v9.12.0: threads grouped by the request they work on -------------------------------------------------
CORE = re.compile(r"^\[(?:STUCK|ACTIVE|STANDBY|HOGGING)\]\s*")
HTTP = re.compile(r"\b(GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS)\s+(/[^\s\]\"]*)")
BUSY = re.compile(r"(?:\[STUCK\]\s*)?(ExecuteThread: '\d+' for queue: '[^']*')\s+has been busy for \"?(\d+)\"? seconds working on the request \"?(.{0,1500})",
                  re.S)
IDS = re.compile(r"/(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,})(?=/|$)", re.I)


def core(name: str) -> str:
    """A thread's name without WebLogic's changing [STUCK] / [ACTIVE] prefix."""
    return CORE.sub("", str(name or "")).strip()


def request_label(text: Optional[str]) -> Optional[str]:
    """"POST /forms/lservlet" out of WebLogic's description of the request a thread works on."""
    if not text:
        return None
    m = HTTP.search(str(text))
    if m:
        path = m.group(2).split("?")[0].split(";")[0]
        return f"{m.group(1)} {IDS.sub('/*', path)}"[:200]
    t = re.sub(r"@[0-9a-f]+", "", str(text).strip().split("\n")[0])[:160]
    return t or None


def requests_from_log(records) -> dict:
    """{thread core name: {request, busy_s}} from WebLogic's own stuck-thread records (BEA-000337)."""
    out = {}
    for rec in records or []:
        for m in BUSY.finditer(str(rec)):
            out[m.group(1)] = {"request": request_label(m.group(3)), "busy_s": int(m.group(2)), "request_text": m.group(3).split('", which')[0][:600]}
    return out


def dump_of(dump: Optional[str], names) -> str:
    """The part of a dump that belongs to the given threads (by name, the [STUCK] prefix ignored)."""
    want = {core(n) for n in names or []}
    return "\n\n".join("\n".join(t["raw"]).rstrip() for t in parse(dump) if core(t["name"]) in want)


def request_groups(dump: Optional[str], pool_threads=None, log_requests=None, now_ms: Optional[float] = None) -> list[dict]:
    """Every thread that is working (not idle), grouped by the request it works on. The request comes from
    WebLogic's thread pool (currentRequest) or its stuck-thread log record; a thread without either is grouped
    by the line of the application it is in. Each group: label, by (request | code), count, stuck, hogging,
    what most of them wait for, the longest running time, and its threads with their stacks."""
    pool = {core(p.get("name")): p for p in (pool_threads or []) if isinstance(p, dict)}
    logs = log_requests or {}
    groups: dict = {}
    for t in parse(dump):
        c = core(t["name"])
        p = pool.get(c) or {}
        lg = logs.get(c) or {}
        stuck = t["pool"] == "STUCK" or p.get("stuck") is True
        hog = t["pool"] == "HOGGING" or p.get("hogger") is True
        if not (stuck or hog) and (t["waits_on"] == "idle" or not t["frames"] or t["pool"] == "STANDBY" or p.get("standby") or
                                   (t["pool"] is None and not p)):
            continue
        req = request_label(p.get("request")) or lg.get("request")
        if req:
            key, label, by = "r:" + req, req, "request"
        else:
            where = t["app_frame"] or t["top"] or "unknown"
            key, label, by = "c:" + where, where, "code"
        run_s = None
        if p.get("started_ms") and now_ms:
            run_s = max(0, int((now_ms - float(p["started_ms"])) / 1000))
        if lg.get("busy_s") is not None:
            run_s = max(run_s or 0, lg["busy_s"])
        g = groups.setdefault(key, {"key": key, "label": label, "by": by, "count": 0, "stuck": 0, "hogging": 0, "waits": Counter(),
                                    "longest_s": None, "threads": [], "application": p.get("application")})
        g["count"] += 1
        g["stuck"] += 1 if stuck else 0
        g["hogging"] += 1 if hog else 0
        g["waits"][t["waits_on"]] += 1
        if run_s is not None:
            g["longest_s"] = max(g["longest_s"] or 0, run_s)
        if len(g["threads"]) < 60:
            g["threads"].append({**_view(t), "stuck": stuck, "hogging": hog, "request": req, "running_s": run_s,
                                 "request_text": (str(p.get("request"))[:600] if p.get("request") else lg.get("request_text")),
                                 "user": p.get("user"), "work_manager": p.get("work_manager"), "application": p.get("application")})
    out = []
    for g in groups.values():
        w = g.pop("waits")
        g["waits_on"] = w.most_common(1)[0][0]
        g["waits_mix"] = dict(w)
        g["app_frame"] = Counter(t["app_frame"] for t in g["threads"] if t["app_frame"]).most_common(1)[0][0] if any(
            t["app_frame"] for t in g["threads"]) else None
        g["threads"].sort(key=lambda t: (-int(t["stuck"]), -int(t["hogging"]), -(t["running_s"] or 0)))
        out.append(g)
    out.sort(key=lambda g: (-g["stuck"], -g["hogging"], -g["count"]))
    return out[:80]


KILL_NOTE = ("WebLogic and Java have no supported way to end one thread: a thread is freed when what it waits for answers, "
             "or when the server is restarted.")


def end_options(waits_on: str) -> dict:
    """What can really be done to free a thread that waits for this."""
    if waits_on == "database":
        return {"note": KILL_NOTE, "can": "db_session",
                "do": ["End the database session the thread waits for: its statement stops, the thread gets an error and is free again.",
                       "If you cannot tell which session it is, look for the session that runs longest from this server's machine."]}
    if waits_on == "lock":
        return {"note": KILL_NOTE, "can": "restart",
                "do": ["Free the thread that holds the lock (see Locks threads wait for): when it waits for the database, end that session.",
                       "A deadlock is only freed by restarting the server."]}
    return {"note": KILL_NOTE, "can": "restart",
            "do": {"network": ["The other system must answer or close the connection; check it and the network path.",
                               "Restart the server when the thread must be freed now."],
                   "file": ["Check the disk or share the file is on.", "Restart the server when the thread must be freed now."]}.get(
                waits_on, ["For an Oracle Forms session: end the user's frmweb process (APM -> the request -> Kill).",
                           "Restart the server when the thread must be freed now."])}
