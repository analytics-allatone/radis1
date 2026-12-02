"""
collectors/apm_forms.py — Oracle Forms & Reports (v9.1).

Driven by ApmWebCollector's loop (every FORMS_INTERVAL seconds) on hosts where
Forms / Reports run; silent elsewhere.

Forms   one `frmweb` process per user session (Forms 11g/12c runtime).  Counted
        and measured with psutil: sessions, per-OS-user count, CPU % and RSS per
        runtime, the oldest session, and the Forms servlet's WebLogic server when
        found (the frmservlet access log is the WLS_FORMS access.log — parsed by
        the evidence collector, see apm_evidence.wls_domain_logs).
Reports the Reports Server queue through its `showjobs` servlet:
            http://host:port/reports/rwservlet/showjobs?server=<rep_server>&statusformat=xml
        (APM_REPORTS_URL=<url>[,<url>] in the agent's environment; the server
        name is also read from the running `rwserver` / `rwEng` processes). The
        XML is parsed by parse_showjobs() (pure, unit-tested); jobs are counted by
        queue (current / scheduled / past) and status (running, enqueued, finished,
        failed, cancelled), and the engines in use are counted from the processes.

Emits category `apm_web` kind=forms  {forms: {...}, reports: [{url, server, ok, jobs:{…},
                                     error, hint}], sources: [...]}
"""
from __future__ import annotations

import os
import re
import time
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

FORMS_INTERVAL = float(os.environ.get("APM_FORMS_INTERVAL", "60"))
FORMS_PROCS = ("frmweb", "frmweb.exe", "frmweb_1", "ifweb90", "ifweb90.exe")
REPORTS_SERVER_PROCS = ("rwserver", "rwserver.exe", "rwserver.sh")
REPORTS_ENGINE_PROCS = ("rweng", "rweng.exe", "rwengine", "rwengine.exe")

# Reports Server job status codes (showjobs statusformat=xml, Reports 11g/12c)
STATUS_CODES = {0: "unknown", 1: "enqueued", 2: "opening", 3: "running", 4: "finished", 5: "failed",
                6: "cancelled", 7: "crashed", 8: "waiting", 9: "scheduled"}
RUNNING = {"opening", "running"}
QUEUED = {"enqueued", "waiting", "scheduled"}
FAILED = {"failed", "crashed"}


def _status_word(code: Any, text: Optional[str]) -> str:
    try:
        c = int(code)
        if c in STATUS_CODES:
            return STATUS_CODES[c]
    except (TypeError, ValueError):
        pass
    t = (text or "").strip().lower()
    for k in ("running", "enqueued", "finished", "cancel", "crash", "error", "terminated", "opening", "waiting", "scheduled"):
        if k in t:
            return {"cancel": "cancelled", "crash": "crashed", "error": "failed", "terminated": "failed"}.get(k, k)
    return "unknown"


def parse_showjobs(xml_text: str) -> Dict[str, Any]:
    """showjobs?statusformat=xml → {jobs: [...], counts: {running, queued, finished, failed, cancelled, total},
    by_queue: {current, scheduled, past}, server, engines: {...}}.

    The document is <jobQueue server="…"> with <job id= queueType= status=? …> children holding
    <name>, <type>, <status code="N">text</status>, <owner>, <server>, <queued>, <started>,
    <finished>, <jobId>, <command>; older servers use attributes instead of children."""
    root = ET.fromstring(xml_text)
    out_jobs: List[Dict[str, Any]] = []

    def text(el, *names):
        for n in names:
            x = el.find(n)
            if x is not None and (x.text or "").strip():
                return x.text.strip()
            if el.get(n):
                return el.get(n)
        return None

    for job in root.iter("job"):
        st = job.find("status")
        code = st.get("code") if st is not None else job.get("statusCode") or job.get("status_code")
        stext = (st.text or "").strip() if st is not None else job.get("status")
        word = _status_word(code, stext)
        out_jobs.append({"id": job.get("id") or text(job, "jobId", "id"), "name": text(job, "name"),
                         "type": text(job, "type"), "owner": text(job, "owner", "user"),
                         "queue": job.get("queueType") or job.get("queue") or text(job, "queueType"),
                         "status": word, "status_code": code, "status_text": stext,
                         "queued": text(job, "queued", "queuedTime"), "started": text(job, "started", "startedTime"),
                         "finished": text(job, "finished", "finishedTime"), "server": text(job, "server"),
                         "command": (text(job, "command") or "")[:300]})
    counts = {"running": 0, "queued": 0, "finished": 0, "failed": 0, "cancelled": 0, "total": len(out_jobs)}
    by_queue: Dict[str, int] = {}
    for j in out_jobs:
        if j["status"] in RUNNING:
            counts["running"] += 1
        elif j["status"] in QUEUED:
            counts["queued"] += 1
        elif j["status"] == "finished":
            counts["finished"] += 1
        elif j["status"] in FAILED:
            counts["failed"] += 1
        elif j["status"] == "cancelled":
            counts["cancelled"] += 1
        q = j.get("queue") or "unknown"
        by_queue[q] = by_queue.get(q, 0) + 1
    srv = root.get("server") or root.get("name") or next((j["server"] for j in out_jobs if j.get("server")), None)
    eng = {}
    for e in root.iter("engine"):
        eng[e.get("name") or e.get("id") or str(len(eng))] = {k: e.get(k) for k in e.keys()}
    return {"server": srv, "jobs": out_jobs[-200:], "counts": counts, "by_queue": by_queue, "engines": eng or None}


def _procs() -> List[Any]:
    try:
        import psutil
    except Exception:                                            # noqa: BLE001
        return []
    return list(psutil.process_iter(["name", "pid", "username", "create_time", "cmdline", "memory_info", "cpu_percent"]))


def forms_client(cmdline: Any) -> Optional[str]:
    """v9.10.0 - the client address a Forms runtime serves: the Forms servlet starts frmweb with
    "webfile=HTTP-0,0,1,default,<client address>". None when the command line does not carry it."""
    cmd = " ".join(str(x) for x in cmdline) if isinstance(cmdline, (list, tuple)) else str(cmdline or "")
    m = re.search(r"webfile=[^\s\"]*?,([0-9a-fA-F:.]{3,45})(?=[\s\"]|$)", cmd)
    ip = m.group(1) if m else None
    return ip if ip and (ip.count(".") == 3 or ":" in ip) else None


def detect(procs: Optional[List[Any]] = None) -> Dict[str, Any]:
    """Forms runtimes and Reports processes on this host (pure over the process list)."""
    procs = _procs() if procs is None else procs
    now = time.time()
    forms, rep_servers, rep_engines = [], [], []
    for p in procs:
        try:
            info = p.info if hasattr(p, "info") else p
            name = (info.get("name") or "").lower()
            if name in FORMS_PROCS or name.startswith("frmweb"):
                mi = info.get("memory_info")
                rss = getattr(mi, "rss", None) if mi is not None and not isinstance(mi, dict) else (mi or {}).get("rss")
                forms.append({"pid": info.get("pid"), "user": info.get("username"), "client": forms_client(info.get("cmdline")),
                              "age_s": round(now - float(info.get("create_time") or now), 1),
                              "cpu_pct": info.get("cpu_percent"), "rss_bytes": rss})
            elif name in REPORTS_SERVER_PROCS or name.startswith("rwserver"):
                cmd = " ".join(info.get("cmdline") or [])
                m = re.search(r"(?:server=|-Dserver=|\bserver\s+)(\S+)", cmd)
                rep_servers.append({"pid": info.get("pid"), "server": m.group(1) if m else None})
            elif name in REPORTS_ENGINE_PROCS or name.startswith("rweng"):
                rep_engines.append({"pid": info.get("pid"), "user": info.get("username")})
        except Exception:                                        # noqa: BLE001
            continue
    by_user: Dict[str, int] = {}
    for f in forms:
        by_user[f.get("user") or "?"] = by_user.get(f.get("user") or "?", 0) + 1
    return {"forms": {"sessions": len(forms), "by_user": by_user,
                      "cpu_pct": round(sum(float(f.get("cpu_pct") or 0) for f in forms), 1) if forms else 0.0,
                      "rss_bytes": sum(int(f.get("rss_bytes") or 0) for f in forms),
                      "oldest_s": max((f["age_s"] for f in forms), default=None),
                      "runtimes": sorted(forms, key=lambda f: -(f.get("rss_bytes") or 0))[:50]},
            "reports": {"servers": rep_servers, "engines": len(rep_engines)}}


def reports_urls(detected: Optional[Dict[str, Any]] = None) -> List[str]:
    urls = []
    for u in (os.environ.get("APM_REPORTS_URL") or "").split(","):
        u = u.strip()
        if not u:
            continue
        if "showjobs" not in u:
            base, _, q = u.partition("?")
            u = base.rstrip("/") + "/showjobs" + (("?" + q) if q else "")
        if "statusformat" not in u:
            u += ("&" if "?" in u else "?") + "statusformat=xml"
        urls.append(u)
    if not urls:                                                 # v9.6.8: no setting - the WebLogic server that runs Reports
        try:
            from collectors.appprobe.detect import detect_appservers
            for a in detect_appservers():
                if a.get("engine") == "weblogic" and re.search(r"report", str(a.get("server_name") or ""), re.I) and a.get("port"):
                    urls.append(f"http://127.0.0.1:{int(a['port'])}/reports/rwservlet/showjobs?statusformat=xml")
        except Exception:                                        # noqa: BLE001
            pass
    return urls


def fetch_showjobs(url: str, timeout: float = 8.0) -> Dict[str, Any]:
    import requests
    r = requests.get(url, timeout=timeout, headers={"Accept": "text/xml, application/xml"})
    if r.status_code == 401:
        raise RuntimeError("HTTP 401 — showjobs is protected: set the URL with the credentials or allow the agent's host "
                           "in rwservlet.properties (WEBCOMMAND_ACCESS)")
    r.raise_for_status()
    if "<" not in r.text:
        raise RuntimeError("not an XML answer — add statusformat=xml and the server= name to the URL")
    return parse_showjobs(r.text)


class FormsCollector:
    """collect() → the event body, or None when nothing Forms / Reports-related runs here."""

    def __init__(self):
        self._last = 0.0

    def due(self, now: float) -> bool:
        return now - self._last >= FORMS_INTERVAL

    def collect(self, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        now = time.time() if now is None else now
        self._last = now
        d = detect()
        urls = reports_urls(d)
        if not d["forms"]["sessions"] and not d["reports"]["servers"] and not d["reports"]["engines"] and not urls:
            return None
        reports = []
        for u in urls[:5]:
            try:
                j = fetch_showjobs(u)
                reports.append({"url": u, "server": j.get("server"), "ok": True, "counts": j["counts"],
                                "by_queue": j["by_queue"], "jobs": j["jobs"][-50:], "engines": j.get("engines")})
            except Exception as e:                               # noqa: BLE001
                reports.append({"url": u, "ok": False, "error": str(e)[:300],
                                "hint": "The agent must reach the Reports servlet; showjobs needs WEBCOMMAND_ACCESS=L2 "
                                        "(or the agent's host allowed) in rwservlet.properties."})
        sources = [{"kind": "forms", "name": "frmweb", "status": "ok" if d["forms"]["sessions"] else "idle",
                    "detail": f"{d['forms']['sessions']} Forms runtime process(es)"}]
        if d["reports"]["servers"] or d["reports"]["engines"] or urls:
            st = "ok" if any(r.get("ok") for r in reports) else ("unavailable" if reports else "no_url")
            sources.append({"kind": "reports", "name": "rwserver", "status": st,
                            "detail": f"{len(d['reports']['servers'])} rwserver, {d['reports']['engines']} engine process(es)",
                            "hint": None if st == "ok" else (
                                "No WebLogic server with 'report' in its name runs here. Set APM_REPORTS_URL=http://<host>:<port>/"
                                "reports/rwservlet/showjobs?server=<rep_server> in the RADIS-Agent's environment to read "
                                "the job queue." if st == "no_url"
                                else reports[0].get("error"))})
        return {"forms": d["forms"], "reports": reports, "reports_procs": d["reports"], "sources": sources}
