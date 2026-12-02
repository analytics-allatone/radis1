"""
collectors/apm_iis.py - Microsoft IIS as a web server in APM (v9.9.0).

Reading
    IIS says where each site logs in  %windir%\\System32\\inetsrv\\config\\applicationHost.config :
        <sites>
          <siteDefaults><logFile logFormat="W3C" directory="%SystemDrive%\\inetpub\\logs\\LogFiles" .../></siteDefaults>
          <site name="Default Web Site" id="1"><logFile logExtFileFlags="Date, Time, ..., TimeTaken" .../></site>
    A site writes  <directory>\\W3SVC<id>\\u_ex<yymmdd>.log  (a new file per day / hour / size; "_x" is added
    when the site has custom fields). discover() returns one log per site: the folder is its name, the newest
    file in it is what is read, and IisSource moves on to the next file by itself when IIS starts one
    (read from its first line, so nothing is lost at midnight).
    The file is W3C extended: "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query ... time-taken".
    IIS writes date / time in UTC and time-taken in MILLISECONDS (WebLogic writes seconds).
    Central logging (one file for all sites) is read too: the site comes from s-sitename (W3SVC<id>).
    A site that logs in the IIS / NCSA / binary format, or has logging off, is reported with what to change.

Setup (apm_configure component "iis": preview / apply / rollback), through IIS's own appcmd.exe - the
configuration file is never edited by hand:
        appcmd add backup guardlynx-apm-<stamp>                       a restore point IIS keeps
        appcmd set config -section:system.applicationHost/sites
               "/[name='<site>'].logFile.logExtFileFlags:Date,Time,...,TimeTaken" /commit:apphost
    A site that takes its logging from the server's defaults is changed there (siteDefaults). Only missing
    fields are added; nothing a site already logs is removed. With request_id: true the request header
    X-Request-ID is added as a custom field (IIS 8.5+; IIS then names the log u_ex<date>_x.log).
    IIS applies logging changes at once: no iisreset, no site restart. The earlier values are kept in a
    state file; rollback puts them back. A failed step puts back what was already changed.

Nothing here needs IIS to be imported: the functions take the configuration text and a command runner,
tested with real applicationHost.config samples (tests/test_apm_iis990.py). No IIS was run in the tests.
"""
from __future__ import annotations

import glob
import json
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional, Tuple

from collectors.apm_web import ElfParser, LogSource, parse_heuristic, source_status   # noqa: F401
from utils.tailer import Tailer

# what logExtFileFlags holds when the attribute is absent (IIS schema default)
DEFAULT_FLAGS = ["Date", "Time", "ClientIP", "UserName", "ServerIP", "Method", "UriStem", "UriQuery", "HttpStatus",
                 "Win32Status", "TimeTaken", "ServerPort", "UserAgent", "HttpSubStatus"]
# what APM needs on every line, in the order they are appended when missing
NEEDED_FLAGS = ["Date", "Time", "ClientIP", "Method", "UriStem", "UriQuery", "HttpStatus", "TimeTaken", "BytesSent", "UserAgent", "Host"]
REQUIRED_FLAGS = ("Date", "Time", "Method", "UriStem", "HttpStatus", "TimeTaken")
FLAG_FIELD = {"Date": "date", "Time": "time", "ClientIP": "c-ip", "UserName": "cs-username", "SiteName": "s-sitename",
              "ComputerName": "s-computername", "ServerIP": "s-ip", "Method": "cs-method", "UriStem": "cs-uri-stem",
              "UriQuery": "cs-uri-query", "HttpStatus": "sc-status", "Win32Status": "sc-win32-status", "BytesSent": "sc-bytes",
              "BytesRecv": "cs-bytes", "TimeTaken": "time-taken", "ServerPort": "s-port", "UserAgent": "cs(User-Agent)",
              "Cookie": "cs(Cookie)", "Referer": "cs(Referer)", "ProtocolVersion": "cs-version", "Host": "cs-host",
              "HttpSubStatus": "sc-substatus"}
RID_FIELD = "X-Request-ID"
RID_NAMES = ("x-request-id", "cs(x-request-id)", "x-requestid", "x-correlation-id", "cs(x-correlation-id)", "request-id")
XFF_NAMES = ("x-forwarded-for", "cs(x-forwarded-for)")
SECTION = "-section:system.applicationHost/sites"
STATE_PREFIX = "apm-iis-"
ROLL_CHECK_S = 20.0


# -- where things are ------------------------------------------------------------------------------------
def expand(p: Optional[str], env: Optional[dict] = None) -> str:
    """%SystemDrive%\\inetpub -> C:\\inetpub (names whatever their case; an unknown name is left as it is)."""
    e = {k.lower(): v for k, v in (env if env is not None else os.environ).items()}
    e.setdefault("systemdrive", "C:")
    e.setdefault("windir", e.get("systemroot") or e["systemdrive"] + "\\Windows")
    e.setdefault("systemroot", e["windir"])
    return re.sub(r"%([^%]+)%", lambda m: str(e.get(m.group(1).lower(), m.group(0))), str(p or ""))


def config_path(env: Optional[dict] = None) -> str:
    return os.environ.get("APM_IIS_CONFIG") or expand("%windir%\\System32\\inetsrv\\config\\applicationHost.config", env)


def appcmd_path(env: Optional[dict] = None) -> str:
    return os.environ.get("APM_IIS_APPCMD") or expand("%windir%\\System32\\inetsrv\\appcmd.exe", env)


def _join(folder: str, name: str) -> str:
    sep = "\\" if ("\\" in folder or re.match(r"^[A-Za-z]:", folder)) and "/" not in folder else "/"
    return folder.rstrip("\\/") + sep + name


def _flags(v: Optional[str]) -> List[str]:
    return [x.strip() for x in str(v or "").split(",") if x.strip()]


def _bool(v: Optional[str], default: bool = True) -> bool:
    return default if v is None else str(v).strip().lower() == "true"


# -- reading applicationHost.config ----------------------------------------------------------------------
def parse_config(xml_text: str, env: Optional[dict] = None) -> Dict[str, Any]:
    """{mode, central_dir, defaults: {...}, sites: [{id, name, bindings, own: {attr: value}, format, enabled,
    flags, directory, folder, custom: [field names], inherits_flags, state}]}"""
    root = ET.fromstring(xml_text.lstrip("\ufeff"))
    host = root.find("system.applicationHost")
    if host is None:
        raise ValueError("no <system.applicationHost> section in the file")
    lg = host.find("log")
    mode = (lg.get("centralLogFileMode") if lg is not None else None) or "Site"
    central = None
    if lg is not None and mode != "Site":
        c = lg.find("centralW3CLogFile" if mode == "CentralW3C" else "centralBinaryLogFile")
        central = {"directory": expand((c.get("directory") if c is not None else None) or "%SystemDrive%\\inetpub\\logs\\LogFiles", env),
                   "flags": _flags(c.get("logExtFileFlags")) if c is not None and c.get("logExtFileFlags") else list(DEFAULT_FLAGS),
                   "enabled": _bool(c.get("enabled") if c is not None else None)}
    sites_el = host.find("sites")
    dflt_el = sites_el.find("siteDefaults/logFile") if sites_el is not None else None
    dflt = dict(dflt_el.attrib) if dflt_el is not None else {}
    dflt_custom = [a.get("logFieldName") for a in (dflt_el.findall("customFields/add") if dflt_el is not None else []) if a.get("logFieldName")]
    sites = []
    for s in (sites_el.findall("site") if sites_el is not None else []):
        protos = {str(b.get("protocol") or "").lower() for b in s.findall("bindings/binding")}
        if protos and not protos & {"http", "https"}:
            continue                                             # an FTP-only (or net.tcp-only) site serves no HTTP request
        lf = s.find("logFile")
        own = dict(lf.attrib) if lf is not None else {}
        get = lambda k, d=None: own.get(k, dflt.get(k, d))                      # noqa: E731
        custom = [a.get("logFieldName") for a in (lf.findall("customFields/add") if lf is not None else []) if a.get("logFieldName")]
        directory = expand(get("directory", "%SystemDrive%\\inetpub\\logs\\LogFiles"), env)
        sid = str(s.get("id") or "")
        fmt = get("logFormat", "W3C")
        sites.append({
            "id": sid, "name": s.get("name") or f"site {sid}", "own": own,
            "bindings": [f"{b.get('protocol')} {b.get('bindingInformation')}" for b in s.findall("bindings/binding")][:8],
            "format": fmt, "enabled": _bool(get("enabled")),
            "flags": _flags(get("logExtFileFlags")) if get("logExtFileFlags") is not None else list(DEFAULT_FLAGS),
            "inherits_flags": "logExtFileFlags" not in own, "inherits_format": "logFormat" not in own,
            "inherits_enabled": "enabled" not in own,
            "directory": directory, "folder": _join(directory, f"W3SVC{sid}"),
            "custom": custom or list(dflt_custom), "own_custom": custom, "period": get("period", "Daily"),
            "state": s.get("serverAutoStart")})
    return {"mode": mode, "central": central, "defaults": dflt, "default_custom": dflt_custom, "sites": sites}


def read_config(path: Optional[str] = None, env: Optional[dict] = None) -> Tuple[Optional[Dict[str, Any]], str, Optional[str]]:
    """(parsed, path, error)"""
    p = path or config_path(env)
    try:
        with open(p, "r", encoding="utf-8-sig", errors="replace") as f:
            return parse_config(f.read(), env), p, None
    except FileNotFoundError:
        return None, p, "missing"
    except PermissionError:
        return None, p, "permission"
    except (ET.ParseError, ValueError, OSError) as e:
        return None, p, str(e)[:200]


def site_ok(s: Dict[str, Any]) -> bool:
    return s["enabled"] and s["format"] == "W3C" and all(f in s["flags"] for f in REQUIRED_FLAGS)


def site_problem(s: Dict[str, Any], mode: str = "Site") -> Optional[str]:
    """Why this site's log cannot be used as it is (None = it can)."""
    if mode == "CentralBinary":
        return ("IIS is set to central BINARY logging: one binary file for all sites, which only Microsoft's Log Parser reads. "
                "Switch the server to one log file per site in the W3C format (IIS Manager -> server -> Logging), or press Configure now.")
    if not s["enabled"]:
        return f"Logging is switched off for the site {s['name']} (IIS Manager -> the site -> Logging -> Enable), or press Configure now."
    if s["format"] != "W3C":
        return (f"The site {s['name']} logs in the {s['format']} format, which has no request time. Choose the W3C format "
                f"(IIS Manager -> the site -> Logging -> Format), or press Configure now.")
    return None


def newest_log(folder: str) -> Optional[str]:
    """The log file IIS writes now: the newest *.log of the folder."""
    try:
        files = [f for f in glob.glob(os.path.join(folder, "*.log")) if os.path.isfile(f)]
    except OSError:
        return None
    if not files:
        return None
    return max(files, key=lambda f: (os.path.getmtime(f), f))


# -- the parser ------------------------------------------------------------------------------------------
class IisParser(ElfParser):
    """One IIS W3C log. Fields come from the #Fields line (IIS writes a new one whenever the field list
    changes, and at the top of every file)."""

    def __init__(self, path: Optional[str] = None, site_ids: Optional[Dict[str, str]] = None, meta: Optional[dict] = None):
        super().__init__(path)
        self.server, self.name = "iis", ("w3c" if self.elf else "w3c (no line yet)")
        self.gmt = True                                          # IIS W3C logs are always in UTC
        self.site_ids = site_ids or {}
        self.meta = {**(meta or {}), "file": path, "iis": True, **({"elf_fields": self.meta.get("elf_fields")} if self.meta.get("elf_fields") else {})}
        if self.elf:
            self._header("#Fields: " + " ".join(self.elf))

    def _header(self, line: str) -> None:
        if not line.lower().startswith("#fields:"):
            return
        f = line.split(":", 1)[1].split()
        if not f:
            return
        self.elf, self.name = f, "w3c"
        self.meta["elf_fields"] = " ".join(f)[:600]
        low = [x.lower() for x in f]
        self.fields = ({"rt_ms"} if "time-taken" in low else set()) | ({"request_id"} if any(x in RID_NAMES for x in low) else set())

    def parse(self, line: str) -> Optional[Dict[str, Any]]:
        line = line.rstrip("\r\n")
        if not line:
            return None
        if line.startswith("#"):
            self._header(line)
            return None
        if not self.elf:
            return None                                          # the file's header has not been seen: cannot name the columns
        vals = line.split(" ")
        if len(vals) < len(self.elf):
            return None
        rec = {k.lower(): v for k, v in zip(self.elf, vals)}
        uri = rec.get("cs-uri-stem") or rec.get("cs-uri")
        q = rec.get("cs-uri-query")
        if uri and q not in (None, "-", "") and "?" not in uri:
            uri += "?" + q
        ua = rec.get("cs(user-agent)")
        out: Dict[str, Any] = {"method": rec.get("cs-method"), "uri": uri, "status": rec.get("sc-status"), "bytes": rec.get("sc-bytes"),
                               "client_ip": rec.get("c-ip"), "rt_ms": rec.get("time-taken"),
                               "ua": ua.replace("+", " ") if ua and ua != "-" else None}
        ts = self._epoch(rec.get("date", ""), rec.get("time", ""))
        if ts is not None:
            out["msec"] = ts
        sn = rec.get("s-sitename")
        if sn and self.site_ids:                                 # central logging: W3SVC1 -> the site's name
            m = re.match(r"(?i)w3svc(\d+)$", sn)
            if m and self.site_ids.get(m.group(1)):
                out["site"] = self.site_ids[m.group(1)]
        for k in RID_NAMES:
            if rec.get(k) not in (None, "-", ""):
                out["request_id"] = rec[k]
                break
        for k in XFF_NAMES:
            if rec.get(k) not in (None, "-", ""):
                out["xff"] = rec[k].replace("+", " ")
                break
        if rec.get("s-port") == "443":
            out["tls"] = "https"
        return {k: v for k, v in out.items() if v not in (None, "-", "")}


# -- a log that moves from file to file ------------------------------------------------------------------
class IisSource(LogSource):
    """`path` (the name of the log everywhere) is the site's folder; the lines come from the newest file in it.
    When IIS starts a new file the old one is read to its end and the new one from its first line."""

    def __init__(self, folder: str, site: Optional[str], parser: IisParser, fixed_error: Optional[str] = None, clock=time.time):
        cur = None if fixed_error else newest_log(folder)
        super().__init__("iis", folder, parser, site, file=cur or _join(folder, "u_ex*.log"), fixed_error=fixed_error)
        self.folder, self._clock, self._checked = folder, clock, clock()
        self._have_file = cur is not None
        self._done: set = set()                                  # files already read to their end: never opened again
        if cur is None and not fixed_error:
            self._tail.error = "missing"

    def _roll(self) -> List[str]:
        """Lines left in the old file, after switching to a newer one (if there is one)."""
        self._checked = self._clock()
        new = newest_log(self.folder)
        if not new or os.path.normcase(new) in self._done or (self._have_file and os.path.normcase(new) == os.path.normcase(self.file)):
            return []
        rest = self._tail.read() if self._have_file else []
        self._tail.close()
        if self._have_file:
            self._done.add(os.path.normcase(self.file))
        self.file, self._have_file = new, True
        self._tail = Tailer(new, start_at_end=False)             # a new file: from its first line (it begins with #Fields)
        self.parser.meta["file"] = new
        return rest

    def read(self, max_lines=20000) -> List[str]:
        if self.fixed_error:
            return []
        out: List[str] = []
        if self._clock() - self._checked >= (ROLL_CHECK_S if self._have_file else 5.0):
            out = self._roll()
        if not self._have_file:
            return []
        return [ln + "\n" for ln in out + self._tail.read()]

    def status(self) -> Dict[str, Any]:
        st = iis_status(self)
        st["config"] = {**(st.get("config") or {}), "current_file": self.file if self._have_file else None}
        return st


def iis_status(src: LogSource) -> Dict[str, Any]:
    """source_status for IIS: the same shape, with IIS's own words for what is missing and where to change it."""
    p = src.parser
    declared = set(getattr(p, "fields", None) or set())
    have_rt = src.with_rt > 0 or "rt_ms" in declared
    have_rid = src.with_rid > 0 or "request_id" in declared
    missing = ([] if have_rt else ["time-taken"]) + ([] if have_rid else ["X-Request-ID (custom field)"])
    err = src.error
    site = src.site or "the site"
    if err == "permission":
        status, hint = "unreadable", (f"The agent cannot read {src.path}. The RADIS-Agent service must run as Local System or as a "
                                      f"user that may read the IIS log folder.")
    elif err == "missing":
        status, hint = "waiting", (f"No log file in {src.path} yet. IIS creates it with the site's first request, and writes "
                                   f"requests to disk up to a minute after they happen.")
    elif err:
        status, hint = "unreadable", str(err)
    elif src.lines == 0:
        status, hint = "waiting", "No request logged since the agent started. IIS writes requests to disk up to a minute after they happen."
    elif src.parsed < max(1, src.lines // 2) and not getattr(p, "elf", None):
        status, hint = "unparsed", ("The log file has no #Fields line: it is not in the W3C format. Choose W3C for this site "
                                    "(IIS Manager -> the site -> Logging -> Format), or press Configure now.")
    elif not have_rt:
        status = "no_timing"
        hint = (f"The log of {site} has no time-taken field"
                + (f" (its fields are \"{p.meta.get('elf_fields')}\")" if p.meta.get("elf_fields") else "")
                + ". Tick Time taken under IIS Manager -> the site -> Logging -> Select Fields, or press Configure now. "
                  "IIS starts logging the new field at once - no restart.")
    elif not have_rid:
        status = "partial"
        hint = ("Request times are read. The request id is not logged, so an IIS request cannot be joined to the same request "
                "at the WAF gateway (it is matched by time and path only). Configure now can add the X-Request-ID header "
                "as a custom field (IIS 8.5 or newer).")
    else:
        status, hint = "ok", None
    return {"server": "iis", "log_path": src.path, "site": src.site, "format": getattr(p, "name", None), "status": status,
            "missing": missing, "hint": hint, "lines": src.lines, "parsed": src.parsed, "with_request_time": src.with_rt,
            "with_upstream": 0, "with_request_id": src.with_rid, "fields": sorted(declared), "config": dict(getattr(p, "meta", None) or {})}


# -- discovery -------------------------------------------------------------------------------------------
def discover(path: Optional[str] = None, env: Optional[dict] = None) -> List[Dict[str, Any]]:
    """[{key (the folder), site, folder, error, meta, site_ids}] - one per site, or one for central logging.
    Empty when this machine has no IIS configuration."""
    cfg, p, err = read_config(path, env)
    if cfg is None:
        if err == "missing":
            return []
        return [{"key": p, "site": None, "folder": os.path.dirname(p), "site_ids": {}, "meta": {"conf_path": p},
                 "error": ("The agent cannot read the IIS configuration " + p + " (run the agent service as Local System)."
                           if err == "permission" else f"The IIS configuration {p} could not be read: {err}")}]
    ids = {s["id"]: s["name"] for s in cfg["sites"]}
    base = {"conf_path": p, "mode": cfg["mode"]}
    if cfg["mode"] != "Site":
        c = cfg["central"] or {}
        folder = _join(c.get("directory") or "", "W3SVC")
        err2 = site_problem({"name": "all sites", "enabled": c.get("enabled", True), "format": "W3C"}, cfg["mode"])
        return [{"key": folder, "site": None, "folder": folder, "site_ids": ids, "error": err2,
                 "meta": {**base, "flags": ", ".join(c.get("flags") or []), "central": True}}]
    out = []
    for s in cfg["sites"]:
        out.append({"key": s["folder"], "site": s["name"], "folder": s["folder"], "site_ids": {}, "error": site_problem(s),
                    "meta": {**base, "site_id": s["id"], "flags": ", ".join(s["flags"]), "log_format": s["format"],
                             "bindings": s["bindings"], "custom_fields": s["custom"], "inherits": s["inherits_flags"]}})
    return out


def sources(existing: Dict[str, Any], path: Optional[str] = None, env: Optional[dict] = None, log=lambda *a: None) -> None:
    """Bring `existing` (the collector's {name: LogSource}) in line with what IIS is set up to log now."""
    found = discover(path, env)
    keys = set()
    for d in found:
        keys.add(d["key"])
        cur = existing.get(d["key"])
        if isinstance(cur, IisSource) and cur.fixed_error == d["error"]:
            cur.site = d["site"]
            cur.parser.site_ids = d["site_ids"]
            cur.parser.meta.update(d["meta"])
            continue
        if cur is not None:
            cur.close()
        f = None if d["error"] else newest_log(d["folder"])
        src = IisSource(d["folder"], d["site"], IisParser(f, d["site_ids"], d["meta"]), fixed_error=d["error"])
        if isinstance(cur, IisSource):
            src.lines, src.parsed, src.with_rt, src.with_urt, src.with_rid = cur.lines, cur.parsed, cur.with_rt, cur.with_urt, cur.with_rid
        existing[d["key"]] = src
        log(f"tailing iis log {d['key']} (site {d['site']}, file {f or 'none yet'})" + (f" - {d['error'][:80]}" if d["error"] else ""))
    for k in [k for k, v in existing.items() if isinstance(v, IisSource) and k not in keys]:
        existing.pop(k).close()                                  # the site was removed


# -- one-click setup -------------------------------------------------------------------------------------
def run_appcmd(args: List[str], timeout: float = 60.0) -> Tuple[int, str]:
    try:
        r = subprocess.run([appcmd_path()] + args, capture_output=True, text=True, timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return r.returncode, ((r.stdout or "") + (r.stderr or "")).strip()[:1500]
    except FileNotFoundError:
        return 127, "appcmd.exe was not found in " + appcmd_path()
    except Exception as e:                                       # noqa: BLE001
        return 1, f"{type(e).__name__}: {e}"[:400]


def _target(s: Dict[str, Any], attr: str) -> str:
    """The appcmd path of a logFile attribute: on the site when the site sets it, else on the server defaults."""
    own = {"logExtFileFlags": not s["inherits_flags"], "logFormat": not s["inherits_format"], "enabled": not s["inherits_enabled"]}[attr]
    return f"[name='{s['name']}'].logFile.{attr}" if own else f"siteDefaults.logFile.{attr}"


def plan(cfg: Dict[str, Any], request_id: bool = False, only: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """[{target, attr, old, new, sites: [names]} | {custom: 'add', target, sites}] - what apply would set."""
    by: Dict[str, Dict[str, Any]] = {}

    def want(target, attr, old, new, site):
        c = by.setdefault(target, {"target": target, "attr": attr, "old": old, "new": new, "sites": []})
        c["sites"].append(site)

    for s in cfg["sites"]:
        if only is not None and s["name"] not in only:
            continue
        if s["format"] != "W3C":
            want(_target(s, "logFormat"), "logFormat", s["format"], "W3C", s["name"])
        if not s["enabled"]:
            want(_target(s, "enabled"), "enabled", "false", "true", s["name"])
        add = [f for f in NEEDED_FLAGS if f not in s["flags"]]
        if add:
            want(_target(s, "logExtFileFlags"), "logExtFileFlags", ",".join(s["flags"]), ",".join(s["flags"] + add), s["name"])
        if request_id and not any(str(c).lower() in RID_NAMES for c in s["custom"]):
            t = f"[name='{s['name']}'].logFile.customFields" if (s["own"] or s["own_custom"]) else "siteDefaults.logFile.customFields"
            c = by.setdefault(t + "+rid", {"custom": "add", "target": t, "sites": []})
            c["sites"].append(s["name"])
    return list(by.values())


def describe(changes: List[Dict[str, Any]]) -> str:
    out = []
    for c in changes:
        who = ", ".join(c["sites"])
        if c.get("custom"):
            out += [f"@@ {c['target']}  (sites: {who})", f"+<add logFieldName=\"{RID_FIELD}\" sourceName=\"{RID_FIELD}\" sourceType=\"RequestHeader\" />"]
        else:
            out += [f"@@ {c['target']}  (sites: {who})", f"-{c['attr']}=\"{c['old']}\"", f"+{c['attr']}=\"{c['new']}\""]
    return "\n".join(out) + ("\n" if out else "")


def _set(run, target: str, value: str) -> Tuple[int, str]:
    return run(["set", "config", SECTION, f"/{target}:{value}", "/commit:apphost"])


def _custom(run, target: str, add: bool) -> Tuple[int, str]:
    el = (f"[logFieldName='{RID_FIELD}',sourceName='{RID_FIELD}',sourceType='RequestHeader']" if add else f"[logFieldName='{RID_FIELD}']")
    return run(["set", "config", SECTION, f"/{'+' if add else '-'}{target}.{el}", "/commit:apphost"])


def _undo(run, done: List[Dict[str, Any]]) -> List[str]:
    notes = []
    for c in reversed(done):
        rc, out = _custom(run, c["target"], False) if c.get("custom") else _set(run, c["target"], c["old"])
        if rc != 0:
            notes.append(f"could not put back {c['target']}: {out[:200]}")
    return notes


def _summary(cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [{"kind": "site", "name": s["name"], "id": s["id"], "ok": site_ok(s), "format": s["format"], "enabled": s["enabled"],
             "fields": ", ".join(s["flags"]), "folder": s["folder"], "inherits": s["inherits_flags"],
             "request_id": any(str(c).lower() in RID_NAMES for c in s["custom"]), "bindings": s["bindings"]} for s in cfg["sites"]]


def state_dir() -> str:
    from collectors.apm_weblogic import state_dir as sd
    return sd()


def iis_configure(args: dict, run: Callable = run_appcmd, path: Optional[str] = None, env: Optional[dict] = None) -> Dict[str, Any]:
    action = str(args.get("action") or "preview").lower()
    base = {"component": "iis"}
    if action == "rollback":
        return _rollback(args, run)
    cfg, p, err = read_config(path or args.get("file") or None, env)
    if cfg is None:
        return {**base, "success": False, "file": p,
                "error": ("no IIS configuration on this machine (" + p + ")" if err == "missing" else
                          f"the IIS configuration {p} cannot be read: {err}"),
                "hint": ("IIS does not seem to be installed here. The file is created when the Web Server (IIS) role is added."
                         if err == "missing" else "The RADIS-Agent service must run as Local System or as an administrator.")}
    if cfg["mode"] != "Site":
        return {**base, "success": False, "file": p, "components": _summary(cfg),
                "error": f"IIS uses central logging ({cfg['mode']}): one log for all sites",
                "hint": ("RADIS does not change the server-wide logging mode. " +
                         ("The central W3C log is read as it is; add Time taken to its fields in IIS Manager -> server -> Logging."
                          if cfg["mode"] == "CentralW3C" else
                          "Choose 'One log file per: Site' with the W3C format in IIS Manager -> server -> Logging; then press this again."))}
    only = [str(x) for x in args["sites"]] if isinstance(args.get("sites"), list) else None
    changes = plan(cfg, bool(args.get("request_id")), only)
    left = [s["name"] for s in cfg["sites"] if only is not None and s["name"] not in only and not site_ok(s)]
    notes = [f"{len(cfg['sites'])} IIS site(s) in {p}",
             "IIS applies logging changes at once: no iisreset and no site restart; requests in progress are not affected.",
             "Only missing fields are added - nothing a site logs today is removed."]
    if any(c.get("attr") == "logFormat" for c in changes):
        notes.append("A site that changes to the W3C format starts a new log file (u_ex<date>.log) next to its old ones.")
    if any(c.get("custom") for c in changes):
        notes.append("The X-Request-ID custom field needs IIS 8.5 or newer; IIS then writes u_ex<date>_x.log. "
                     "If something else reads the old file name, leave the box unticked.")
    if any(c["target"].startswith("siteDefaults") for c in changes):
        notes.append("Sites that take their logging from the server defaults are changed there: every site that inherits gets the fields.")
    out = {**base, "file": p, "diff": describe(changes), "notes": notes, "components": _summary(cfg), "left": left,
           "no_change": not changes, "restart_required": False}
    if action == "preview" or not changes:
        return {**out, "success": True, "applied": False, **({"status": "no_change"} if action != "preview" else {})}

    stamp = time.strftime("%Y%m%d-%H%M%S")
    rc, txt = run(["add", "backup", f"guardlynx-apm-{stamp}"])
    if rc == 127:
        return {**out, "success": False, "applied": False, "status": "failed", "error": txt,
                "hint": "appcmd.exe comes with IIS (IIS Management Scripts and Tools). Nothing was changed."}
    if rc != 0:
        return {**out, "success": False, "applied": False, "status": "failed", "error": "IIS could not make a backup of its configuration: " + txt[:400],
                "hint": "Nothing was changed. The agent service needs administrator rights (Local System) to change IIS."}
    notes.append(f"IIS restore point: guardlynx-apm-{stamp} (appcmd list backup / appcmd restore backup guardlynx-apm-{stamp}).")
    done: List[Dict[str, Any]] = []
    skipped_rid = None
    for c in changes:
        rc, txt = _custom(run, c["target"], True) if c.get("custom") else _set(run, c["target"], c["new"])
        if rc != 0 and c.get("custom"):
            skipped_rid = txt[:300]                              # an IIS older than 8.5: the rest still stands
            continue
        if rc != 0:
            back = _undo(run, done)
            return {**out, "success": False, "applied": False, "status": "failed" if back else "failed_restored",
                    "error": f"IIS refused {c['target']}: {txt[:400]}", "notes": notes + back,
                    "hint": "What had already been changed was put back." if not back else
                            f"Restore the whole IIS configuration with: appcmd restore backup guardlynx-apm-{stamp}"}
        done.append(c)
    if skipped_rid:
        notes.append("The X-Request-ID custom field was not added (this IIS refused it - custom fields need IIS 8.5 or newer): " + skipped_rid)
    after, _, err2 = read_config(path or args.get("file") or None, env)
    bad = [s["name"] for s in (after or {"sites": []})["sites"] if (only is None or s["name"] in only) and not site_ok(s)]
    state = os.path.join(state_dir(), f"{STATE_PREFIX}{stamp}.json")
    with open(state, "w", encoding="utf-8") as f:
        json.dump({"backup": f"guardlynx-apm-{stamp}", "changes": done, "file": p}, f, indent=1)
    return {**out, "success": True, "applied": True, "status": "applied", "backup_path": state, "notes": notes,
            "tested": {"ok": not bad and after is not None,
                       "output": ("read back: every changed site now logs time-taken in the W3C format" if not bad and after is not None else
                                  "read back: still without time-taken - " + ", ".join(bad) if bad else f"could not read the file back: {err2}")},
            "reloaded": True, "components": _summary(after) if after else out["components"],
            "diff": describe(done)}


def _rollback(args: dict, run: Callable) -> Dict[str, Any]:
    state = str(args.get("backup_path") or "")
    if os.path.basename(state)[:len(STATE_PREFIX)] != STATE_PREFIX or os.path.dirname(os.path.abspath(state)) != os.path.abspath(state_dir()):
        return {"component": "iis", "success": False, "error": "this is not a RADIS IIS change record"}
    try:
        with open(state, "r", encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError) as e:
        return {"component": "iis", "success": False, "error": f"the change record {state} cannot be read: {e}"}
    notes = _undo(run, st.get("changes") or [])
    if notes:
        return {"component": "iis", "success": False, "error": "; ".join(notes)[:800],
                "hint": f"Restore the whole IIS configuration with: appcmd restore backup {st.get('backup')}"}
    return {"component": "iis", "success": True, "tested": {"ok": True, "output": "the earlier logging settings were put back"},
            "reloaded": True, "restart_required": False, "kept_current_as": None}
