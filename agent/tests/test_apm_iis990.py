"""v9.9.0 - Microsoft IIS in APM (collectors/apm_iis.py): where each site logs, the W3C log, the move from
one day's file to the next, and the setup through appcmd.

    cd agent && python -m pytest tests/test_apm_iis990.py -q

applicationHost.config samples follow the files IIS writes; appcmd is a stand-in that applies the same
changes to the sample file. No IIS was run.
"""
import json
import os
import re
import sys
import time
import xml.etree.ElementTree as ET

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import apm_iis as I                  # noqa: E402
from collectors import apm_web as AW                 # noqa: E402
from collectors import apm_configure as C            # noqa: E402

ENV = {"SystemDrive": "C:", "windir": "C:\\Windows"}
HEAD = ("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: {d} 00:00:00\n"
        "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) "
        "sc-status sc-substatus sc-win32-status time-taken\n")


def config(logdir="%SystemDrive%\\inetpub\\logs\\LogFiles", mode=None, shop_logfile='<logFile logExtFileFlags="Date, Time, ClientIP, Method, UriStem, HttpStatus" />',
           defaults=None):
    defaults = defaults if defaults is not None else f'<logFile logFormat="W3C" directory="{logdir}" />'
    log = "" if mode is None else (f'<log centralLogFileMode="{mode}"><centralBinaryLogFile enabled="true" directory="{logdir}" />'
                                   f'<centralW3CLogFile enabled="true" directory="{logdir}" /></log>')
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    {log}
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/"><virtualDirectory path="/" physicalPath="%SystemDrive%\\inetpub\\wwwroot" /></application>
        <bindings><binding protocol="http" bindingInformation="*:80:" /><binding protocol="https" bindingInformation="*:443:" /></bindings>
      </site>
      <site name="Shop" id="2">
        <bindings><binding protocol="http" bindingInformation="*:8080:shop.example.com" /></bindings>
        {shop_logfile}
      </site>
      <siteDefaults>{defaults}<traceFailedRequestsLogging directory="x" /></siteDefaults>
    </sites>
  </system.applicationHost>
</configuration>"""


# ── reading the configuration ────────────────────────────────────────────────
def test_sites_folders_and_fields_come_from_the_configuration():
    cfg = I.parse_config(config(), ENV)
    d, shop = cfg["sites"]
    assert cfg["mode"] == "Site" and [s["name"] for s in cfg["sites"]] == ["Default Web Site", "Shop"]
    assert d["folder"] == "C:\\inetpub\\logs\\LogFiles\\W3SVC1" and shop["folder"].endswith("\\W3SVC2")
    assert d["flags"] == I.DEFAULT_FLAGS and d["inherits_flags"] and I.site_ok(d)            # IIS logs time-taken unless told otherwise
    assert shop["flags"] == ["Date", "Time", "ClientIP", "Method", "UriStem", "HttpStatus"] and not shop["inherits_flags"] and not I.site_ok(shop)
    assert d["bindings"] == ["http *:80:", "https *:443:"] and I.site_problem(d) is None
    assert I.expand("%SYSTEMDRIVE%\\x\\%Unknown%", ENV) == "C:\\x\\%Unknown%"
    assert I._join("/var/iis", "W3SVC1") == "/var/iis/W3SVC1"


def test_an_ftp_only_site_is_not_a_web_site():
    xml = config().replace('<site name="Shop" id="2">', '<site name="Files" id="9"><bindings><binding protocol="ftp" bindingInformation="*:21:" /></bindings></site><site name="Shop" id="2">')
    assert [s["name"] for s in I.parse_config(xml, ENV)["sites"]] == ["Default Web Site", "Shop"]


def test_a_site_that_cannot_be_read_says_what_to_change():
    ncsa = I.parse_config(config(shop_logfile='<logFile logFormat="NCSA" />'), ENV)["sites"][1]
    assert "NCSA format" in I.site_problem(ncsa) and "W3C" in I.site_problem(ncsa)
    off = I.parse_config(config(shop_logfile='<logFile enabled="false" />'), ENV)["sites"][1]
    assert "switched off" in I.site_problem(off)
    assert "BINARY" in I.site_problem(off, "CentralBinary")


# ── the W3C log ──────────────────────────────────────────────────────────────
def test_a_line_becomes_a_request_with_its_time_in_milliseconds(tmp_path):
    f = tmp_path / "u_ex261119.log"
    f.write_text(HEAD.format(d="2026-11-19"))
    p = I.IisParser(str(f))
    assert p.server == "iis" and p.name == "w3c" and p.fields == {"rt_ms"} and "time-taken" in p.meta["elf_fields"]
    rec = p.parse("2026-11-19 07:21:05 10.0.0.4 POST /orders/save.aspx id=7&x=1 443 - 49.36.10.2 Mozilla/5.0+(Windows+NT+10.0) - 200 0 0 1840")
    r = AW.normalize(rec, "iis", "Default Web Site")
    assert r["method"] == "POST" and r["path"].startswith("/orders/save.aspx") and r["status"] == 200 and r["rt_ms"] == 1840.0
    assert r["client_ip"] == "49.36.10.2" and r["site"] == "default web site" and r["ua"] == "Mozilla/5.0 (Windows NT 10.0)" and r["tls"] == "https"
    assert r["ts"] == 1795072865.0                                             # 2026-11-19 07:21:05 UTC, whatever the machine's zone
    assert p.parse("#Date: 2026-11-19 08:00:00") is None and p.parse("") is None and p.parse("short line") is None


def test_a_new_fields_line_changes_the_columns_and_custom_fields_are_used(tmp_path):
    p = I.IisParser(None)
    assert p.parse("2026-11-19 07:21:05 GET / 200") is None                    # no header seen yet: the columns have no names
    p.parse("#Fields: date time cs-method cs-uri-stem sc-status")
    assert p.fields == set() and AW.normalize(p.parse("2026-11-19 07:21:05 GET /a 200"), "iis")["rt_ms"] is None
    p.parse("#Fields: date time cs-method cs-uri-stem sc-status sc-bytes time-taken X-Request-ID X-Forwarded-For s-sitename")
    assert p.fields == {"rt_ms", "request_id"}
    p.site_ids = {"2": "Shop"}
    r = AW.normalize(p.parse("2026-11-19 07:21:06 GET /a 500 5120 31 req-77 203.0.113.9,+10.0.0.1 W3SVC2"), "iis", "x")
    assert r["rt_ms"] == 31.0 and r["request_id"] == "req-77" and r["bytes"] == 5120 and r["status"] == 500 and r["site"] == "shop"


# ── the log moves to a new file ──────────────────────────────────────────────
def test_the_next_days_file_is_read_from_its_first_line(tmp_path):
    folder = tmp_path / "W3SVC1"
    folder.mkdir()
    old = folder / "u_ex261118.log"
    old.write_text(HEAD.format(d="2026-11-18") + "2026-11-18 23:59:00 10.0.0.4 GET /old - 80 - 1.1.1.1 UA - 200 0 0 5\n")
    now = [1000.0]
    src = I.IisSource(str(folder), "Default Web Site", I.IisParser(str(old)), clock=lambda: now[0])
    assert src.read() == [] and src.file == str(old)                           # starts at the end of today's file
    with open(old, "a") as f:
        f.write("2026-11-18 23:59:58 10.0.0.4 GET /last - 80 - 1.1.1.1 UA - 200 0 0 7\n")
    new = folder / "u_ex261119.log"
    new.write_text(HEAD.format(d="2026-11-19") + "2026-11-19 00:00:02 10.0.0.4 GET /first - 80 - 1.1.1.1 UA - 200 0 0 9\n")
    os.utime(old, (time.time() - 50, time.time() - 50))
    assert [ln.split()[4] for ln in src.read() if not ln.startswith("#")] == ["/last"]      # not yet looked for a new file
    now[0] += 30
    got = [ln.split()[4] for ln in src.read() if not ln.startswith("#")]
    assert got == ["/first"] and src.file == str(new)
    with open(new, "a") as f:
        f.write("2026-11-19 00:00:09 10.0.0.4 GET /second - 80 - 1.1.1.1 UA - 200 0 0 11\n")
    os.utime(old, None)                                                        # the old file is touched again: it is not read twice
    now[0] += 30
    assert [ln.split()[4] for ln in src.read()] == ["/second"] and src.file == str(new)


def test_a_site_without_a_file_waits_and_then_reads_it_whole(tmp_path):
    folder = tmp_path / "W3SVC2"
    now = [0.0]
    src = I.IisSource(str(folder), "Shop", I.IisParser(None), clock=lambda: now[0])
    assert src.read() == [] and src.status()["status"] == "waiting" and "up to a minute" in src.status()["hint"]
    folder.mkdir()
    (folder / "u_ex261119_x.log").write_text(HEAD.format(d="2026-11-19") + "2026-11-19 05:00:00 10.0.0.4 GET /a - 80 - 1.1.1.1 UA - 200 0 0 12\n")
    now[0] += 6
    lines = src.read()
    assert len(lines) == 5 and src.error is None
    for ln in lines:
        src.lines += 1
        r = src.parser.parse(ln)
        if r:
            src.parsed += 1
            src.with_rt += 1 if AW.normalize(r, "iis")["rt_ms"] is not None else 0
    st = src.status()
    assert st["status"] == "partial" and "X-Request-ID" in st["hint"] and st["config"]["current_file"].endswith("_x.log")
    assert st["server"] == "iis" and st["with_request_time"] == 1


def test_status_without_time_taken_names_the_tick_box(tmp_path):
    f = tmp_path / "W3SVC2" / "u_ex261119.log"
    f.parent.mkdir()
    f.write_text("#Fields: date time cs-method cs-uri-stem sc-status\n")
    src = I.IisSource(str(f.parent), "Shop", I.IisParser(str(f)))
    src.lines = src.parsed = 4
    st = src.status()
    assert st["status"] == "no_timing" and "Time taken" in st["hint"] and "date time cs-method" in st["hint"] and st["missing"][0] == "time-taken"
    bad = I.IisSource(str(f.parent), "Shop", I.IisParser(None), fixed_error="Logging is switched off for the site Shop")
    assert bad.read() == [] and bad.status()["status"] == "unreadable" and "switched off" in bad.status()["hint"]


# ── discovery ────────────────────────────────────────────────────────────────
def test_discover_one_log_per_site_and_the_collector_follows_them(tmp_path, monkeypatch):
    cfgf = tmp_path / "applicationHost.config"
    logs = tmp_path / "LogFiles"
    cfgf.write_text(config(logdir=str(logs), shop_logfile='<logFile logFormat="IIS" />'))
    (logs / "W3SVC1").mkdir(parents=True)
    (logs / "W3SVC1" / "u_ex261119.log").write_text(HEAD.format(d="2026-11-19"))
    found = I.discover(str(cfgf), ENV)
    assert [d["site"] for d in found] == ["Default Web Site", "Shop"] and found[0]["error"] is None and "IIS format" in found[1]["error"]
    assert found[0]["key"] == os.path.join(str(logs), "W3SVC1") and found[0]["meta"]["conf_path"] == str(cfgf)
    srcs = {}
    I.sources(srcs, str(cfgf), ENV)
    a = srcs[found[0]["key"]]
    assert isinstance(a, I.IisSource) and a.site == "Default Web Site" and a.parser.fields == {"rt_ms"}
    a.lines = 9
    I.sources(srcs, str(cfgf), ENV)
    assert srcs[found[0]["key"]] is a                                          # the same source is kept, with its counters
    cfgf.write_text(config(logdir=str(logs)).replace('<site name="Shop" id="2">', '<site name="Shop" id="5">'))
    I.sources(srcs, str(cfgf), ENV)
    assert sorted(os.path.basename(k) for k in srcs) == ["W3SVC1", "W3SVC5"]   # the removed site's log is dropped
    assert I.discover(str(tmp_path / "nothing.config"), ENV) == []             # a machine without IIS
    cfgf.write_text("<configuration><broken")
    assert "could not be read" in I.discover(str(cfgf), ENV)[0]["error"]


def test_central_w3c_logging_is_one_log_with_the_site_from_each_line(tmp_path):
    cfgf = tmp_path / "applicationHost.config"
    cfgf.write_text(config(logdir=str(tmp_path / "L"), mode="CentralW3C"))
    d = I.discover(str(cfgf), ENV)
    assert len(d) == 1 and d[0]["folder"] == os.path.join(str(tmp_path / "L"), "W3SVC") and d[0]["site_ids"] == {"1": "Default Web Site", "2": "Shop"}
    cfgf.write_text(config(mode="CentralBinary"))
    assert "BINARY" in I.discover(str(cfgf), ENV)[0]["error"]
    r = I.iis_configure({"action": "apply"}, run=lambda a: (0, ""), path=str(cfgf), env=ENV)
    assert not r["success"] and "central logging" in r["error"]


# ── setup through appcmd ─────────────────────────────────────────────────────
class Appcmd:
    """appcmd.exe as far as these calls go: it changes the sample file the way IIS would."""

    def __init__(self, path, fail=None, no_custom=False):
        self.path, self.fail, self.no_custom, self.calls = path, fail, no_custom, []

    def __call__(self, args):
        self.calls.append(list(args))
        if args[:2] == ["add", "backup"]:
            return (5, "ERROR ( message:Access is denied. )") if self.fail == "backup" else (0, f'BACKUP object "{args[2]}" added')
        assert args[:3] == ["set", "config", I.SECTION] and args[-1] == "/commit:apphost"
        spec = args[3]
        tree = ET.parse(self.path)
        sites = tree.getroot().find("system.applicationHost/sites")
        m = re.match(r"/([+-]?)(siteDefaults|\[name='([^']+)'\])\.logFile\.(.+)$", spec)
        assert m, spec
        sign, _, name, rest = m.groups()
        parent = sites.find("siteDefaults") if name is None else next(s for s in sites.findall("site") if s.get("name") == name)
        lf = parent.find("logFile")
        if lf is None:
            lf = ET.SubElement(parent, "logFile")
        if sign:
            if self.no_custom:
                return 87, "ERROR ( message:Unknown attribute customFields )"
            cf = lf.find("customFields")
            if cf is None:
                cf = ET.SubElement(lf, "customFields")
            if sign == "+":
                ET.SubElement(cf, "add", dict(re.findall(r"(\w+)='([^']*)'", rest)))
            else:
                for a in cf.findall("add"):
                    cf.remove(a)
        else:
            attr, _, value = rest.partition(":")
            if self.fail and self.fail in spec:
                return 183, "ERROR ( message:Cannot commit configuration changes )"
            lf.set(attr, value)
        tree.write(self.path)
        return 0, "Applied configuration changes"


def setup(tmp_path, monkeypatch, **kw):
    monkeypatch.setenv("GLX_AGENT_STATE_DIR", str(tmp_path / "state"))
    f = tmp_path / "applicationHost.config"
    f.write_text(config(**kw))
    return f


def test_preview_changes_nothing_and_shows_each_site(tmp_path, monkeypatch):
    f = setup(tmp_path, monkeypatch)
    before = f.read_text()
    run = Appcmd(str(f))
    r = I.iis_configure({"action": "preview"}, run=run, path=str(f), env=ENV)
    assert r["success"] and not r["applied"] and run.calls == [] and f.read_text() == before
    by = {c["name"]: c for c in r["components"]}
    assert not by["Shop"]["ok"] and by["Shop"]["fields"].endswith("HttpStatus") and by["Shop"]["folder"].endswith("W3SVC2")
    assert "[name='Shop'].logFile.logExtFileFlags" in r["diff"] and "+logExtFileFlags=\"Date,Time,ClientIP,Method,UriStem,HttpStatus,UriQuery,TimeTaken,BytesSent,UserAgent,Host\"" in r["diff"]
    assert "siteDefaults.logFile.logExtFileFlags" in r["diff"]                 # the default site only lacks BytesSent and Host
    assert any("no iisreset" in n for n in r["notes"]) and r["restart_required"] is False


def test_apply_adds_only_the_missing_fields_and_rollback_puts_them_back(tmp_path, monkeypatch):
    f = setup(tmp_path, monkeypatch)
    run = Appcmd(str(f))
    r = I.iis_configure({"action": "apply"}, run=run, path=str(f), env=ENV)
    assert r["success"] and r["applied"] and r["status"] == "applied" and r["tested"]["ok"], r
    assert run.calls[0][:2] == ["add", "backup"] and run.calls[0][2].startswith("guardlynx-apm-")
    cfg = I.parse_config(f.read_text(), ENV)
    assert all(I.site_ok(s) for s in cfg["sites"])
    shop = cfg["sites"][1]
    assert shop["flags"][:6] == ["Date", "Time", "ClientIP", "Method", "UriStem", "HttpStatus"] and "TimeTaken" in shop["flags"]   # kept, then added
    assert not any(c.get("custom") for c in json.load(open(r["backup_path"]))["changes"])          # no request id unless asked
    again = I.iis_configure({"action": "apply"}, run=run, path=str(f), env=ENV)
    assert again["success"] and again["no_change"] and again["status"] == "no_change"

    back = C.apm_configure({"component": "iis", "action": "rollback", "backup_path": r["backup_path"]}) if False else \
        I.iis_configure({"action": "rollback", "backup_path": r["backup_path"]}, run=run)
    assert back["success"], back
    cfg = I.parse_config(f.read_text(), ENV)
    assert cfg["sites"][1]["flags"] == ["Date", "Time", "ClientIP", "Method", "UriStem", "HttpStatus"] and cfg["sites"][0]["flags"] == I.DEFAULT_FLAGS
    assert not I.iis_configure({"action": "rollback", "backup_path": str(tmp_path / "other.json")}, run=run)["success"]


def test_format_logging_off_request_id_and_a_selection(tmp_path, monkeypatch):
    f = setup(tmp_path, monkeypatch, shop_logfile='<logFile logFormat="NCSA" enabled="false" />')
    run = Appcmd(str(f))
    pre = I.iis_configure({"action": "preview", "request_id": True, "sites": ["Shop"]}, run=run, path=str(f), env=ENV)
    assert "-logFormat=\"NCSA\"" in pre["diff"] and "+enabled=\"true\"" in pre["diff"] and "X-Request-ID" in pre["diff"]
    assert "Default Web Site" not in pre["diff"] and any("_x.log" in n for n in pre["notes"]) and pre["left"] == []
    r = I.iis_configure({"action": "apply", "request_id": True, "sites": ["Shop"]}, run=run, path=str(f), env=ENV)
    shop = I.parse_config(f.read_text(), ENV)["sites"][1]
    assert r["success"] and shop["format"] == "W3C" and shop["enabled"] and shop["custom"] == ["X-Request-ID"] and I.site_ok(shop)
    assert [c for c in r["components"] if c["name"] == "Shop"][0]["request_id"] is True
    I.iis_configure({"action": "rollback", "backup_path": r["backup_path"]}, run=run)
    shop = I.parse_config(f.read_text(), ENV)["sites"][1]
    assert shop["format"] == "NCSA" and not shop["enabled"] and shop["custom"] == []


def test_an_old_iis_without_custom_fields_still_gets_the_time(tmp_path, monkeypatch):
    f = setup(tmp_path, monkeypatch)
    r = I.iis_configure({"action": "apply", "request_id": True}, run=Appcmd(str(f), no_custom=True), path=str(f), env=ENV)
    assert r["success"] and r["tested"]["ok"] and any("was not added" in n and "8.5" in n for n in r["notes"])


def test_a_refused_step_puts_back_what_was_changed_and_no_rights_changes_nothing(tmp_path, monkeypatch):
    f = setup(tmp_path, monkeypatch)
    before = I.parse_config(f.read_text(), ENV)
    run = Appcmd(str(f), fail="siteDefaults.logFile.logExtFileFlags")
    r = I.iis_configure({"action": "apply"}, run=run, path=str(f), env=ENV)
    assert not r["success"] and r["status"] == "failed_restored" and "IIS refused siteDefaults" in r["error"]
    assert [s["flags"] for s in I.parse_config(f.read_text(), ENV)["sites"]] == [s["flags"] for s in before["sites"]]
    text = f.read_text()
    r = I.iis_configure({"action": "apply"}, run=Appcmd(str(f), fail="backup"), path=str(f), env=ENV)
    assert not r["success"] and "backup" in r["error"] and "Nothing was changed" in r["hint"] and f.read_text() == text
    r = I.iis_configure({"action": "apply"}, run=lambda a: (127, "appcmd.exe was not found"), path=str(f), env=ENV)
    assert not r["success"] and "appcmd" in r["error"]


def test_no_iis_on_this_machine_and_the_command_is_known(tmp_path, monkeypatch):
    monkeypatch.setenv("APM_IIS_CONFIG", str(tmp_path / "none.config"))
    r = C.apm_configure({"component": "iis", "action": "preview"})
    assert not r["success"] and "no IIS configuration" in r["error"] and "IIS" in r["hint"]
    assert "iis" in C.COMPONENTS


def test_runtime_strings_are_ascii():
    assert all(ord(ch) < 128 for ch in open(I.__file__, encoding="utf-8").read())


def test_the_collector_ships_iis_requests_end_to_end(tmp_path, monkeypatch):
    """The real collector loop: IIS site found from the configuration, lines appended to its log, a rollup,
    a slow sample and the log's status come out with server = iis."""
    logs = tmp_path / "LogFiles"
    (logs / "W3SVC1").mkdir(parents=True)
    f = logs / "W3SVC1" / "u_ex261119.log"
    f.write_text(HEAD.format(d="2026-11-19"))
    cfgf = tmp_path / "applicationHost.config"
    cfgf.write_text(config(logdir=str(logs), shop_logfile=""))
    monkeypatch.setenv("APM_IIS_CONFIG", str(cfgf))
    monkeypatch.setattr(AW, "discover_logs", lambda servers=None: [])
    monkeypatch.setattr(AW, "discover_wls_logs", lambda homes: [])
    out = []
    c = AW.ApmWebCollector(lambda ev, mi: out.append(ev), {"agent_name": "t"})
    c._discover()
    iis = [s for s in c.sources.values() if s.server == "iis"]
    assert len(iis) == 2 and {s.site for s in iis} == {"Default Web Site", "Shop"}
    c._tick(time.time(), discover=False)                                       # the first read starts at the end of the file
    t = time.time() - 200
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t))
    with open(f, "a") as fh:
        fh.write(f"{stamp} 10.0.0.4 GET /default.aspx - 80 - 49.36.10.2 Mozilla/5.0 - 200 0 0 40\n")
        fh.write(f"{stamp} 10.0.0.4 POST /report/run.aspx y=1 80 - 49.36.10.3 Mozilla/5.0 - 500 0 0 6100\n")
    c._tick(time.time(), discover=False)
    c._flush_samples()
    c._emit_status(force=True)
    kinds = {}
    for ev in out:
        kinds.setdefault(ev.get("kind"), []).append(ev)
    rows = [r for ev in kinds.get("rollup", []) for r in ev["rows"] if r["server"] == "iis"]
    assert sum(r["count"] for r in rows) == 2 and {r["site"] for r in rows} == {"default web site"} and sum(r["errors_5xx"] for r in rows) == 1
    samples = [r for ev in kinds.get("samples", []) for r in ev["rows"]]
    slow = [r for r in samples if r["path"].startswith("/report/run.aspx")][0]
    assert slow["server"] == "iis" and slow["rt_ms"] == 6100.0 and slow["status"] == 500 and slow["log_path"] == os.path.join(str(logs), "W3SVC1")
    st = {s["site"]: s for ev in kinds["status"] for s in ev["sources"] if s["server"] == "iis"}
    assert st["Default Web Site"]["status"] == "partial" and st["Default Web Site"]["with_request_time"] == 2
    assert st["Shop"]["status"] == "waiting"
