"""v9.7.0 - WebLogic's own HTTP access log is a request source (collectors/apm_web.ElfParser), WebLogic
error lines are shipped on their own, and backup paths may hold wildcards.

    cd agent && python -m pytest tests/test_wls_requests970.py -q
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import apm_web as AW                 # noqa: E402
from collectors import apm_evidence as EV            # noqa: E402
from collectors import backup_agent as BA            # noqa: E402

HEAD = "#Version:\t1.0\n#Fields:\tdate time time-taken bytes c-ip cs-method cs-uri sc-status cs(X-Request-ID)\n"


def _line(ts, uri="/forms/frmservlet?config=prod&id=7", status=200, tt="0.250", rid="-", gmt=False):
    t = time.gmtime(ts) if gmt else time.localtime(ts)
    return f"{time.strftime('%Y-%m-%d', t)}\t{time.strftime('%H:%M:%S', t)}\t{tt}\t5120\t10.0.0.9\tGET\t{uri}\t{status}\t{rid}"


def _domain(tmp_path, servers=("AdminServer", "WLS_FORMS"), head=HEAD):
    for n in servers:
        d = tmp_path / "forms_domain" / "servers" / n / "logs"
        d.mkdir(parents=True)
        (d / "access.log").write_text(head)
    return str(tmp_path / "forms_domain")


def test_extended_log_gives_requests_with_time_per_server(tmp_path):
    dom = _domain(tmp_path)
    found = AW.discover_wls_logs([dom])
    assert sorted(site for _, _, _, site in found) == ["AdminServer", "WLS_FORMS"] and all(srv == "weblogic" for srv, *_ in found)
    _, path, parser, site = next(f for f in found if f[3] == "WLS_FORMS")
    assert parser.name == "extended" and parser.fields == {"rt_s", "request_id"}
    now = time.time()
    r = AW.normalize(parser.parse(_line(now - 2, rid="a" * 32)), "weblogic", site)
    assert r["server"] == "weblogic" and r["site"] == "wls_forms" and r["rt_ms"] == 250.0 and r["status"] == 200
    assert r["method"] == "GET" and r["path"].startswith("/forms/frmservlet") and "prod" not in r["path"]      # query values are masked
    assert r["request_id"] == "a" * 32 and r["client_ip"] == "10.0.0.9" and abs(r["ts"] - (now - 2)) < 1.5
    st = AW.source_status("weblogic", path, parser, site, 10, 10, 10, 0, 10, None)
    assert st["status"] == "ok"
    st = AW.source_status("weblogic", path, parser, site, 10, 10, 10, 0, 0, None)
    assert st["status"] == "ok" or st["status"] == "partial"


def test_local_time_and_gmt_logs_are_both_placed_on_the_clock(tmp_path):
    now = time.time()
    for gmt in (False, True):
        p = AW.ElfParser()
        p._header(HEAD.splitlines()[1])
        r = AW.normalize(p.parse(_line(now - 5, gmt=gmt)), "weblogic", "s")
        assert abs(r["ts"] - (now - 5)) < 1.5, (gmt, r["ts"] - now)


def test_common_format_gives_requests_without_time_and_says_what_to_do(tmp_path):
    dom = _domain(tmp_path, servers=("WLS_REPORTS",), head="")
    _, path, parser, site = AW.discover_wls_logs([dom])[0]
    assert parser.name == "common"
    r = AW.normalize(parser.parse('10.0.0.9 - - [18/Nov/2026:13:40:01 +0530] "GET /reports/rwservlet HTTP/1.1" 200 911'), "weblogic", site)
    assert r["rt_ms"] is None and r["path"] == "/reports/rwservlet" and r["site"] == "wls_reports"
    st = AW.source_status("weblogic", path, parser, site, 5, 5, 0, 0, 0, None)
    assert st["status"] == "no_timing" and "restart this server" in st["hint"] and "Set up APM for this domain" in st["hint"]
    # the server takes the new format while running: the header arrives in the stream
    assert parser.parse(HEAD.splitlines()[1]) is None and parser.name == "extended"
    assert AW.normalize(parser.parse(_line(time.time())), "weblogic", site)["rt_ms"] == 250.0


def test_collector_tails_weblogic_logs_and_keeps_the_learned_format(tmp_path, monkeypatch):
    dom = _domain(tmp_path, servers=("WLS_FORMS",), head="")
    sent = []
    c = AW.ApmWebCollector(lambda *a, **k: sent.append((a, k)), {"agent_name": "t"})
    monkeypatch.setattr(AW, "discover_logs", lambda servers=None: [])
    import collectors.appprobe.detect as D
    monkeypatch.setattr(D, "detect_appservers", lambda: [{"engine": "weblogic", "domain_home": dom, "server_name": "WLS_FORMS"}])
    c._discover()
    path = os.path.join(dom, "servers", "WLS_FORMS", "logs", "access.log")
    assert path in c.sources and c.sources[path].server == "weblogic"
    src = c.sources[path]
    src.read()                                             # the tail starts at the end
    with open(path, "a") as f:
        f.write(HEAD + _line(time.time() - 1) + "\n" + _line(time.time() - 1, uri="/forms/lservlet", status=500, tt="3.5") + "\n")
    c._consume(src, src.read())
    assert src.parsed == 2 and src.with_rt == 2 and src.parser.name == "extended"
    c._discover()                                          # a rediscovery must not forget the format
    assert c.sources[path].parser is src.parser
    rows = c.rollup.flush(time.time() + 120)
    assert {r["server"] for r in rows} == {"weblogic"} and sum(r["count"] for r in rows) == 2
    assert any(s["sample_reason"] in ("slow", "error") and s["server"] == "weblogic" for s in c.samples)
    c.stop()


def test_weblogic_error_lines_are_shipped_on_their_own(tmp_path):
    log = tmp_path / "WLS_FORMS.log"
    log.write_text("")
    e = EV.EvidenceCollector()
    e.tails[str(log)] = EV._Tail("app", str(log), "app")
    e.tails[str(log)].read()
    ms = int(time.time() * 1000)
    with open(log, "a") as f:
        f.write(f"####<Nov 18, 2026 1:40:01,123 PM IST> <Error> <HTTP> <host1> <WLS_FORMS> <[ACTIVE] ExecuteThread: '3'> <<anonymous>> <> <> <{ms}> <BEA-101017> <[ServletContext] Root cause of ServletException.>\n")
        f.write(f"####<Nov 18, 2026 1:40:02,000 PM IST> <Info> <Server> <host1> <WLS_FORMS> <main> <> <> <> <{ms}> <BEA-000000> <an ordinary line>\n")
        f.write(f"####<Nov 18, 2026 1:40:03,000 PM IST> <Warning> <WebLogicServer> <host1> <WLS_FORMS> <t> <> <> <> <{ms}> <BEA-000337> <[STUCK] ExecuteThread: '7' has been busy for 612 seconds>\n")
    e.poll(time.time())
    rows = e.take_standalone()
    assert len(rows) == 2 and all(r["request_id"] is None and r["component"] == "app" for r in rows)
    assert rows[0]["severity"] == "error" and rows[0]["extra"]["subsystem"] == "HTTP" and "BEA-101017" in rows[0]["line"]
    assert "STUCK" in rows[1]["line"]


def test_backup_paths_with_wildcards(tmp_path):
    g = tmp_path / "Projects" / "gateway"
    (g / "conf").mkdir(parents=True)
    (g / "conf" / "a.xml").write_text("x")
    (g / ".hidden").write_text("h")
    (g / "app.war").write_text("w")
    (tmp_path / "Projects" / "other" / "conf").mkdir(parents=True)
    (tmp_path / "Projects" / "other" / "conf" / "b.xml").write_text("y")
    star = os.path.join(str(g), "*")
    present, missing = BA.expand_paths([star])
    assert present == [str(g)] and missing == []                     # "folder\\*" = the folder, hidden files included
    files = sorted(os.path.basename(f) for f, _ in BA.walk_files(present, []))
    assert files == [".hidden", "a.xml", "app.war"]
    present, missing = BA.expand_paths([os.path.join(str(tmp_path), "Projects", "*", "conf"), os.path.join(str(g), "*.war"),
                                        os.path.join(str(g), "*.jar"), str(g / "conf"), '"' + str(g / "app.war") + '"'])
    assert [os.path.relpath(p, tmp_path) for p in present] == [os.path.join("Projects", "gateway", "conf"),
                                                              os.path.join("Projects", "other", "conf"),
                                                              os.path.join("Projects", "gateway", "app.war")]
    assert missing == [os.path.join(str(g), "*.jar")]
    assert BA.expand_paths([str(tmp_path / "nope")]) == ([], [str(tmp_path / "nope")])


def test_one_domain_under_two_spellings_is_followed_once_v973(tmp_path):
    """The same domain folder reported two ways (on Windows: long names and 8.3 short names; here a symlink)
    gave every log twice and every request was counted twice."""
    dom = _domain(tmp_path)
    alias = tmp_path / "MIDDLE~1"
    os.symlink(dom, alias)
    found = AW.discover_wls_logs([dom, str(alias), dom + os.sep])
    assert sorted(site for _, _, _, site in found) == ["AdminServer", "WLS_FORMS"]
    assert all(os.path.realpath(p) == p for _, p, _, _ in found)
    assert EV.same_folders([str(alias), dom, None, ""]) == [os.path.realpath(dom)]


def test_the_log_says_which_fields_it_has_v973(tmp_path):
    old = "#Version:\t1.0\n#Fields:\tdate time cs-method cs-uri sc-status\n"
    dom = _domain(tmp_path, servers=("WLS_FORMS",), head=old)
    _, path, parser, site = AW.discover_wls_logs([dom])[0]
    assert parser.name == "extended" and parser.fields == set() and parser.meta["elf_fields"] == "date time cs-method cs-uri sc-status"
    t = time.localtime()
    r = AW.normalize(parser.parse(f"{time.strftime('%Y-%m-%d', t)}\t{time.strftime('%H:%M:%S', t)}\tPOST\t/forms/lservlet\t200"), "weblogic", site)
    assert r["path"] == "/forms/lservlet" and r["status"] == 200 and r["rt_ms"] is None
    st = AW.source_status("weblogic", path, parser, site, 1874, 1874, 0, 0, 0, None)
    assert st["status"] == "no_timing" and '"date time cs-method cs-uri sc-status"' in st["hint"] and "restart this server" in st["hint"]
    assert st["config"]["elf_fields"] == "date time cs-method cs-uri sc-status"
    parser.parse(HEAD.splitlines()[1])                                    # after the restart WebLogic writes the new field list
    assert "time-taken" in parser.meta["elf_fields"] and parser.fields == {"rt_s", "request_id"}


def test_oracle_ecid_is_the_request_id_when_there_is_no_other_v974():
    p = AW.ElfParser()
    p._header("#Fields:\tdate time cs-method ctx-ecid ctx-rid cs-uri sc-status bytes time-taken c-ip cs(X-Request-ID)")
    assert p.fields == {"rt_s", "request_id"} and p.meta["elf_fields"].startswith("date time cs-method ctx-ecid ctx-rid")
    t = time.localtime()
    line = f"{time.strftime('%Y-%m-%d', t)}\t{time.strftime('%H:%M:%S', t)}\tPOST\t005kXq9b7Sf3n3WjLxyG0A0001nV0000Ab\t0\t/forms/lservlet\t200\t512\t0.133\t10.0.0.9\t-"
    r = AW.normalize(p.parse(line), "weblogic", "WLS_FORMS")
    assert r["rt_ms"] == 133.0 and r["request_id"] == "005kXq9b7Sf3n3WjLxyG0A0001nV0000Ab" and r["path"] == "/forms/lservlet" and r["status"] == 200
    # the list as it is today on a Forms server: requests are read, without a time
    p2 = AW.ElfParser()
    p2._header("#Fields:\tdate time cs-method ctx-ecid ctx-rid cs-uri sc-status bytes")
    r = AW.normalize(p2.parse(f"{time.strftime('%Y-%m-%d', t)}\t{time.strftime('%H:%M:%S', t)}\tGET\t005kXq\t0\t/forms/frmservlet\t200\t911"), "weblogic", "WLS_FORMS")
    assert r["rt_ms"] is None and r["path"] == "/forms/frmservlet" and r["request_id"] == "005kXq" and p2.fields == {"request_id"}
