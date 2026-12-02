"""Events allowlist matcher (v9.3): semantics of every matcher, globs (Windows paths case-insensitive,
* inside one folder, ** across), CIDR, ports, scope (agents / groups / sites), expiry, drop-before-mute,
rule matching (stored id, bare Sigma id, title), validation messages, the text line format, the
ingest filter core, and a throughput benchmark (>= 10,000 events/s through the matcher).
No database needed.

    cd src && set -a && . ../../suppress.env && set +a && python -m pytest tests/test_allowlist_matcher.py -q
"""
import os
import sys
import time
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from allowlist.matcher import (AllowlistError, Matcher, validate_entry, format_line, parse_line,  # noqa: E402
                               compile_glob, glob_match, rule_keys, sev_num)

SHA = "ab" * 32
SIGMA_ID = "SIGMA_f208d6d8-d83a-4c2c-960d-877c37da84e5"
TITLE = "Process Launched Without Image Name"


def entry(i=1, **kw):
    body = {"name": f"e{i}", "reason": "known good", "action": "mute", "matchers": {}}
    body.update(kw)
    clean = validate_entry(body)
    clean["id"] = i
    return clean


def m_of(*entries, groups=None, sites=None):
    return Matcher(list(entries), groups or {}, sites or {})


def proc(**kw):
    ev = {"category": "process", "process_name": "java.exe",
          "process_executable": r"C:\Program Files\Java\jdk-17\bin\java.exe", "process_sha256": SHA,
          "process_user": r"CORP\svc_weblogic", "process_command_line": r'"java.exe" -Xmx4g weblogic.Server',
          "severity": "medium", "tags": ["parent:services.exe"]}
    ev.update(kw)
    return ev


# ── globs ────────────────────────────────────────────────────────────────
def test_glob_windows_paths_ignore_case_and_slashes():
    g = compile_glob(r"C:\Program Files\Java\*\bin\java.exe")
    assert glob_match(g, r"c:\program files\java\JDK-17\BIN\JAVA.EXE")
    assert glob_match(g, "C:/Program Files/Java/jdk-17/bin/java.exe")
    assert not glob_match(g, r"C:\Program Files\Java\a\b\bin\java.exe")      # * stays in one folder
    g2 = compile_glob(r"C:\Program Files\Java\**\java.exe")
    assert glob_match(g2, r"C:\Program Files\Java\a\b\bin\java.exe")
    assert not glob_match(g2, r"D:\Program Files\Java\bin\java.exe")
    g3 = compile_glob(r"C:\app\?racle.exe")
    assert glob_match(g3, r"C:\APP\oracle.exe") and not glob_match(g3, r"C:\app\xoracle.exe")


def test_glob_linux_paths_are_case_sensitive_and_bare_names_compare_file_name():
    g = compile_glob("/u01/app/oracle/**/bin/oracle")
    assert glob_match(g, "/u01/app/oracle/product/19c/bin/oracle")
    assert not glob_match(g, "/U01/app/oracle/product/19c/bin/oracle")
    g2 = compile_glob("oracle*.exe")                                           # no folder → file name
    assert glob_match(g2, r"D:\app\ORACLE19.EXE") and not glob_match(g2, r"D:\app\xoracle.exe")


# ── every matcher ────────────────────────────────────────────────────────
def test_process_name_any_case_and_from_the_executable():
    m = m_of(entry(matchers={"process": ["JAVA.EXE"]}))
    assert m.check_event("a", proc())
    assert m.check_event("a", proc(process_name=None))                         # file name of the executable
    assert not m.check_event("a", proc(process_name="javaw.exe", process_executable=r"C:\x\javaw.exe"))
    m = m_of(entry(matchers={"process": ["java*.exe"]}))
    assert m.check_event("a", proc(process_name="javaw.exe", process_executable=None))


def test_image_sha256_parent_user_cmdline():
    assert m_of(entry(matchers={"image": [r"C:\Program Files\Java\*\bin\java.exe"]})).check_event("a", proc())
    assert not m_of(entry(matchers={"image": [r"C:\Program Files\Java\*\bin\java.exe"]})).check_event(
        "a", proc(process_executable=r"C:\Users\Public\java.exe"))
    assert m_of(entry(matchers={"sha256": [SHA.upper()]})).check_event("a", proc())
    assert not m_of(entry(matchers={"sha256": ["cd" * 32]})).check_event("a", proc())
    assert m_of(entry(matchers={"parent": ["SERVICES.EXE"]})).check_event("a", proc())
    assert m_of(entry(matchers={"parent": ["services.exe"]})).check_event("a", proc(tags=None, process_parent_name=r"C:\Windows\System32\services.exe"))
    assert not m_of(entry(matchers={"parent": ["explorer.exe"]})).check_event("a", proc())
    assert m_of(entry(matchers={"user": ["svc_weblogic"]})).check_event("a", proc())          # bare name vs DOMAIN\user
    assert m_of(entry(matchers={"user": [r"corp\SVC_WEBLOGIC"]})).check_event("a", proc())
    assert not m_of(entry(matchers={"user": [r"OTHER\svc_weblogic"]})).check_event("a", proc())
    assert m_of(entry(matchers={"user": ["svc_*"]})).check_event("a", proc())
    assert m_of(entry(matchers={"cmdline": {"op": "contains", "value": "WEBLOGIC.server"}})).check_event("a", proc())
    assert m_of(entry(matchers={"cmdline": {"op": "regex", "value": r"-xmx\d+g"}})).check_event("a", proc())
    assert not m_of(entry(matchers={"cmdline": {"op": "regex", "value": r"-Xms\d+"}})).check_event("a", proc())


def test_addresses_ports_files_registry_raw():
    net = {"category": "network", "network_dst_ip": "10.20.30.40", "network_dst_port": 1521,
           "network_src_ip": "192.168.1.5", "process_name": "oracle.exe", "network_direction": "outbound"}
    assert m_of(entry(matchers={"dst_ip": ["10.0.0.0/8"]})).check_event("a", net)
    assert not m_of(entry(matchers={"dst_ip": ["172.16.0.0/12"]})).check_event("a", net)
    assert not m_of(entry(matchers={"dst_ip": ["2001:db8::/32"]})).check_event("a", net)
    assert m_of(entry(matchers={"dst_port": ["1521"]})).check_event("a", net)
    assert m_of(entry(matchers={"dst_port": ["1500-1600"]})).check_event("a", net)
    assert not m_of(entry(matchers={"dst_port": ["443", "8000-8100"]})).check_event("a", net)
    assert m_of(entry(matchers={"src_ip": ["192.168.1.5"]})).check_event("a", net)
    auth = {"category": "authentication", "auth_source_ip": "192.168.1.9", "username": "dbadmin"}
    assert m_of(entry(matchers={"src_ip": ["192.168.1.0/24"]})).check_event("a", auth)
    f = {"category": "file", "file_path": r"D:\oradata\PROD\redo01.LOG"}
    assert m_of(entry(matchers={"file_path": [r"D:\oradata\**\*.log"]})).check_event("a", f)
    reg = {"category": "process", "registry_key": r"HKLM\SOFTWARE\Oracle\KEY_OraDB19Home1"}
    assert m_of(entry(matchers={"registry_key": [r"hklm\software\oracle\*"]})).check_event("a", reg)
    raw = entry(matchers={"raw": [{"field": "network_direction", "op": "eq", "value": "outbound"},
                                  {"field": "network_dst_port", "op": "gte", "value": 1000}]})
    assert m_of(raw).check_event("a", net)
    assert not m_of(raw).check_event("a", {**net, "network_direction": "inbound"})


def test_and_semantics_missing_field_never_matches():
    e = entry(matchers={"process": ["java.exe"], "sha256": [SHA]})
    m = m_of(e)
    assert m.check_event("a", proc())
    assert not m.check_event("a", proc(process_sha256="cd" * 32))
    assert not m.check_event("a", {"category": "network", "network_dst_ip": "10.0.0.1"})   # no process at all
    assert not m_of(entry(matchers={"user": ["x"]})).check_event("a", {"category": "usb"})


def test_category_and_severity_max():
    e = entry(matchers={"process": ["java.exe"], "category": ["process"], "severity_max": 3})
    m = m_of(e)
    assert m.check_event("a", proc(severity="medium"))
    assert not m.check_event("a", proc(severity="high"))
    assert not m.check_event("a", proc(severity=None))                    # unknown severity → not covered
    assert not m.check_event("a", proc(category="network"))
    assert sev_num("critical") == 5 and sev_num(2) == 2 and sev_num("x") is None and sev_num(9) is None


# ── scope / expiry / precedence ──────────────────────────────────────────
def test_scope_agents_groups_sites():
    ea = entry(1, scope="agents", scope_agents=["primary01"], matchers={"process": ["java.exe"]})
    eg = entry(2, scope="groups", scope_groups=["DB servers"], matchers={"process": ["oracle.exe"]})
    es = entry(3, scope="sites", scope_sites=["Mumbai DC"], matchers={"process": ["sppsvc.exe"]})
    m = m_of(ea, eg, es, groups={"primary01": "DB servers", "ARYANFOOD": None}, sites={"ARYANFOOD": "Mumbai DC"})
    assert m.check_event("primary01", proc()).id == 1
    assert m.check_event("ARYANFOOD", proc()) is None
    assert m.check_event("primary01", proc(process_name="oracle.exe", process_executable=None)).id == 2
    assert m.check_event("ARYANFOOD", proc(process_name="oracle.exe", process_executable=None)) is None
    assert m.check_event("ARYANFOOD", proc(process_name="sppsvc.exe", process_executable=None)).id == 3


def test_expiry_and_disabled_entries():
    past = validate_entry({"name": "t", "reason": "temporary", "matchers": {"process": ["java.exe"]},
                           "expires_at": (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat()})
    past["id"] = 7
    m = m_of(past)
    assert m.check_event("a", proc()).id == 7
    assert m.check_event("a", proc(), now=time.time() + 120) is None       # expired → not applied
    off = entry(8, enabled=False, matchers={"process": ["java.exe"]})
    assert m_of(off).check_event("a", proc()) is None
    with pytest.raises(AllowlistError, match="must be in the future"):
        validate_entry({"name": "t", "reason": "xyz", "matchers": {"process": ["a"]}, "expires_at": "2020-01-01"})
    d = validate_entry({"name": "t", "reason": "xyz", "matchers": {"process": ["a"]}, "expires_at": "2099-12-31"})
    assert d["expires_at"] == datetime(2100, 1, 1, tzinfo=timezone.utc)   # a date = until the end of that day


def test_drop_wins_over_mute():
    mute = entry(1, action="mute", matchers={"process": ["java.exe"]})
    drop = entry(2, action="drop", matchers={"sha256": [SHA]})
    assert m_of(mute, drop).check_event("a", proc()).id == 2


# ── rules / detections ───────────────────────────────────────────────────
def test_rule_matcher_accepts_stored_id_bare_id_and_title():
    for spelling in (SIGMA_ID, SIGMA_ID.lower(), "f208d6d8-d83a-4c2c-960d-877c37da84e5", TITLE, TITLE.upper()):
        e = entry(1, kind="rule_disable", matchers={"rule": [spelling]})
        m = m_of(e)
        assert m.check_detection("a", SIGMA_ID, TITLE, 3, "process", proc()), spelling
        assert m.check_event("a", proc()) is None                     # a rule entry never touches the event
    m = m_of(entry(1, kind="rule_disable", matchers={"rule": ["AUTH-BRUTE-FORCE"]}))
    assert m.check_detection("a", "AUTH-BRUTE-FORCE", "Brute-force login attempts", 4, "authentication", {"entity": "x"})
    assert not m.check_detection("a", "AUTH-BRUTE-FORCE-SUCCESS", "Login success after brute force", 5, "authentication", {})
    assert rule_keys(SIGMA_ID, TITLE) >= {"f208d6d8-d83a-4c2c-960d-877c37da84e5", TITLE.lower()}


def test_rule_plus_event_matchers_and_detection_severity():
    e = entry(1, matchers={"rule": [SIGMA_ID], "image": [r"C:\Program Files\Java\*\bin\java.exe"], "severity_max": 3})
    m = m_of(e)
    assert m.check_detection("a", SIGMA_ID, TITLE, 3, "process", proc())
    assert not m.check_detection("a", SIGMA_ID, TITLE, 4, "process", proc())          # detection above the cap
    assert not m.check_detection("a", SIGMA_ID, TITLE, 3, "process", proc(process_executable=r"C:\Temp\.exe"))
    assert not m.check_detection("a", SIGMA_ID, TITLE, 3, "process", None)            # event matchers need the event
    raw = entry(2, matchers={"rule": ["AUTH-BRUTE-FORCE"], "raw": [{"field": "entity", "op": "eq", "value": "backup@10.0.0.9"}]})
    assert m_of(raw).check_detection("a", "AUTH-BRUTE-FORCE", None, 4, "authentication", {"entity": "backup@10.0.0.9"})


# ── validation ───────────────────────────────────────────────────────────
def test_validation_lists_every_problem():
    with pytest.raises(AllowlistError) as ei:
        validate_entry({"name": "", "action": "ignore", "scope": "agents", "matchers": {
            "sha256": ["nothex"], "dst_ip": ["10.0.0.300"], "dst_port": ["70000"], "cmdline": {"op": "regex", "value": "("},
            "raw": [{"field": "x", "op": "nope", "value": 1}], "bogus": ["1"]}})
    msg = str(ei.value)
    for part in ("name:", "reason:", "action:", "scope_agents:", "matchers.sha256", "matchers.dst_ip", "matchers.dst_port",
                 "invalid regular expression", "matchers.raw[0].op", "unknown matcher bogus"):
        assert part in msg, part
    with pytest.raises(AllowlistError, match="at least one matcher"):
        validate_entry({"name": "x", "reason": "abc", "matchers": {}})
    with pytest.raises(AllowlistError, match="whole class of activity"):
        validate_entry({"name": "x", "reason": "abc", "matchers": {"category": ["process"], "severity_max": 2}})
    with pytest.raises(AllowlistError, match="matches the rule only"):
        validate_entry({"name": "x", "reason": "abc", "kind": "rule_disable", "matchers": {"rule": ["R"], "process": ["a"]}})
    d = validate_entry({"name": " x ", "reason": "abc", "scope": "agents", "scope_agents": ["b", "a", "a"],
                        "scope_groups": ["ignored"], "matchers": {"sha256": [SHA.upper()], "category": ["auth"]}})
    assert d["scope_agents"] == ["a", "b"] and d["scope_groups"] == [] and d["matchers"]["sha256"] == [SHA]
    assert d["matchers"]["category"] == ["authentication"] and d["name"] == "x"


# ── text format ──────────────────────────────────────────────────────────
def test_line_format_round_trip():
    e = validate_entry({"name": "Oracle; listener", "reason": "DBA jobs; nightly", "action": "drop", "enabled": False,
                        "scope": "groups", "scope_groups": ["DB servers"], "expires_at": "2099-01-31",
                        "matchers": {"rule": [SIGMA_ID], "image": [r"C:\app\oracle\**\oracle.exe"], "sha256": [SHA],
                                     "dst_port": ["1521", "1600-1700"], "severity_max": 3,
                                     "cmdline": {"op": "regex", "value": r"-x;\d"},
                                     "raw": [{"field": "network_direction", "op": "in", "value": ["outbound", "inbound"]},
                                             {"field": "process_name", "op": "exists"}]}})
    line = format_line(e)
    assert "\\;" in line and "scope=groups:DB servers" in line and "expires=2099-02-01T00:00:00Z" in line
    back = validate_entry(parse_line(line))
    for k in ("name", "reason", "action", "enabled", "scope", "scope_groups", "expires_at", "matchers"):
        assert back[k] == e[k], k
    assert parse_line("   ") is None and parse_line("# comment") is None
    with pytest.raises(AllowlistError, match="unknown key"):
        parse_line("name=a; colour=blue")
    with pytest.raises(AllowlistError, match="name= is required"):
        parse_line("process=java.exe")


# ── ingest core ──────────────────────────────────────────────────────────
def test_filter_events_drops_mutes_and_keeps_inventory():
    from allowlist import service as S
    drop = entry(1, action="drop", matchers={"process": ["sppsvc.exe"]})
    mute = entry(2, action="mute", matchers={"process": ["java.exe"]})
    m = m_of(drop, mute)
    evs = [proc(), proc(process_name="sppsvc.exe", process_executable=None), proc(process_name="cmd.exe", process_executable=None),
           {"category": "posture", "process_name": "sppsvc.exe"}]
    before = dict(S.pending())
    kept, dropped, muted = S.filter_events(m, "primary01", evs)
    assert (dropped, muted) == (1, 1) and len(kept) == 3
    assert kept[0][S.MUTE_KEY] == 2 and S.MUTE_KEY not in kept[1] and kept[2]["category"] == "posture"
    assert [e for e in S.alerting(kept)] == kept[1:]
    assert S.pending().get(1, 0) - before.get(1, 0) == 1 and S.pending().get(2, 0) - before.get(2, 0) == 1
    # muted at ingest → its Sigma detection is muted by the same entry, without counting twice
    v = S.detection_verdict(m, "primary01", SIGMA_ID, TITLE, 3, "process", kept[0])
    assert v.id == 2 and v.action == "mute" and S.pending().get(2, 0) - before.get(2, 0) == 1
    S._PENDING.clear(); S._PENDING_LAST.clear()


# ── throughput ───────────────────────────────────────────────────────────
def test_benchmark_10k_events_per_second():
    """60 realistic entries (names, paths, hashes, CIDRs, a regex, raw fields) against 50,000 mixed events
    from one agent; must sustain >= 10,000 events/s (one core, no DB)."""
    from allowlist import service as S
    ents = []
    for i in range(20):
        ents.append(entry(len(ents) + 1, matchers={"process": [f"tool{i}.exe"], "image": [rf"C:\Apps\Tool{i}\**\tool{i}.exe"]}))
        ents.append(entry(len(ents) + 1, matchers={"sha256": [f"{i:02x}" * 32]}, action="drop"))
        ents.append(entry(len(ents) + 1, matchers={"dst_ip": [f"10.{i}.0.0/16"], "dst_port": ["1521", "8000-8100"],
                                                   "cmdline": {"op": "regex", "value": rf"-Dapp{i}=\w+"}}))
    ents.append(entry(len(ents) + 1, scope="agents", scope_agents=["primary01"], matchers={"raw": [
        {"field": "network_direction", "op": "eq", "value": "outbound"}, {"field": "process_user", "op": "contains", "value": "svc"}]}))
    m = m_of(*ents)
    events = []
    for i in range(50_000):
        k = i % 5
        if k == 0:
            events.append(proc(process_name=f"svc{i % 300}.exe", process_executable=rf"C:\Windows\System32\svc{i % 300}.exe",
                               process_sha256=f"{i + 1:064x}"))
        elif k == 1:
            events.append({"category": "network", "network_dst_ip": f"172.16.{i % 250}.{i % 200}", "network_dst_port": 443,
                           "process_name": "chrome.exe", "process_command_line": "chrome.exe --type=renderer",
                           "network_direction": "inbound"})
        elif k == 2:
            events.append({"category": "file", "file_path": rf"C:\Users\u\Documents\f{i}.docx", "user_name": "u"})
        elif k == 3:
            events.append(proc(process_name="tool3.exe", process_executable=r"C:\Apps\Tool3\bin\tool3.exe"))   # muted
        else:
            events.append({"category": "authentication", "username": "alice", "auth_source_ip": "192.168.0.10", "outcome": "success"})
    S.filter_events(m, "primary01", [dict(e) for e in events[:2000]])          # warm the per-agent cache
    batch = [dict(e) for e in events]
    t0 = time.perf_counter()
    kept, dropped, muted = S.filter_events(m, "primary01", batch)
    dt = time.perf_counter() - t0
    rate = len(events) / dt
    print(f"\n[allowlist benchmark] {len(events)} events x {len(ents)} entries in {dt:.3f}s = {rate:,.0f} events/s "
          f"(muted {muted}, dropped {dropped})")
    assert muted == 10_000 and dropped == 0
    assert rate >= 10_000, f"{rate:.0f} events/s"
    S._PENDING.clear(); S._PENDING_LAST.clear()


# ── Sigma endswith fix ───────────────────────────────────────────────────
def test_sigma_endswith_backslash_anchors_the_file_name():
    from rule_based.sigma_rules.sigma_compiler import SigmaRule
    rule = SigmaRule.__new__(SigmaRule)
    vm = SigmaRule._value_match.__get__(rule)
    # proc_creation_win_susp_no_image_name: Image|endswith '\.exe' — a file NAMED '.exe'
    assert vm(r"C:\Users\x\AppData\Local\Temp\.exe", r"\.exe", ["endswith"])
    assert vm(".exe", r"\.exe", ["endswith"])
    for normal in (r"C:\Program Files\Java\bin\java.exe", "oracle.exe", r"C:\Windows\System32\sppsvc.exe", "svchost.exe"):
        assert not vm(normal, r"\.exe", ["endswith"]), normal
    # '\cmd.exe' still matches a bare 'cmd.exe' (collectors that send no path), never 'xcmd.exe'
    assert vm("cmd.exe", r"\cmd.exe", ["endswith"]) and vm(r"C:\Windows\System32\cmd.exe", r"\cmd.exe", ["endswith"])
    assert not vm("xcmd.exe", r"\cmd.exe", ["endswith"])
    assert vm("powershell.exe", "shell.exe", ["endswith"])                     # no separator: plain suffix


def test_sigma_contains_all_needs_every_value():
    """`CommandLine|contains|all` was evaluated as any-of: 'oracle.exe ORCL' matched "ETW Trace Evasion Activity"."""
    from rule_based.sigma_rules.sigma_compiler import SigmaRule
    rule = SigmaRule.__new__(SigmaRule)
    vm = SigmaRule._value_match.__get__(rule)
    assert not vm("oracle.exe ORCL", ["cl", "/Trace"], ["contains", "all"])
    assert vm("wevtutil cl Microsoft-Windows-X /Trace", ["cl", "/Trace"], ["contains", "all"])
    assert vm("oracle.exe ORCL", ["cl", "/Trace"], ["contains"])            # without |all: any of them
    assert not vm("x", [], ["contains", "all"])
    params, counter = {}, [0]
    sql = SigmaRule._value_sql(rule, "e.process_command_line", ["cl", "/Trace"], ["contains", "all"], params, counter)
    assert " AND " in sql and " OR " not in sql
