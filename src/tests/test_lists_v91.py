"""v9.1 multi-line lists — server side.

    cd src && python -m pytest tests/test_lists_v91.py -q                                   # pure
    set -a && . ../../lists.env && set +a && BLOCKING_IT_DB=1 python -m pytest tests/test_lists_v91.py -q

Pure: `containment.norm_list` / `norm_entries` with ranges, comments, per-entry errors,
duplicates, 10 000-entry lists, overlap detection, the gateway renderer with thousands of
allow / deny / geo entries (checked with the real `nginx -t` when installed) and the WAF
rule config validation. IT (PostgreSQL): POST /response/block with ranges, per-entry
results, skip_invalid and expiry (+ the expiry sweep), POST /response/software-blocks/bulk.
"""
import asyncio
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from waf_engine import containment as C          # noqa: E402
from waf_engine import gateway_render as G       # noqa: E402
from nginx_harness import nginx_available, nginx_test  # noqa: E402

IT = pytest.mark.skipif(os.getenv("BLOCKING_IT_DB") != "1", reason="needs a scratch PostgreSQL (BLOCKING_IT_DB=1)")
needs_nginx = pytest.mark.skipif(not nginx_available(), reason="nginx with ModSecurity + CRS not installed")


# ── normalisation ───────────────────────────────────────────────────────────
def test_split_values_keeps_ranges_and_drops_comments():
    assert C.split_values("10.0.0.1 - 10.0.0.5, 1.1.1.1 # office\n2.2.2.2;3.3.3.3\n# all\n\n4.4.4.4") == \
        ["10.0.0.1-10.0.0.5", "1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"]
    assert C.split_values(["1.1.1.1 2.2.2.2", "3.3.3.3"]) == ["1.1.1.1", "2.2.2.2", "3.3.3.3"]


def test_ranges_expand_to_cidrs():
    assert C.expand_range("10.0.0.1-10.0.0.50") == ["10.0.0.1", "10.0.0.2/31", "10.0.0.4/30", "10.0.0.8/29",
                                                     "10.0.0.16/28", "10.0.0.32/28", "10.0.0.48/31", "10.0.0.50"]
    assert C.expand_range("10.0.0.0-10.0.0.255") == ["10.0.0.0/24"]
    assert C.expand_range("10.0.0.1-50") == C.expand_range("10.0.0.1-10.0.0.50")
    assert C.expand_range("2001:db8::1-2001:db8::3") == ["2001:db8::1", "2001:db8::2/127"]
    for bad in ("10.0.0.50-10.0.0.1", "10.0.0.1-2001:db8::1", "10.0.0.1-x", "a-b"):
        with pytest.raises(ValueError):
            C.expand_range(bad)


def test_norm_list_per_entry_and_duplicates():
    clean, errs = C.norm_list("1.1.1.1, 1.1.1.1/32\nbad 10.0.0.0/8 10.0.0.1-3 300.1.1.1", "ip")
    assert clean == ["1.1.1.1", "10.0.0.0/8", "10.0.0.1", "10.0.0.2/31"]
    assert errs == ["'bad' is not a valid IP address, CIDR range or IP range (e.g. 203.0.113.7, 10.0.0.0/8, 10.0.0.1-10.0.0.50)",
                    "'300.1.1.1' is not a valid IP address, CIDR range or IP range (e.g. 203.0.113.7, 10.0.0.0/8, 10.0.0.1-10.0.0.50)"]
    e = C.norm_entries("1.1.1.1 1.1.1.1 bad 10.0.0.1-3", "ip")
    assert [(x["entry"], x["values"], bool(x["error"]), x["duplicate"]) for x in e] == [
        ("1.1.1.1", ["1.1.1.1"], False, False), ("1.1.1.1", [], False, True),
        ("bad", [], True, False), ("10.0.0.1-3", ["10.0.0.1", "10.0.0.2/31"], False, False)]
    assert C.norm_list("in, United, XX", "country") == (["IN"], ["'United' is not an ISO country code (e.g. IN, US, RU)",
                                                                 "'XX' is not an ISO country code (e.g. IN, US, RU)"])
    assert C.norm_list("Example.COM *.corp.io bad_host", "domain") == (["example.com", "*.corp.io"],
                                                                         ["'bad_host' is not a domain name (e.g. example.com or *.example.com)"])
    assert C.norm_list(["A" * 64, "zz"], "sha256")[0] == ["a" * 64]
    assert C.norm_list(["/admin", "admin"], "path") == (["/admin"], ["'admin': paths must start with /"])


def test_large_lists_are_linear_and_capped():
    big = [f"10.{i >> 8}.{i & 255}.0/24" for i in range(10_000)] + ["10.0.0.0/8"]
    t = time.time()
    clean, errs = C.norm_list(big, "ip")
    ov = C.overlaps(clean)
    assert time.time() - t < 3 and not errs and len(clean) == 10_001
    assert len(ov) == 10_000 and ov[0] == ("10.0.0.0/24", "10.0.0.0/8")
    assert C.overlaps(["10.0.0.0/8", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "192.168.1.1", "2001:db8::/32", "2001:db8::1"]) == [
        ("10.1.0.0/16", "10.0.0.0/8"), ("10.1.2.0/24", "10.1.0.0/16"), ("2001:db8::1", "2001:db8::/32")]
    assert C.collapse(["10.0.0.0/8", "10.1.0.0/16", "192.168.0.0/24", "192.168.1.0/24"]) == ["10.0.0.0/8", "192.168.0.0/23"]
    too_many = [f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}" for i in range(C.MAX_LIST_ENTRIES + 1)]
    clean, errs = C.norm_list(too_many, "ip")
    assert errs == [f"the list has {C.MAX_LIST_ENTRIES + 1} entries — the maximum is {C.MAX_LIST_ENTRIES}"]


def test_clean_config_accepts_ranges_and_caps_the_error_list():
    from fastapi import HTTPException
    from api.v1.waf_api import clean_config
    cfg = clean_config("ip_acl", {"allow": "10.0.0.1-10.0.0.3 # office", "deny": ["203.0.113.0/24", "203.0.113.7"]})
    assert cfg == {"allow": ["10.0.0.1", "10.0.0.2/31"], "deny": ["203.0.113.0/24", "203.0.113.7"]}
    with pytest.raises(HTTPException) as ei:
        clean_config("ip_acl", {"deny": [f"bad{i}" for i in range(60)]})
    assert "… and 20 more invalid entries" in ei.value.detail and ei.value.detail.count("deny list:") == 41
    with pytest.raises(HTTPException) as ei:
        clean_config("ip_acl", {"allow": ["10.0.0.1"], "deny": ["10.0.0.1/32"]})
    assert "in both allow and deny lists: 10.0.0.1" in ei.value.detail


# ── gateway render with big lists ───────────────────────────────────────────
POOL = {"id": 1, "name": "default", "servers": [{"host": "127.0.0.1", "port": 8099, "scheme": "http"}]}


def _site(allow, deny, countries):
    return {"id": 5, "name": "h", "hostname": "h.bank.in", "mode": "enforce", "tls": False, "pools": [POOL], "routes": [],
            "default_pool_id": 1, "cert": None, "redirects": [], "acme": {},
            "rules": [{"kind": "ip_acl", "name": "acl", "action": "block", "enabled": True, "config": {"allow": allow, "deny": deny}},
                      {"kind": "geo_block", "name": "geo", "action": "block", "enabled": True, "config": {"countries": countries}}]}


def _big_bundle():
    deny = [f"10.{i >> 8}.{i & 255}.0/24" for i in range(8000)] + [f"2001:db8:{i:x}::/48" for i in range(2000)]
    allow = [f"192.168.{i >> 8}.{i & 255}" for i in range(3000)]
    return G.render({"sites": [_site(allow, deny, sorted(C.ISO_COUNTRIES))],
                     "blocklist": [f"203.0.{i >> 8}.{i & 255}" for i in range(5000)], "settings": {"node_local": True}})


def test_render_big_lists_use_a_file_for_the_modsec_allow_list():
    t = time.time()
    out = _big_bundle()
    assert time.time() - t < 5
    http, ms = out["files"]["http.conf"], out["files"]["modsec/site-5.conf"]
    assert http.count(" 1;") > 18_000 and "    10.31.63.0/24 1;" in http and "    ZW 1;" in http
    assert "@ipMatchFromFile /etc/nginx/sentinel/modsec/site-5-allow.txt" in ms and "@ipMatch " not in ms
    assert out["files"]["modsec/site-5-allow.txt"].splitlines()[:2] == ["192.168.0.0", "192.168.0.1"]
    small = G.render({"sites": [_site(["192.168.1.1", "10.0.0.0/8"], ["1.2.3.4"], ["KP"])], "blocklist": [], "settings": {"node_local": True}})
    assert '@ipMatch 192.168.1.1,10.0.0.0/8"' in small["files"]["modsec/site-5.conf"] and "modsec/site-5-allow.txt" not in small["files"]


@needs_nginx
def test_real_nginx_accepts_thousands_of_list_entries():
    rc, text = nginx_test(_big_bundle()["files"])
    assert rc == 0, text


# ── API (PostgreSQL) ────────────────────────────────────────────────────────
@IT
def test_block_ranges_per_entry_results_expiry_and_bulk_software():
    import httpx
    from sqlalchemy import delete, select
    from auth.jwt_auth import create_access_token
    from db.db import create_db_and_tables, get_async_session
    from main import app
    from models.audit_log_model import AuditLogs
    from models.response_model import BlockedIps, SoftwareBlocks

    tag = uuid.uuid4().hex[:6]
    me = f"it-{tag}@bank.in"
    H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': me, 'role': 'admin'})}"}
    mine = ["198.51.100.65", "198.51.100.66/31", "198.51.100.68/30", "198.51.100.72/29", "198.51.100.80",
            "203.0.113.0/24", "203.0.113.200"]
    sw_names = [f"it-{tag}-remote.exe", f"it-{tag}-tool", f"it-{tag}-miner"]

    async def cleanup():
        async with get_async_session() as db:
            await db.execute(delete(BlockedIps).where(BlockedIps.ip.in_(mine)))
            await db.execute(delete(SoftwareBlocks).where(SoftwareBlocks.name.in_(sw_names)))
            await db.execute(delete(SoftwareBlocks).where(SoftwareBlocks.sha256 == "ab" * 32))
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == me))
            await db.commit()

    async def go():
        await create_db_and_tables()
        await cleanup()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test", timeout=60) as c:
            # a range + a CIDR + an invalid entry: refused as a whole …
            body = {"ips": ["198.51.100.65-198.51.100.80", "203.0.113.0/24", "nope"], "reason": "it", "deny_on_sites": False,
                    "scope": "none", "expires_hours": 2}
            r = await c.post("/api/v1/response/block", json=body, headers=H)
            assert r.status_code == 400 and "'nope' is not a valid IP address" in r.json()["detail"]
            # … unless skip_invalid: valid ones blocked, per-entry results
            r = await c.post("/api/v1/response/block", json={**body, "skip_invalid": True}, headers=H)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["ips"] == mine[:6] and d["invalid"] == 1 and d["expires_at"]
            assert [(x["entry"], x["ok"], len(x["ips"])) for x in d["results"]] == [
                ("198.51.100.65-198.51.100.80", True, 5), ("203.0.113.0/24", True, 1), ("nope", False, 0)]
            assert "6 addresses blocked (1 invalid entry skipped)" in r.json()["message"] and "expires in 2 h" in r.json()["message"]
            lst = {x["ip"]: x for x in (await c.get("/api/v1/response/blocklist", headers=H)).json()["data"]}
            assert lst["203.0.113.0/24"]["expires_at"] == d["expires_at"] and lst["198.51.100.80"]["reason"] == "it"
            # nothing valid at all → 400 with the reasons
            r = await c.post("/api/v1/response/block", json={"ips": ["x", "y"], "skip_invalid": True}, headers=H)
            assert r.status_code == 400 and "none of the entries is a valid address" in r.json()["detail"]
            # re-block without expiry keeps the expiry; the sweep releases rows whose expiry has passed
            r = await c.post("/api/v1/response/block", json={"ips": ["203.0.113.200"], "scope": "none", "deny_on_sites": False}, headers=H)
            assert r.status_code == 200 and r.json()["data"]["expires_at"] is None
            async with get_async_session() as db:
                row = (await db.execute(select(BlockedIps).where(BlockedIps.ip == "203.0.113.0/24"))).scalars().one()
                row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
                await db.commit()
            assert await C.expire_sweep() == 1
            lst = {x["ip"]: x for x in (await c.get("/api/v1/response/blocklist", headers=H)).json()["data"]}
            assert "203.0.113.0/24" not in lst and "203.0.113.200" in lst and "198.51.100.80" in lst
            async with get_async_session() as db:
                row = (await db.execute(select(BlockedIps).where(BlockedIps.ip == "203.0.113.0/24"))).scalars().one()
                assert row.active is False and row.released_by == "expiry"

            # bulk software: names, a path, a sha256, the agent, a critical program, a duplicate, junk
            entries = "\n".join([sw_names[0], f"C:\\Tools\\{sw_names[1]}.exe", "AB" * 32, "sentinel-agent.exe", "svchost.exe",
                                 sw_names[0], "# comment", f"/opt/{sw_names[2]}", "bad|name"])
            r = await c.post("/api/v1/response/software-blocks/bulk", json={"entries": [entries], "block_run": True, "reason": "it",
                                                                            "expires_hours": 24, "net_direction": "outbound"}, headers=H)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            res = {}
            for x in d["results"]:
                res.setdefault(x["entry"], x)            # first occurrence (the duplicate comes later)
            assert d["created"] == 4 and len(d["ids"]) == 4 and d["expires_at"]
            assert res[sw_names[0]]["ok"] and res[sw_names[0]]["name"] == sw_names[0]
            assert res[f"C:\\Tools\\{sw_names[1]}.exe"]["ok"] and res[f"C:\\Tools\\{sw_names[1]}.exe"]["path"] == f"C:\\Tools\\{sw_names[1]}.exe"
            assert res["AB" * 32]["ok"] and res["AB" * 32]["sha256"] == "ab" * 32
            assert res[f"/opt/{sw_names[2]}"]["ok"] and res[f"/opt/{sw_names[2]}"]["name"] == sw_names[2]
            assert not res["sentinel-agent.exe"]["ok"] and "RADIS-Agent" in res["sentinel-agent.exe"]["error"]
            assert not res["svchost.exe"]["ok"] and "system-critical" in res["svchost.exe"]["error"]
            assert res["bad|name"]["error"] and not res["bad|name"]["ok"]
            # the duplicate inside the request is reported once as such (second occurrence)
            dups = [x for x in d["results"] if x["entry"] == sw_names[0]]
            assert [x["ok"] for x in dups] == [True, False] and dups[1]["duplicate"]
            assert "4 programs blocked (4 entries skipped)" in r.json()["message"]
            # running it again: everything already blocked → duplicates, nothing created
            r = await c.post("/api/v1/response/software-blocks/bulk", json={"entries": [sw_names[0], "ab" * 32], "block_run": True}, headers=H)
            assert r.status_code == 200 and r.json()["data"]["created"] == 0
            assert all(x["duplicate"] and "already blocked by rule #" in x["error"] for x in r.json()["data"]["results"])
            # strict mode refuses the request when an entry is bad; nothing is created
            r = await c.post("/api/v1/response/software-blocks/bulk", json={"entries": ["bad|name"], "block_run": True, "skip_invalid": False}, headers=H)
            assert r.status_code == 400
            # view-only users cannot
            v = {"Authorization": f"Bearer {create_access_token({'id': 2, 'email': 'v-' + me, 'role': 'view_only'})}"}
            r = await c.post("/api/v1/response/software-blocks/bulk", json={"entries": ["x.exe"], "block_run": True}, headers=v)
            assert r.status_code == 403
            # one audit row for the bulk request
            async with get_async_session() as db:
                rows = (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == me,
                                                                 AuditLogs.action == "response.software.block"))).scalars().all()
                assert len(rows) == 1 and rows[0].detail["bulk"] and rows[0].detail["count"] == 4
                sw = (await db.execute(select(SoftwareBlocks).where(SoftwareBlocks.name == sw_names[0]))).scalars().one()
                assert sw.block_run and sw.match_name and sw.net_direction == "outbound" and sw.expires_at and sw.reason == "it"
        await cleanup()

    asyncio.run(go())
