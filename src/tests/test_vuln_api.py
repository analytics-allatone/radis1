"""v9.3 vulnerabilities end to end against PostgreSQL (WAF_IT_DB=1):

  * inventories arrive as the agent encodes them (one event, or several parts) through db.push_data_to_db
  * a matching pass with every source faked by httpx.MockTransport: OSV (AlmaLinux), vendor advisories,
    MSRC (Windows build), NVD (Chrome), KEV, EPSS -> findings with severity / KEV / EPSS
  * incremental: an unchanged inventory is not re-queried; OSV offline -> "unreachable since", findings kept;
    the vulnerable package removed -> fixed
  * the API: overview / hosts / CVEs / CVE drill-down / host drill-down / missing patches, filtered by site,
    group, severity, KEV, OS, product; accept risk (analyst; view_only 403; past date 422) and reopen, expiry;
    site editing (admin, audited); scan over a faked MQTT request; settings (NVD key encrypted, never returned
    or audited); CSV and PDF; the scheduled report type
  * VULN-KEV-PRESENT / VULN-CRITICAL-NEW fire once

    cd src && set -a && . ../../vuln.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_vuln_api.py -q
"""
import asyncio
import importlib.util
import os
import sys
import time
from datetime import date, datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

from tests import vuln_fixtures as FX          # noqa: E402

ALMA, WIN, OL = "it-vuln-alma", "it-vuln-win", "it-vuln-ol"
AGENT_COLLECTOR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "agent", "collectors", "vuln_inventory.py")


def agent_mod():
    spec = importlib.util.spec_from_file_location("agent_vuln_inventory_it", AGENT_COLLECTOR)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _token(role="super_admin"):
    import jwt
    from core.settings import settings
    return jwt.encode({"sub": "t", "email": f"vuln-{role}@example.com", "role": role, "type": "access", "exp": int(time.time()) + 600},
                      settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def alma_inventory(openssl=True):
    items = [{"name": "bash", "epoch": "0", "version": "5.1.8", "release": "6.el9_1", "arch": "x86_64", "vendor": "AlmaLinux"}]
    advs = []
    if openssl:
        items += [{"name": "openssl-libs", "epoch": "1", "version": "3.0.7", "release": "24.el9", "arch": "x86_64", "vendor": "AlmaLinux", "source": "openssl"},
                  {"name": "openssl", "epoch": "1", "version": "3.0.7", "release": "24.el9", "arch": "x86_64", "vendor": "AlmaLinux"}]
        advs = [{"cve": "CVE-2023-5678", "severity": "moderate", "name": "openssl-libs", "fixed": "1:3.0.7-25.el9_3", "arch": "x86_64"}]
    return {"os": {"family": "linux", "id": "almalinux", "version_id": "9.3", "name": "AlmaLinux 9.3 (Shamrock Pampas Cat)", "kernel": "5.14.0-362.el9.x86_64"},
            "pkg_format": "rpm", "items": items, "advisories": advs, "errors": {}, "item_count": len(items)}


def win_inventory():
    items = [{"name": "Google Chrome", "version": "127.0.6533.120", "arch": "x64", "vendor": "Google LLC"},
             {"name": "7-Zip 23.01 (x64)", "version": "23.01", "arch": "x64", "vendor": "Igor Pavlov"},
             {"name": "Contoso Payroll", "version": "4.2", "arch": "x86"}]
    return {"os": {"family": "windows", "name": "Windows 11 Pro", "display_version": "23H2", "build": "22631", "ubr": 4317, "generation": "11",
                   "arch": "x64", "installation_type": "Client", "edition": "Professional"},
            "pkg_format": "windows", "items": items, "advisories": [], "errors": {}, "item_count": len(items)}


def ol_inventory():
    return {"os": {"family": "linux", "id": "ol", "version_id": "8.9", "name": "Oracle Linux Server 8.9"}, "pkg_format": "rpm",
            "items": [{"name": "glibc", "epoch": "0", "version": "2.28", "release": "236.0.1.el8", "arch": "x86_64", "vendor": "Oracle America"}],
            "advisories": [{"cve": "CVE-2023-4911", "severity": "important", "name": "glibc", "fixed": "2.28-236.0.1.el8_9.7", "arch": "x86_64"}],
            "errors": {}, "item_count": 1}


async def push(agent, inv, part_bytes=None):
    from db.db import push_data_to_db
    mod = agent_mod()
    inv = dict(inv)
    inv["items_hash"] = mod.items_hash(inv["items"], inv.get("advisories"))
    inv["scanned_at"] = datetime.now(timezone.utc).isoformat()
    parts = mod.encode(inv, part_bytes) if part_bytes else mod.encode(inv)
    for p in parts:
        await push_data_to_db({"meta_data": {"agent_name": agent, "main_ip": "10.0.0.9"},
                               "event_data": [{"category": "vuln_inventory", "action": "vuln_inventory", "timestamp": inv["scanned_at"], "inventory": p}]})
    return len(parts)


def sources():
    from vuln import msrc as MSRC
    month = MSRC.month_ids(date.today(), 1)[0]
    return FX.FakeSources(osv_map={("AlmaLinux:9", "openssl"): ["ALSA-2023:6798", "ALSA-2022:0001"]},
                          records={"ALSA-2023:6798": FX.ALSA, "ALSA-2022:0001": FX.ALSA_OLD},
                          nvd_products={"google:chrome": [FX.CHROME_CVE, FX.CHROME_ALL_VERSIONS], "7-zip:7-zip": [FX.SEVENZIP_EXACT]},
                          nvd_cves={"CVE-2023-5678": {"id": "CVE-2023-5678", "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "openssl DoS"}],
                                                      "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 5.3, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", "version": "3.1"}}]}},
                                    "CVE-2023-4911": {"id": "CVE-2023-4911", "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "Looney Tunables"}],
                                                      "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.8, "vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "version": "3.1"}}]}},
                                    "CVE-2024-7971": FX.CHROME_CVE},
                          msrc_month=month, msrc_doc_=FX.msrc_doc(),
                          kev=FX.kev_doc(("CVE-2024-7971", "CVE-2026-20001", "CVE-2023-4911")))


async def _reset():
    from db.db import get_async_session
    from sqlalchemy import delete, select, update
    from models.agent_model import Agents, AgentGroups
    from models.compliance_model import Assets, PatchInventory, PatchItems
    from models.vuln_model import VulnFindings, VulnInventory, VulnSourceCache, VulnCveCache, VulnSettings
    from models.security_alert_model import SecurityAlerts
    from models.audit_log_model import AuditLogs
    async with get_async_session() as db:
        names = (ALMA, WIN, OL)
        for m in (VulnFindings, VulnInventory, PatchItems, PatchInventory):
            await db.execute(delete(m).where(m.agent_name.in_(names)))
        await db.execute(delete(VulnSourceCache))
        await db.execute(delete(VulnCveCache))
        await db.execute(delete(VulnSettings))
        await db.execute(delete(Assets).where(Assets.asset_key.in_(names)))
        await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id.like("VULN-%")))
        await db.execute(delete(AuditLogs).where(AuditLogs.action.like("vuln.%")))
        g = (await db.execute(select(AgentGroups).where(AgentGroups.group_name == "it-vuln-branch"))).scalars().first()
        if not g:
            g = AgentGroups(group_name="it-vuln-branch")
            db.add(g)
            await db.flush()
        for name, host, os_ in ((ALMA, "alma-db01", "Linux"), (WIN, "WS-FIN-07", "Windows"), (OL, "ol-app02", "Linux")):
            a = (await db.execute(select(Agents).where(Agents.agent_name == name))).scalars().first()
            if not a:
                db.add(Agents(agent_name=name, host_name=host, mac_address=f"00:11:22:33:55:{len(name):02x}", os=os_, status="active",
                              is_active=True, agent_version="9.3.0"))
        await db.flush()
        await db.execute(update(Agents).where(Agents.agent_name.in_((ALMA, WIN))).values(group_id=g.id, deactivated_at=None))
        await db.execute(update(Agents).where(Agents.agent_name == OL).values(group_id=None, deactivated_at=None))
        db.add(Assets(asset_key=ALMA, display_name="alma-db01", asset_class="server", agent_name=ALMA, location="Mumbai DC", managed=True))
        db.add(Assets(asset_key=WIN, display_name="WS-FIN-07", asset_class="workstation", agent_name=WIN, location="Pune branch", managed=True))
        # patch inventory: pending KB on Windows, pending security openssl-libs on Alma
        now = datetime.now(timezone.utc)
        for name, fam in ((WIN, "windows"), (ALMA, "linux")):
            db.add(PatchInventory(agent_name=name, os_family=fam, scanned_at=now, received_at=now, pending_total=1, pending_security=1))
        db.add(PatchItems(agent_name=WIN, kind="pending", item_id="KB5070001", title="2026-11 Cumulative Update for Windows 11 Version 23H2 (KB5070001)",
                          severity="security", date=now - timedelta(days=9), first_seen=now - timedelta(days=9), source="wu",
                          extra={"msrc_severity": "important"}))
        db.add(PatchItems(agent_name=ALMA, kind="pending", item_id="openssl-libs", title="openssl-libs.x86_64 1:3.0.7-25.el9_3 (baseos)",
                          severity="security", date=None, first_seen=now - timedelta(days=3), source="dnf",
                          extra={"advisory": "ALSA-2023:6798", "advisory_severity": "moderate"}))
        await db.commit()
    return g.id


def test_vulnerabilities_end_to_end(monkeypatch):
    from vuln import service as S
    from main import app

    async def body():
        from db.db import get_async_session
        from sqlalchemy import select, func
        from models.vuln_model import VulnFindings, VulnInventory, VulnSettings, VulnCveCache
        from models.security_alert_model import SecurityAlerts
        from models.audit_log_model import AuditLogs
        gid = await _reset()
        fake = sources()
        monkeypatch.setattr(S, "CLIENT_FACTORY", fake.client)

        # ── ingest: Alma in 3 parts, Windows and Oracle Linux in one
        assert await push(ALMA, alma_inventory(), part_bytes=300) > 1
        assert await push(WIN, win_inventory()) == 1
        await push(OL, ol_inventory())
        async with get_async_session() as db:
            inv = await db.get(VulnInventory, ALMA)
            assert inv.item_count == 3 and len(inv.items) == 3 and inv.advisories[0]["cve"] == "CVE-2023-5678"
            assert inv.os_id == "almalinux" and inv.changed_at is not None and inv.matched_at is None
            left = (await db.execute(select(func.count()).select_from(S.VulnSourceCache).where(S.VulnSourceCache.key.like("invpart:%")))).scalar()
            assert left == 0
            w = await db.get(VulnInventory, WIN)
            assert w.os_build == "22631.4317" and w.os_family == "windows"

        # ── first pass: every host matched
        out = await S.pass_once()
        assert not out["errors"], out
        assert {m["agent"] for m in out["matched"]} == {ALMA, WIN, OL} and all(m["complete"] for m in out["matched"])
        async with get_async_session() as db:
            rows = (await db.execute(select(VulnFindings).where(VulnFindings.agent_name.in_((ALMA, WIN, OL))))).scalars().all()
            f = {(r.agent_name, r.cve): r for r in rows}
            assert set(f) == {(ALMA, "CVE-2023-0286"), (ALMA, "CVE-2023-0215"), (ALMA, "CVE-2023-5678"),
                              (WIN, "CVE-2026-20001"), (WIN, "CVE-2024-7971"), (OL, "CVE-2023-4911")}, sorted(f)
            assert f[(ALMA, "CVE-2023-0286")].fixed_version == "1:3.0.7-25.el9_3" and f[(ALMA, "CVE-2023-0286")].source == "osv"
            assert f[(ALMA, "CVE-2023-0286")].product == "openssl" and f[(ALMA, "CVE-2023-0286")].cvss == 7.4
            assert f[(ALMA, "CVE-2023-0286")].severity == "high"
            v = f[(ALMA, "CVE-2023-5678")]
            assert v.source == "vendor" and v.cvss == 5.3 and v.severity == "medium"           # CVSS from NVD cveId enrichment
            m = f[(WIN, "CVE-2026-20001")]
            assert (m.source, m.fix_ref, m.fixed_version, m.kev, m.severity) == ("msrc", "KB5070001", "10.0.22631.6200", True, "high")
            c = f[(WIN, "CVE-2024-7971")]
            assert (c.source, c.product, c.installed_version, c.fixed_version, c.kev, c.confidence) == ("nvd", "Google Chrome", "127.0.6533.120", "128.0.6613.84", True, "high")
            assert c.epss is not None and c.epss_percentile is not None
            o = f[(OL, "CVE-2023-4911")]
            assert o.source == "vendor" and o.kev and o.severity == "high"                       # Oracle Linux via ELSA, no OSV
            ol = await db.get(VulnInventory, OL)
            assert "Oracle Linux has no OSV ecosystem" in ol.match_summary["sources"]["osv"]["skipped"]
            w = await db.get(VulnInventory, WIN)
            assert w.match_summary["sources"]["nvd"]["unmapped"] == 1 and w.match_summary["sources"]["nvd"]["mapped"] == 2
            st = (await db.get(VulnSettings, 1)).status
            assert all(st[k]["last_ok"] for k in ("osv", "nvd", "msrc", "kev", "epss")) and st["kev"]["catalog_version"] == "2026.11.04"
            assert (await db.get(VulnCveCache, "CVE-2024-7971")).kev_due == date(2026, 10, 22)

        # ── incremental: nothing changed -> no OSV / NVD product calls
        n_before = len(fake.calls)
        out = await S.pass_once()
        assert out["matched"] == []
        assert not [c for c in fake.calls[n_before:] if c[1] == "api.osv.dev" or "virtualMatchString" in c[2]]

        # ── rules fire once
        from detections.engine import load_rules, raise_alert
        from detections.vuln_checks import check_vuln
        for _ in range(2):
            async with get_async_session() as db:
                rules = await load_rules(db, force=True)
                await check_vuln(db, rules, raise_alert)
                await db.commit()
        async with get_async_session() as db:
            al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id.like("VULN-%")))).scalars().all()
            kinds = sorted((a.rule_id, a.agent_name) for a in al)
            assert kinds == [("VULN-KEV-PRESENT", OL), ("VULN-KEV-PRESENT", WIN)], kinds          # no critical yet (7.8 / 8.8)
            kev_win = next(a for a in al if a.agent_name == WIN)
            assert kev_win.event_count == 2 and "CVE-2024-7971" in kev_win.detail and "CISA due date" in kev_win.detail

        # ── HTTP API
        h = {"Authorization": f"Bearer {_token()}"}
        hv = {"Authorization": f"Bearer {_token('view_only')}"}
        ha = {"Authorization": f"Bearer {_token('analyst')}"}
        cl = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await cl.get("/vuln/options", headers=h)
            d = r.json()["data"]
            assert {"Mumbai DC", "Pune branch"} <= set(d["sites"]) and any(g["label"] == "it-vuln-branch" for g in d["groups"])
            assert {"windows", "linux", "almalinux", "ol"} <= set(d["os"])
            r = await cl.get("/vuln/overview", headers=h)
            d = r.json()["data"]
            mine = lambda rows: [x for x in rows if x["agent_name"] in (ALMA, WIN, OL)]   # noqa: E731
            assert {x["agent_name"] for x in mine(d["top_hosts"])} == {ALMA, WIN, OL}
            site = {x["label"]: x for x in d["by_site"]}
            assert site["Mumbai DC"]["high"] >= 2 and site["Pune branch"]["kev"] == 2
            assert len(d["trend"]) == 30 and d["trend"][-1]["high"] >= 4
            assert {s["id"] for s in d["sources"]["sources"]} == {"osv", "nvd", "msrc", "kev", "epss"} and d["sources"]["unreachable"] == []
            # filters: site, group, severity, KEV, OS, product
            r = await cl.get("/vuln/hosts", params={"site": "Mumbai DC"}, headers=h)
            assert [x["agent_name"] for x in r.json()["data"]["hosts"]] == [ALMA]
            r = await cl.get("/vuln/hosts", params={"group": str(gid)}, headers=h)
            assert {x["agent_name"] for x in r.json()["data"]["hosts"]} == {ALMA, WIN}
            r = await cl.get("/vuln/hosts", params={"group": "none", "os": "ol"}, headers=h)
            assert [x["agent_name"] for x in r.json()["data"]["hosts"]] == [OL]
            r = await cl.get("/vuln/cves", params={"kev": "true", "group": str(gid)}, headers=h)
            assert {c["cve"] for c in r.json()["data"]["items"]} == {"CVE-2024-7971", "CVE-2026-20001"}
            r = await cl.get("/vuln/cves", params={"product": "openssl", "severity": "high"}, headers=h)
            items = r.json()["data"]["items"]
            assert {c["cve"] for c in items} == {"CVE-2023-0286", "CVE-2023-0215"} and items[0]["fixed_versions"] == ["1:3.0.7-25.el9_3"]
            r = await cl.get("/vuln/cves", params={"os": "windows", "sort": "epss"}, headers=h)
            assert r.json()["data"]["items"][0]["epss"] is not None
            r = await cl.get("/vuln/cves/CVE-2024-7971", headers=h)
            d = r.json()["data"]
            assert d["kev"] and d["cvss"] == 8.8 and d["affected"][0]["host"] == "WS-FIN-07" and d["affected"][0]["site"] == "Pune branch"
            assert (await cl.get("/vuln/cves/CVE-1999-0001", headers=h)).status_code == 404
            r = await cl.get(f"/vuln/hosts/{WIN}", params={"software": "true"}, headers=h)
            d = r.json()["data"]
            assert d["inventory"]["os_build"] == "22631.4317" and d["counts"]["kev"] == 2
            sw = {s["name"]: s for s in d["software"]}
            assert sw["Google Chrome"]["cpe"] == "cpe:2.3:a:google:chrome" and sw["Contoso Payroll"]["cpe"] is None
            assert (await cl.get("/vuln/hosts/nope", headers=h)).status_code == 404
            # missing patches with the CVEs each one fixes
            r = await cl.get("/vuln/patches", headers=h)
            p = {x["id"]: x for x in r.json()["data"]["items"]}
            assert p["KB5070001"]["cves"] == ["CVE-2026-20001"] and p["KB5070001"]["kev_cves"] == ["CVE-2026-20001"] and p["KB5070001"]["severity"] == "high"
            assert p["openssl-libs"]["cves"] == ["CVE-2023-5678"] and p["openssl-libs"]["advisory"] == "ALSA-2023:6798"
            r = await cl.get("/vuln/patches", params={"kev": "true"}, headers=h)
            assert [x["id"] for x in r.json()["data"]["items"]] == ["KB5070001"]

            # accept risk: view_only 403, past 422, analyst ok; open counts drop; reopen
            fid = f[(ALMA, "CVE-2023-0215")].id
            until = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
            r = await cl.post("/vuln/findings/accept", json={"ids": [fid], "reason": "compensating control: no TLS on this host", "until": until}, headers=hv)
            assert r.status_code == 403
            r = await cl.post("/vuln/findings/accept", json={"ids": [fid], "reason": "compensating control", "until": "2020-01-01T00:00:00Z"}, headers=ha)
            assert r.status_code == 422
            r = await cl.post("/vuln/findings/accept", json={"ids": [fid], "reason": "x"}, headers=ha)
            assert r.status_code == 422
            r = await cl.post("/vuln/findings/accept", json={"ids": [fid], "reason": "compensating control: no TLS on this host", "until": until}, headers=ha)
            assert r.status_code == 200 and r.json()["data"]["accepted"] == 1
            r = await cl.get("/vuln/hosts", params={"site": "Mumbai DC"}, headers=h)
            row = r.json()["data"]["hosts"][0]
            assert row["accepted"] == 1 and row["high"] == 1
            r = await cl.get("/vuln/cves", params={"state": "accepted"}, headers=h)
            assert [c["cve"] for c in r.json()["data"]["items"]] == ["CVE-2023-0215"]
            r = await cl.post("/vuln/findings/reopen", json={"ids": [fid]}, headers=ha)
            assert r.json()["data"]["reopened"] == 1
            # acceptance expiry
            r = await cl.post("/vuln/findings/accept", json={"ids": [fid], "reason": "short exception window", "until": until}, headers=ha)
            async with get_async_session() as db:
                row = await db.get(VulnFindings, fid)
                row.accepted_until = datetime.now(timezone.utc) - timedelta(minutes=1)
                await db.commit()
            out = await S.pass_once()
            assert [e["id"] for e in out["expired"]] == [fid]
            async with get_async_session() as db:
                assert (await db.get(VulnFindings, fid)).state == "open"
                acts = [a.action for a in (await db.execute(select(AuditLogs).where(AuditLogs.action.like("vuln.%")))).scalars().all()]
                assert acts.count("vuln.accept") == 2 and "vuln.reopen" in acts and "vuln.accept.expired" in acts

            # site editing: admin only, audited, validated
            r = await cl.put(f"/vuln/hosts/{OL}/site", json={"site": "Mumbai DC"}, headers=ha)
            assert r.status_code == 403
            r = await cl.put(f"/vuln/hosts/{OL}/site", json={"site": "none"}, headers=h)
            assert r.status_code == 422
            r = await cl.put(f"/vuln/hosts/{OL}/site", json={"site": "Mumbai DC"}, headers=h)
            assert r.status_code == 200
            r = await cl.get("/vuln/hosts", params={"site": "Mumbai DC"}, headers=h)
            assert {x["agent_name"] for x in r.json()["data"]["hosts"]} == {ALMA, OL}

            # scan over MQTT (faked): ok, offline 504, old agent 409
            import utils.mqtt_utils as MQ
            calls = []

            async def fake_request(agent_name, command, args=None, timeout=None):
                calls.append((agent_name, command, timeout))
                if agent_name == OL:
                    return None
                if agent_name == ALMA:
                    return {"result": None}
                return {"result": {"success": True, "item_count": 3, "advisories": 0, "errors": {}}}
            monkeypatch.setattr(MQ, "mqtt_request", fake_request)
            assert (await cl.post(f"/vuln/hosts/{WIN}/scan", headers=hv)).status_code == 403
            r = await cl.post(f"/vuln/hosts/{WIN}/scan", headers=ha)
            assert r.status_code == 200 and calls[-1] == (WIN, "vuln_scan", 600.0)
            assert (await cl.post(f"/vuln/hosts/{OL}/scan", headers=ha)).status_code == 504
            assert (await cl.post(f"/vuln/hosts/{ALMA}/scan", headers=ha)).status_code == 409

            # settings: admin only, key encrypted and never returned / audited
            key = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
            body_ = {"nvd_api_key": key, "msrc_months": 3, "rematch_hours": 12, "sources": {"epss": False},
                     "custom_mappings": [{"pattern": "^Contoso Payroll", "vendor": "contoso", "product": "payroll"}]}
            assert (await cl.put("/vuln/settings", json=body_, headers=ha)).status_code == 403
            assert (await cl.put("/vuln/settings", json=dict(body_, custom_mappings=[{"pattern": "([", "vendor": "a", "product": "b"}]), headers=h)).status_code == 422
            assert (await cl.put("/vuln/settings", json=dict(body_, nvd_api_key="bad key!"), headers=h)).status_code == 422
            r = await cl.put("/vuln/settings", json=body_, headers=h)
            d = r.json()["data"]
            assert r.status_code == 200 and d["nvd_api_key"] is True and d["nvd_api_key_hint"] == "…e1f0" and key not in r.text
            assert d["sources"]["epss"] is False and d["msrc_months"] == 3
            r = await cl.get("/vuln/settings", headers=hv)
            assert key not in r.text and r.json()["data"]["nvd_api_key"] is True
            async with get_async_session() as db:
                s = await db.get(VulnSettings, 1)
                assert s.nvd_api_key_enc and key not in s.nvd_api_key_enc and S.nvd_key(s) == key and s.sync_requested_at is not None
                logs = (await db.execute(select(AuditLogs).where(AuditLogs.action == "vuln.settings"))).scalars().all()
                assert logs and all(key not in str(a.detail) for a in logs)
            # the re-match the settings change requested runs with the key as apiKey header
            fake.calls.clear()
            async with get_async_session() as db:
                await db.execute(S.text("DELETE FROM vuln_source_cache WHERE key LIKE 'nvd:%'"))
                await db.commit()
            await S.pass_once()
            nvd_req = [c for c in fake.calls if c[1] == "services.nvd.nist.gov"]
            assert nvd_req
            # removing the key
            r = await cl.put("/vuln/settings", json=dict(body_, nvd_api_key=""), headers=h)
            assert r.json()["data"]["nvd_api_key"] is False

            # exports
            for kind, head in (("hosts", "agent,host,site"), ("cves", "cve,severity,cvss"), ("findings", "agent,host,site"), ("patches", "os,kb_or_package")):
                r = await cl.get("/vuln/export.csv", params={"kind": kind, "group": str(gid)}, headers=h)
                assert r.status_code == 200 and r.text.startswith(head) and "attachment" in r.headers["content-disposition"]
            r = await cl.get("/vuln/report.pdf", params={"site": "Pune branch"}, headers=h)
            assert r.status_code == 200 and r.content[:4] == b"%PDF" and "pune-branch" in r.headers["content-disposition"]
            r = await cl.get("/vuln/report", params={"group": str(gid)}, headers=h)
            assert "group it-vuln-branch" in r.json()["data"]["scope"]
            r = await cl.post("/vuln/sources/sync", headers=hv)
            assert r.status_code == 403
            r = await cl.post("/vuln/sources/sync", headers=ha)
            assert r.status_code == 200
            r = await cl.get("/vuln/rules", headers=h)
            assert {x["rule_id"] for x in r.json()["data"]} == {"VULN-KEV-PRESENT", "VULN-CRITICAL-NEW"}
            r = await cl.get("/compliance/report-types", headers=h)
            assert any(t["id"] == "vulnerabilities" for t in r.json()["data"]["report_types"])
        finally:
            await cl.aclose()

        # scheduled report generator
        from compliance.scheduler import generate
        from types import SimpleNamespace as NS
        async with get_async_session() as db:
            pdf, fname, txt = await generate(db, NS(report_type="vulnerabilities", timezone="UTC", cadence="weekly", filters={"site": "Pune branch"}))
        assert pdf[:4] == b"%PDF" and fname.startswith("guardlynx-vulnerabilities-") and "site Pune branch" in txt and "KEV" in txt

        # ── offline OSV: findings kept, status says since when
        fake.offline.add("api.osv.dev")
        async with get_async_session() as db:
            await db.execute(S.text("DELETE FROM vuln_source_cache WHERE key LIKE 'osvq:%'"))
            await db.commit()
        out = await S.pass_once(force_agents=[ALMA])
        assert out["matched"][0]["complete"] is False
        async with get_async_session() as db:
            st = (await db.get(VulnSettings, 1)).status
            assert st["osv"]["unreachable_since"] and "unreachable" in st["osv"]["error"]
            still = (await db.execute(select(VulnFindings).where(VulnFindings.agent_name == ALMA, VulnFindings.source == "osv"))).scalars().all()
            assert still and all(r.state == "open" for r in still)
        cl = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await cl.get("/vuln/sources", headers=h)
            assert [x["id"] for x in r.json()["data"]["unreachable"]] == ["osv"]
        finally:
            await cl.aclose()

        # ── back online; openssl removed -> fixed
        fake.offline.clear()
        await push(ALMA, alma_inventory(openssl=False))
        out = await S.pass_once(force_agents=[ALMA])
        assert out["matched"][0]["complete"] is True and out["matched"][0]["fixed"] == 3
        async with get_async_session() as db:
            rows = (await db.execute(select(VulnFindings).where(VulnFindings.agent_name == ALMA))).scalars().all()
            assert rows and all(r.state == "fixed" and r.fixed_at for r in rows)
            st = (await db.get(VulnSettings, 1)).status
            assert st["osv"]["unreachable_since"] is None

        # ── a critical one appears: VULN-CRITICAL-NEW once
        async with get_async_session() as db:
            r = (await db.execute(select(VulnFindings).where(VulnFindings.agent_name == WIN, VulnFindings.cve == "CVE-2026-20001"))).scalars().first()
            r.cvss, r.severity = 9.8, "critical"
            await db.commit()
        for _ in range(2):
            async with get_async_session() as db:
                rules = await load_rules(db, force=True)
                await check_vuln(db, rules, raise_alert)
                await db.commit()
        async with get_async_session() as db:
            crit = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "VULN-CRITICAL-NEW"))).scalars().all()
            assert len(crit) == 1 and crit[0].agent_name == WIN and "CVE-2026-20001" in crit[0].detail

    asyncio.run(body())
