"""v9.18.0 - alert settings: levels (rule -> feature -> all), receivers and groups, templates, custom threshold rules,
delivery and its history.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_alerting9180.py -q
"""
import asyncio
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"
UTC = timezone.utc

from alerting import catalog as K  # noqa: E402
from alerting import service as S  # noqa: E402
from core.settings import settings  # noqa: E402


def _tok(role="super_admin"):
    import jwt
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "id": 1, "email": f"{role}@v9180.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 900}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


def test_every_rule_category_belongs_to_a_feature_tab():
    from detections.engine import DEFAULT_RULES
    cats = {r["category"] for r in DEFAULT_RULES}
    assert {c: K.feature_of(c) for c in cats if K.feature_of(c) == "other"} == {}, "a rule category without a feature tab"
    assert K.feature_of("weblogic") == "apm" and K.feature_of("resource") == "capacity" and K.feature_of("container") == "kubernetes"
    assert K.feature_of("waf") == "waf" and K.feature_of("capacity") == "capacity" and K.feature_of("something-new") == "other"
    # the five the request names each have a tab and, for custom rules, metrics with a real source
    for f in ("xdr", "waf", "apm", "dashboard", "capacity"):
        assert f in K.FEATURE_IDS and K.METRICS[f], f


def test_templates_placeholders_and_rendering():
    for t in K.BUILTIN_TEMPLATES:
        assert K.template_problem(t["subject"], t["body"]) is None, t["name"]
    assert {t["feature"] for t in K.BUILTIN_TEMPLATES} >= {"all", "xdr", "waf", "apm", "dashboard", "capacity"}
    assert K.template_problem("", "x") == "A template needs a subject and a text."
    assert K.template_problem("a {severity}", "b {hostname} {x.y}") == "Unknown placeholder: {hostname}, {x.y}. Use the ones listed."
    ctx = S.context("APM-ERROR-RATE", {"severity": 5, "name": "Error rate", "technique": ""}, "apm", "web-01", "apache on web-01", "5xx is {7 %} of 900")
    out = K.render("[{severity}] {rule_name} {agent} {feature} | {detail} | {technique} | {unknown}", ctx)
    assert out == "[CRITICAL] Error rate web-01 APM | 5xx is {7 %} of 900 | - | {unknown}"          # a brace in the detail breaks nothing


def _p(**kw):
    return NS(**{**{f: None for f in S.FIELDS}, **kw})


def test_levels_the_nearest_level_that_sets_a_field_decides():
    g = [{"kind": "group", "id": 1}]
    pols = {("global", ""): _p(recipients=g, min_severity=4, cooldown_minutes=30, template_id=1),
            ("feature", "waf"): _p(min_severity=2, recipients=[{"kind": "email", "value": "waf@x.test"}]),
            ("rule", "WAF-GATEWAY-DOWN"): _p(notify=False, template_id=9)}
    e = S.resolve(pols, "WAF-GATEWAY-DOWN", "waf")
    assert (e["notify"], e["min_severity"], e["template_id"], e["cooldown_minutes"]) == (False, 2, 9, 30)
    assert e["recipients"] == [{"kind": "email", "value": "waf@x.test"}]
    assert e["from"] == {"notify": "rule", "min_severity": "feature", "recipients": "feature", "sender_account_id": None, "template_id": "rule", "cooldown_minutes": "global"}
    e = S.resolve(pols, "APM-ERROR-RATE", "apm")                       # nothing at rule or feature: all features
    assert (e["notify"], e["min_severity"], e["recipients"], e["from"]["recipients"]) == (True, 4, g, "global")
    # an empty list at a level is "not set", not "nobody"
    assert S.resolve({("global", ""): _p(recipients=g), ("feature", "apm"): _p(recipients=[])}, "X", "apm")["recipients"] == g
    e = S.resolve({}, "X", "apm")
    assert e["notify"] is True and e["min_severity"] == settings.alert_notify_min_severity and e["recipients"] == [] and e["cooldown_minutes"] == 0


def test_custom_rule_checks():
    ok = {"name": "CPU high", "feature": "capacity", "metric": "cpu_percent", "op": ">=", "threshold": 90, "for_minutes": 5, "severity": 4, "scope": {"kind": "all"}}
    assert S.rule_problem(ok) is None
    assert S.rule_problem({**ok, "name": " "}) == "Give the rule a name."
    assert S.rule_problem({**ok, "metric": "site_rpm"}) == "Choose a metric of this feature."         # a WAF metric on the capacity tab
    assert S.rule_problem({**ok, "op": "=="}) and S.rule_problem({**ok, "threshold": "high"}) == "The threshold is a number."
    assert S.rule_problem({**ok, "for_minutes": 0}) and S.rule_problem({**ok, "severity": 6}) and S.rule_problem({**ok, "scope": {"kind": "agents", "names": []}})
    assert K.OPS[">="](90, 90) and not K.OPS[">"](90, 90) and K.OPS["<"](1, 2)
    r = NS(id=7, feature="capacity", metric="cpu_percent", op=">=", threshold=90.0, for_minutes=5)
    assert S.describe(r) == "CPU >= 90 % over 5 min" and S.custom_id(r) == "CUSTOM-7"


@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_alert_settings_end_to_end(monkeypatch):
    import httpx
    import channel_providers as providers
    sent = []

    async def gmail(creds, to, subject, body):
        if to == "bounce@v9180.test":
            raise RuntimeError("550 mailbox unavailable")
        sent.append(("gmail", creds["email"], to, subject, body))

    async def slack(url, text):
        sent.append(("slack", None, url, text, ""))
    monkeypatch.setitem(providers.SEND, "gmail", gmail)
    monkeypatch.setattr(providers, "send_slack_webhook", slack)
    monkeypatch.delenv("GMAIL_USER", raising=False)
    monkeypatch.delenv("GMAIL_APP_PASSWORD", raising=False)
    monkeypatch.setattr(settings, "public_base_url", "http://radis.test:8000")

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from api.v1.channel_account_api import _fernet
        from detections import engine
        from models.alerting_model import AlertDeliveries, AlertMetricRules, AlertPolicies, AlertRecipientGroups, AlertTemplates
        from models.audit_log_model import AuditLogs
        from models.channel_account_model import ChannelAccount
        from models.event_model import CapacityMonitoringEvents as C
        from models.security_alert_model import SecurityAlerts
        from models.user_model import CommunicationChannel
        import json
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        A, V = _tok(), _tok("view_only")
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        agent = f"cap-{tag}"

        async def wipe():
            async with get_async_session() as db:
                for m in (AlertPolicies, AlertMetricRules, AlertDeliveries):
                    await db.execute(delete(m))
                await db.execute(delete(AlertRecipientGroups))
                await db.execute(delete(AlertTemplates).where(AlertTemplates.builtin_key.is_(None)))
                await db.execute(delete(CommunicationChannel).where(CommunicationChannel.name.like("v9180-%")))
                await db.execute(delete(ChannelAccount).where(ChannelAccount.label.like("v9180-%")))
                await db.execute(delete(C).where(C.agent_name.like("cap-%")))
                await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id.like("CUSTOM-%")))
                await db.commit()
            S._last_sent.clear()
        await wipe()
        try:
            async with get_async_session() as db:
                ch_mail = CommunicationChannel(name=f"v9180-soc-{tag}", type="email", value="soc@v9180.test")
                ch_bad = CommunicationChannel(name=f"v9180-bounce-{tag}", type="email", value="bounce@v9180.test")
                ch_slack = CommunicationChannel(name=f"v9180-slack-{tag}", type="slack", value="https://hooks.slack.test/T/B/x")
                ch_tg = CommunicationChannel(name=f"v9180-tg-{tag}", type="telegram", value="12345")
                acct = ChannelAccount(label=f"v9180-alerts-{tag}", channel_type="gmail", identifier="alerts@v9180.test", is_verified=True, is_active=True,
                                      credentials_enc=_fernet.encrypt(json.dumps({"email": "alerts@v9180.test", "password": "app-password-secret"}).encode()).decode())
                db.add_all([ch_mail, ch_bad, ch_slack, ch_tg, acct])
                await db.commit()
                ids = NS(mail=ch_mail.id, bad=ch_bad.id, slack=ch_slack.id, tg=ch_tg.id, acct=acct.id)

            # ---- overview: features with their rules, built-in templates, receivers, senders - and no credentials ----
            r = await c.get("/alerting/overview", headers=V)
            assert r.status_code == 200, r.text
            ov = r.json()["data"]
            feats = {f["id"]: f for f in ov["features"]}
            assert list(feats)[:5] == ["xdr", "waf", "apm", "dashboard", "capacity"] and ov["can_edit"] is False
            assert {x["rule_id"] for x in feats["capacity"]["rules"]} >= {"RESOURCE-CPU-SPIKE", "RESOURCE-DISK-FULL"}
            assert next(x for x in feats["capacity"]["rules"] if x["rule_id"] == "RESOURCE-DISK-FULL")["params"]["percent"] == 90
            assert {x["rule_id"] for x in feats["apm"]["rules"]} >= {"APM-ERROR-RATE", "APM-LATENCY-SPIKE"} and feats["waf"]["rules"]
            assert ov["legacy"]["active"] is True                                # nothing saved: the .env channels stay in force
            assert sum(1 for t in ov["templates"] if t["builtin"]) == len(K.BUILTIN_TEMPLATES)
            assert {"id": ids.acct, "label": f"v9180-alerts-{tag}", "type": "gmail", "identifier": "alerts@v9180.test", "verified": True} in ov["senders"]
            assert "app-password-secret" not in r.text and "credentials_enc" not in r.text
            assert (await c.get("/alerting/overview")).status_code in (401, 403)

            # ---- only an admin changes anything ----
            assert (await c.put("/alerting/policy/global", headers=V, json={"notify": True})).status_code == 403
            assert (await c.post("/alerting/groups", headers=V, json={"name": "x"})).status_code == 403

            # ---- a recipient group; bad members are refused ----
            assert (await c.post("/alerting/groups", headers=A, json={"name": "SOC", "members": [{"kind": "email", "value": "not-an-address"}]})).status_code == 400
            assert (await c.post("/alerting/groups", headers=A, json={"name": "SOC", "members": [{"kind": "channel", "id": 999999}]})).status_code == 400
            r = await c.post("/alerting/groups", headers=A, json={"name": "SOC team", "description": "on call", "members": [
                {"kind": "channel", "id": ids.mail}, {"kind": "channel", "id": ids.slack}, {"kind": "email", "value": "Lead@V9180.test"}, {"kind": "email", "value": "lead@v9180.test"}]})
            assert r.status_code == 201 and len(r.json()["data"]["members"]) == 3                       # the same address once
            gid = r.json()["data"]["id"]
            assert (await c.post("/alerting/groups", headers=A, json={"name": "soc TEAM"})).status_code == 409

            # ---- templates: built-in ones are read-only; an own one needs known placeholders ----
            builtin = next(t for t in ov["templates"] if t["builtin"] and t["feature"] == "capacity")
            assert (await c.put(f"/alerting/templates/{builtin['id']}", headers=A, json={"name": "x", "subject": "s", "body": "b"})).status_code == 409
            assert (await c.delete(f"/alerting/templates/{builtin['id']}", headers=A)).status_code == 409
            assert (await c.post("/alerting/templates", headers=A, json={"name": "Ours", "feature": "all", "subject": "{sev}", "body": "x"})).status_code == 400
            r = await c.post("/alerting/templates", headers=A, json={"name": "Ours", "feature": "all", "subject": "ACME {severity}: {rule_name} / {agent}",
                                                                      "body": "{detail}\n-- ACME NOC, {console}"})
            assert r.status_code == 201
            tid = r.json()["data"]["id"]
            pv = (await c.post("/alerting/templates/preview", headers=V, json={"subject": "{severity} {agent}", "body": "{detail} {nope}"})).json()["data"]
            assert pv["subject"] == "HIGH web-01" and "Unknown placeholder: {nope}" in pv["problem"]

            # ---- the level "all features" ----
            assert (await c.put("/alerting/policy/global", headers=A, json={"recipients": [{"kind": "group", "id": 424242}]})).status_code == 400
            assert (await c.put("/alerting/policy/global", headers=A, json={"sender_account_id": 424242})).status_code == 400
            assert (await c.put("/alerting/policy/feature/nope", headers=A, json={"notify": True})).status_code == 404
            assert (await c.put("/alerting/policy/rule/NO-SUCH-RULE", headers=A, json={"notify": True})).status_code == 404
            r = await c.put("/alerting/policy/global", headers=A, json={"notify": True, "min_severity": 3, "recipients": [{"kind": "group", "id": gid}],
                                                                       "sender_account_id": ids.acct, "template_id": tid, "cooldown_minutes": 30})
            assert r.status_code == 200 and r.json()["data"]["effective"]["from"]["recipients"] == "global"
            assert (await c.get("/alerting/overview", headers=A)).json()["data"]["legacy"]["active"] is False
            assert (await c.delete(f"/alerting/groups/{gid}", headers=A)).status_code == 409             # in use
            assert (await c.delete(f"/alerting/templates/{tid}", headers=A)).status_code == 409

            # ---- a custom threshold rule on real capacity samples ----
            now = datetime.now(UTC)
            async with get_async_session() as db:
                for i in range(5):
                    db.add(C(agent_name=agent, action="capacity", timestamp=now - timedelta(minutes=i, seconds=5), cpu_percent=95.0 - i, memory_percent=40.0))
                    db.add(C(agent_name=f"cap-calm-{tag}", action="capacity", timestamp=now - timedelta(minutes=i, seconds=5), cpu_percent=20.0, memory_percent=40.0))
                await db.commit()
            bad = {"name": "CPU high", "feature": "capacity", "metric": "site_rpm", "threshold": 90}
            assert (await c.post("/alerting/custom-rules", headers=A, json=bad)).json()["detail"] == "Choose a metric of this feature."
            r = await c.post("/alerting/custom-rules", headers=A, json={"name": "CPU over 90", "feature": "capacity", "metric": "cpu_percent", "op": ">=", "threshold": 90,
                                                                        "for_minutes": 5, "severity": 4})
            assert r.status_code == 201 and r.json()["data"]["summary"] == "CPU >= 90 % over 5 min"
            cid, crule = r.json()["data"]["id"], r.json()["data"]["rule_id"]
            sent.clear()
            done = await S.evaluate_custom()
            assert done == {"rules": 1, "raised": 1}
            for _ in range(50):
                if len(sent) >= 3:
                    break
                await asyncio.sleep(0.1)
            # the group's three receivers got it: two by e-mail from the chosen sender, one by the Slack webhook
            mails = sorted(x for x in sent if x[0] == "gmail")
            assert [(m[1], m[2]) for m in mails] == [("alerts@v9180.test", "lead@v9180.test"), ("alerts@v9180.test", "soc@v9180.test")]
            assert mails[0][3] == f"ACME HIGH: CPU over 90 / {agent}"
            assert mails[0][4] == "CPU is 93.0 % (average of the last 5 min); the rule's limit is >= 90\n-- ACME NOC, http://radis.test:8000"
            assert [x[2] for x in sent if x[0] == "slack"] == ["https://hooks.slack.test/T/B/x"]
            async with get_async_session() as db:
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == crule))).scalars().all()
                assert [(a.agent_name, a.severity, a.category) for a in al] == [(agent, 4, "capacity")]         # the calm machine raised nothing
                rule = await db.get(AlertMetricRules, cid)
                assert rule.last_value["checked"] >= 2 and rule.last_value["breaching"] == [{"entity": agent, "value": 93.0}]
            # the next sweep: still over the limit, but the alert is the same one - no second message
            sent.clear()
            assert (await S.evaluate_custom())["raised"] == 0
            await asyncio.sleep(0.3)
            assert sent == []

            # ---- history ----
            h = (await c.get("/alerting/deliveries", headers=V, params={"rule_id": crule})).json()["data"]
            assert len(h) == 1 and h[0]["feature"] == "capacity" and h[0]["skipped"] is None and h[0]["test"] is False
            assert sorted((x["to"], x["ok"]) for x in h[0]["results"]) == sorted([("lead@v9180.test", True), (f"v9180-soc-{tag}", True), (f"v9180-slack-{tag}", True)])
            assert all("v9180-alerts" in x["via"] or "webhook" in x["via"] for x in h[0]["results"])

            # ---- feature and rule levels: severity floor, switched off, cool-down, a receiver that fails ----
            rule4 = {"severity": 4, "name": "Disk almost full", "technique": "", "category": "resource"}
            await c.put("/alerting/policy/feature/capacity", headers=A, json={"min_severity": 5})
            res = await S.deliver("RESOURCE-DISK-FULL", rule4, agent, "/data", "92 % used")
            assert "below the lowest severity that is sent (CRITICAL)" in res["skipped"] and res["results"] == []
            await c.put("/alerting/policy/feature/capacity", headers=A, json={"recipients": [{"kind": "channel", "id": ids.bad}, {"kind": "channel", "id": ids.tg},
                                                                                             {"kind": "email", "value": "ops@v9180.test"}]})
            sent.clear()
            res = await S.deliver("RESOURCE-DISK-FULL", rule4, agent, "/data", "92 % used")
            by = {x["to"]: x for x in res["results"]}
            assert by["ops@v9180.test"]["ok"] is True
            assert by[f"v9180-bounce-{tag}"]["ok"] is False and "550 mailbox unavailable" in by[f"v9180-bounce-{tag}"]["error"]      # said, not hidden
            assert by[f"v9180-tg-{tag}"]["ok"] is False and "no sender account for telegram" in by[f"v9180-tg-{tag}"]["error"]
            assert [x[2] for x in sent] == ["ops@v9180.test"] and sent[0][3] == f"ACME HIGH: Disk almost full / {agent}"       # the template of "all features"
            # the same alert again inside the 30 minutes of "all features": not sent
            res = await S.deliver("RESOURCE-DISK-FULL", rule4, agent, "/data", "93 % used")
            assert "cool-down" in res["skipped"]
            assert (await S.deliver("RESOURCE-DISK-FULL", rule4, agent, "/backup", "91 % used"))["skipped"] is None                # another disk is another alert
            # one rule switched off, with its own template choice kept
            r = await c.put("/alerting/policy/rule/RESOURCE-DISK-FULL", headers=A, json={"notify": False})
            assert r.json()["data"]["effective"]["from"]["notify"] == "rule" and r.json()["data"]["effective"]["from"]["recipients"] == "feature"
            assert (await S.deliver("RESOURCE-DISK-FULL", rule4, agent, "/var", "95 % used"))["skipped"] == "sending is switched off for this alert"
            # clearing a level removes it: the rule follows its feature again
            r = await c.put("/alerting/policy/rule/RESOURCE-DISK-FULL", headers=A, json={})
            assert r.json()["data"]["policy"]["notify"] is None and r.json()["data"]["effective"]["notify"] is True
            # a feature without settings of its own uses "all features" and its own built-in template is NOT forced on it
            sent.clear()
            res = await S.deliver("APM-ERROR-RATE", {"severity": 4, "name": "Error rate", "technique": "", "category": "apm"}, "web-01", "apache on web-01", "7 % 5xx")
            assert res["feature"] == "apm" and len([x for x in res["results"] if x["ok"]]) == 3 and res["subject"] == "ACME HIGH: Error rate / web-01"

            # ---- the test button: marked [TEST], to a list that is not saved yet, and honest about a failure ----
            sent.clear()
            r = await c.post("/alerting/test", headers=A, json={"kind": "feature", "scope_id": "waf", "recipients": [{"kind": "email", "value": "try@v9180.test"},
                                                                                                                 {"kind": "channel", "id": ids.bad}]})
            d = r.json()["data"]
            assert r.status_code == 200 and d["subject"].startswith("[TEST] ACME HIGH: Test alert") and r.json()["message"] == "Test sent"
            assert {x["to"]: x["ok"] for x in d["results"]} == {"try@v9180.test": True, f"v9180-bounce-{tag}": False}
            assert [x[2] for x in sent] == ["try@v9180.test"]
            assert (await c.get("/alerting/deliveries", headers=V)).json()["data"][0]["test"] is True
            assert (await c.put("/alerting/policy/feature/waf", headers=A, json={"notify": False})).status_code == 200
            sent.clear()
            assert (await c.post("/alerting/test", headers=A, json={"kind": "feature", "scope_id": "waf"})).json()["data"]["results"]          # a test ignores "off"
            assert len(sent) == 3

            # ---- the detection engine's own path delivers by the settings ----
            sent.clear()
            async with get_async_session() as db:
                rules = await engine.load_rules(db, force=True)
                assert await engine.raise_alert(db, "APM-ERROR-RATE", rules["APM-ERROR-RATE"], f"web-{tag}", "nginx", "9 % 5xx of 400 requests")
                await db.commit()
            for _ in range(50):
                if len(sent) >= 3:
                    break
                await asyncio.sleep(0.1)
            assert len(sent) == 3 and any(f"web-{tag}" in x[3] for x in sent)

            # ---- audit: what changed, never an address ----
            async with get_async_session() as db:
                rows = (await db.execute(select(AuditLogs).where(AuditLogs.action.like("alerting.%"), AuditLogs.actor_email == "super_admin@v9180.test")
                                         .order_by(AuditLogs.id.desc()).limit(40))).scalars().all()
                acts = {x.action for x in rows}
                assert {"alerting.policy.update", "alerting.group.create", "alerting.template.create", "alerting.custom_rule.create", "alerting.test"} <= acts
                assert "v9180.test" not in json.dumps([x.detail for x in rows if x.action == "alerting.policy.update"])

            # ---- deleting a custom rule removes its own settings ----
            await c.put(f"/alerting/policy/rule/{crule}", headers=A, json={"cooldown_minutes": 5})
            assert (await c.delete(f"/alerting/custom-rules/{cid}", headers=A)).status_code == 200
            async with get_async_session() as db:
                assert (await db.execute(select(AlertPolicies).where(AlertPolicies.scope_id == crule))).first() is None
        finally:
            await wipe()
            async with get_async_session() as db:
                await db.execute(delete(SecurityAlerts).where(SecurityAlerts.agent_name.like(f"%{tag}")))
                await db.commit()
            await c.aclose()
    asyncio.run(go())


@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_nothing_saved_means_the_old_behaviour(monkeypatch):
    """An installation that never opens the page keeps sending as before 9.18 (the ALERT_* channels of .env)."""
    from detections import notify
    old = []

    async def slack(url, text):
        old.append((url, text))
    monkeypatch.setattr(notify.notifier, "send_slack", slack)
    monkeypatch.setattr(settings, "alert_slack_webhook", "https://hooks.slack.test/legacy")
    monkeypatch.setattr(settings, "alert_email_to", None)
    monkeypatch.setattr(settings, "alert_teams_webhook", None)
    monkeypatch.setattr(settings, "alert_telegram", None)

    async def go():
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete
        from models.alerting_model import AlertPolicies
        await create_db_and_tables()
        async with get_async_session() as db:
            await db.execute(delete(AlertPolicies))
            await db.commit()
        res = await notify.deliver("AUTH-BRUTE-FORCE", {"severity": 5, "name": "Brute force", "technique": "T1110"}, "host-1", "root@1.2.3.4", "12 failures")
        assert [c["channel"] for c in res["channels"]] == ["slack"] and old and old[0][0] == "https://hooks.slack.test/legacy"
        assert "Brute force" in old[0][1]
    asyncio.run(go())


@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_every_custom_metric_reads_its_real_table():
    """APM, WAF, dashboard and XDR metrics against rows as the agents / gateways store them."""
    async def go():
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete
        from models.agent_model import Agents
        from models.apm_model import ApmWebRollups as R
        from models.event_model import AuthEvents as AE, CapacityMonitoringEvents as C
        from models.waf_gateway_model import WafTrafficRollups as T
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        ag, host = f"m-{tag}", f"shop-{tag}.example.in"
        now = datetime.now(UTC)
        async with get_async_session() as db:
            try:
                for i in (1, 2):
                    t = now - timedelta(minutes=i)
                    db.add(R(timestamp=t, agent_name=ag, server="nginx", site="s", method="GET", route="/", count=300, errors_5xx=15, errors_4xx=0, rt_n=300, rt_sum=60000.0,
                             up_n=0, up_sum=0.0, uct_n=0, uct_sum=0.0, bytes=0))
                    db.add(T(timestamp=t, gateway_id=1, site_id=1, hostname=host, requests=600, blocked=30, s5xx=12, rt_n=600, rt_sum=90000.0))
                    db.add(C(agent_name=ag, action="capacity", timestamp=t, cpu_percent=50.0, memory_percent=70.0, swap_percent=5.0, disk_percent_max=81.0, active_connections=40, bandwidth_mbps=12.5))
                db.add(Agents(agent_name=ag, last_seen_at=now - timedelta(minutes=42)))
                for i in range(6):
                    db.add(AE(agent_name=ag, action="login", outcome="failure" if i < 4 else "success", severity="info", timestamp=now - timedelta(minutes=3)))
                await db.flush()

                async def one(feature, metric, minutes=10):
                    return next((round(v, 2) for a, e, v in await K.measure(db, feature, metric, minutes, now) if ag in (a, e) or tag in e), None)
                assert await one("apm", "web_rps") == round(600 / 600, 2)                    # 600 requests in the 10 minutes asked for
                assert await one("apm", "web_error_pct") == 5.0 and await one("apm", "web_avg_ms") == 200.0
                assert await one("waf", "site_rpm") == 120.0 and await one("waf", "site_blocked_rpm") == 6.0
                assert await one("waf", "site_error_pct") == 2.0 and await one("waf", "site_avg_ms") == 150.0
                assert await one("capacity", "cpu_percent") == 50.0 and await one("capacity", "disk_percent_max") == 81.0 and await one("capacity", "bandwidth_mbps") == 12.5
                assert 41.9 <= await one("dashboard", "agent_silent_minutes") <= 42.2
                assert await one("xdr", "failed_logins") == 4.0
                # every listed metric can be read (none names a column that does not exist)
                for f, ms in K.METRICS.items():
                    for m in ms:
                        await K.measure(db, f, m["id"], 5, now)
            finally:
                await db.rollback()
    asyncio.run(go())
