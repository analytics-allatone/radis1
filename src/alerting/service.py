"""v9.18.0 - alert settings: who gets an alert, from which sender, with which text - and the custom threshold rules.

deliver() is called for every alert the detection engine raises (detections/notify.py hands over to it). It never
raises: a delivery that fails is written to the history with the reason, the alert itself stays in the SOC feed.

Levels: rule -> feature -> all features. The first level that sets a field decides it. When NOTHING is saved at any
level the installation behaves as before 9.18 (ALERT_EMAIL_TO / ALERT_SLACK_WEBHOOK / ... in .env).
"""
import asyncio
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, select

from alerting import catalog as K
from core.settings import settings
from models.alerting_model import AlertDeliveries, AlertMetricRules, AlertPolicies, AlertRecipientGroups, AlertTemplates

UTC = timezone.utc
FIELDS = ("notify", "min_severity", "recipients", "sender_account_id", "template_id", "cooldown_minutes")
EMAIL_SENDERS = ("gmail", "outlook365")
# receiver type (Channels tab) -> sender account types that can reach it; None = the receiver is a webhook itself
VIA = {"email": EMAIL_SENDERS, "outlook": EMAIL_SENDERS, "telegram": ("telegram",), "whatsapp": ("whatsapp",), "sms": ("sms",),
       "teams": ("teams",), "jira": ("jira",), "slack": None, "discord": None}
_last_sent: dict[tuple, float] = {}        # (rule, agent, entity) -> time of the last message (cool-down)
_tasks: set = set()


def now():
    return datetime.now(UTC)


async def seed_templates(db) -> int:
    """The built-in templates exist and carry their current text (they are read-only for users)."""
    have = {t.builtin_key: t for t in (await db.execute(select(AlertTemplates).where(AlertTemplates.builtin_key.is_not(None)))).scalars().all()}
    n = 0
    for t in K.BUILTIN_TEMPLATES:
        row = have.get(t["builtin_key"])
        if row is None:
            db.add(AlertTemplates(created_by="built-in", **t))
            n += 1
        elif (row.subject, row.body, row.name) != (t["subject"], t["body"], t["name"]):
            row.subject, row.body, row.name = t["subject"], t["body"], t["name"]
            n += 1
    if n:
        await db.flush()
    return n


async def policies(db) -> dict:
    rows = (await db.execute(select(AlertPolicies))).scalars().all()
    return {(p.scope_kind, p.scope_id or ""): p for p in rows}


def resolve(pols: dict, rule_id: str, feature: str) -> dict:
    """The settings in force for one rule, and for each field the level it comes from."""
    out, src = {}, {}
    chain = (("rule", rule_id), ("feature", feature), ("global", ""))
    for f in FIELDS:
        for kind, sid in chain:
            p = pols.get((kind, sid))
            v = getattr(p, f, None) if p is not None else None
            if v is not None and not (f == "recipients" and v == []):
                out[f], src[f] = v, kind
                break
        else:
            out[f], src[f] = None, None
    out["notify"] = True if out["notify"] is None else bool(out["notify"])
    out["min_severity"] = out["min_severity"] if out["min_severity"] is not None else settings.alert_notify_min_severity
    out["cooldown_minutes"] = out["cooldown_minutes"] if out["cooldown_minutes"] is not None else 0
    out["recipients"] = out["recipients"] or []
    out["from"] = src
    return out


async def expand(db, recipients: list) -> list[dict]:
    """Groups -> their members; channels -> their type and address; the same address once."""
    from models.user_model import CommunicationChannel
    flat, seen = [], set()
    todo = list(recipients or [])
    groups = {g.id: g for g in (await db.execute(select(AlertRecipientGroups))).scalars().all()}
    chans = {c.id: c for c in (await db.execute(select(CommunicationChannel))).scalars().all()}
    depth = 0
    while todo and depth < 500:
        depth += 1
        r = todo.pop(0)
        kind = (r or {}).get("kind")
        if kind == "group":
            g = groups.get(r.get("id"))
            todo = [m for m in (g.members or []) if (m or {}).get("kind") != "group"] + todo if g else todo     # no groups inside groups
            continue
        if kind == "channel":
            c = chans.get(r.get("id"))
            if c is None:
                continue
            item = {"type": (c.type or "").lower(), "to": c.value, "name": c.name}
        elif kind == "email" and r.get("value"):
            item = {"type": "email", "to": str(r["value"]).strip(), "name": str(r["value"]).strip()}
        else:
            continue
        key = (item["type"] if item["type"] not in ("outlook",) else "email", item["to"].lower())
        if key not in seen:
            seen.add(key)
            flat.append(item)
    return flat


async def _accounts(db) -> list:
    from models.channel_account_model import ChannelAccount
    return (await db.execute(select(ChannelAccount).where(ChannelAccount.is_active.is_(True)).order_by(ChannelAccount.is_verified.desc(), ChannelAccount.id))).scalars().all()


async def _send_one(item: dict, subject: str, body: str, accounts: list, sender_id: Optional[int]) -> dict:
    """One receiver. Returns {"to","via","ok","error"}; a missing sender is an error in words, never an exception."""
    import channel_providers as providers
    import notifier
    res = {"to": item["name"], "type": item["type"], "via": None, "ok": False, "error": None}
    try:
        types = VIA.get(item["type"], ())
        if types is None:
            res["via"] = f"{item['type']} webhook"
            text = f"*{subject}*\n{body}" if item["type"] == "slack" else f"{subject}\n\n{body}"
            await (providers.send_slack_webhook if item["type"] == "slack" else providers.send_discord_webhook)(item["to"], text)
            res["ok"] = True
            return res
        acct = next((a for a in accounts if a.id == sender_id and a.channel_type in types), None) \
            or next((a for a in accounts if a.channel_type in types), None)
        if acct is not None:
            from api.v1.channel_account_api import _decrypt
            res["via"] = f"{acct.label} ({acct.identifier})"
            await providers.SEND[acct.channel_type](_decrypt(acct.credentials_enc), item["to"], subject, body)
            res["ok"] = True
            return res
        if types == EMAIL_SENDERS and (notifier.gmail_ready() or notifier.outlook_ready()):
            res["via"] = "the mail account in .env"
            await (notifier.send_gmail if notifier.gmail_ready() else notifier.send_outlook)(item["to"], subject, body)
            res["ok"] = True
            return res
        res["error"] = (f"no sender account for {item['type']}: add one on the Channels tab (Sender accounts)" if types
                        else f"receivers of type {item['type']} cannot get alerts")
    except Exception as e:  # noqa: BLE001
        res["error"] = f"{type(e).__name__}: {str(e)[:300]}"
    return res


def context(rule_id: str, rule: dict, feature: str, agent: str, entity: str, detail: str) -> dict:
    sev = int(rule.get("severity", 3))
    return {"severity": K.SEV_LABEL.get(sev, str(sev)), "rule_name": rule.get("name") or rule_id, "rule_id": rule_id, "feature": K.LABEL.get(feature, feature),
            "agent": agent, "entity": entity, "detail": detail, "technique": rule.get("technique") or "",
            "time": now().strftime("%Y-%m-%d %H:%M UTC"), "console": (settings.public_base_url or "").rstrip("/") or "the RADIS console"}


async def template_for(db, template_id: Optional[int], feature: str) -> AlertTemplates:
    t = await db.get(AlertTemplates, template_id) if template_id else None
    if t is None:
        t = (await db.execute(select(AlertTemplates).where(AlertTemplates.builtin_key == feature))).scalars().first()
    if t is None:
        t = (await db.execute(select(AlertTemplates).where(AlertTemplates.builtin_key == "all"))).scalars().first()
    if t is None:
        b = K.BUILTIN_TEMPLATES[0]
        t = AlertTemplates(name=b["name"], feature="all", subject=b["subject"], body=b["body"])
    return t


async def deliver(rule_id: str, rule: dict, agent: str, entity: str, detail: str, category: str = "", test_to: Optional[list] = None,
                  actor: Optional[str] = None) -> dict:
    """Sends one alert according to the settings. test_to = a test message to exactly these receivers (the level
    settings for notify / severity / cool-down are then not applied). Returns what the history row holds."""
    from db.db import get_async_session
    feature = K.feature_of(category or rule.get("category") or "", rule_id)
    sev = int(rule.get("severity", 3))
    entry = {"rule_id": rule_id, "feature": feature, "agent": agent, "entity": entity, "severity": sev, "skipped": None, "results": [], "subject": None,
             "test": test_to is not None}
    try:
        async with get_async_session() as db:
            pols = await policies(db)
            if not pols and test_to is None:
                return {"legacy": True}                      # nothing configured here: the caller uses the .env channels
            eff = resolve(pols, rule_id, feature)
            if test_to is None:
                if not eff["notify"]:
                    entry["skipped"] = "sending is switched off for this alert"
                elif sev < int(eff["min_severity"]):
                    entry["skipped"] = f"severity {K.SEV_LABEL.get(sev, sev)} is below the lowest severity that is sent ({K.SEV_LABEL.get(int(eff['min_severity']), eff['min_severity'])})"
                else:
                    key, cd = (rule_id, agent, entity), int(eff["cooldown_minutes"] or 0) * 60
                    if cd and time.monotonic() - _last_sent.get(key, -1e12) < cd:
                        entry["skipped"] = f"the same alert was sent less than {eff['cooldown_minutes']} minutes ago (cool-down)"
            targets = await expand(db, test_to if test_to is not None else eff["recipients"]) if not entry["skipped"] else []
            if not entry["skipped"] and not targets:
                entry["skipped"] = "no receiver is set for this alert (Alerts -> the feature, or All features)"
            if not entry["skipped"]:
                t = await template_for(db, eff["template_id"], feature)
                ctx = context(rule_id, rule, feature, agent, entity, detail)
                subject, body = K.render(t.subject, ctx)[:300], K.render(t.body, ctx)
                if test_to is not None:
                    subject = "[TEST] " + subject
                entry["subject"] = subject
                accounts = await _accounts(db)
                entry["results"] = list(await asyncio.gather(*[_send_one(i, subject, body, accounts, eff["sender_account_id"]) for i in targets]))
                if test_to is None and any(r["ok"] for r in entry["results"]):
                    _last_sent[(rule_id, agent, entity)] = time.monotonic()
                    if len(_last_sent) > 20000:
                        for k in list(_last_sent)[:5000]:
                            _last_sent.pop(k, None)
            db.add(AlertDeliveries(rule_id=rule_id[:80], feature=feature, agent=(agent or "")[:255], entity=(entity or "")[:500], severity=sev,
                                   subject=entry["subject"], test=entry["test"], skipped=entry["skipped"], results=entry["results"] or None))
            await db.commit()
    except Exception as e:  # noqa: BLE001 - delivery never breaks detection
        entry["skipped"] = f"delivery failed: {type(e).__name__}: {str(e)[:200]}"
        print(f"[alerts] {rule_id}: {entry['skipped']}")
    return entry


# ── custom threshold rules ───────────────────────────────────────────────────
def rule_problem(d: dict) -> Optional[str]:
    if not str(d.get("name") or "").strip():
        return "Give the rule a name."
    if K.metric(d.get("feature"), d.get("metric")) is None:
        return "Choose a metric of this feature."
    if d.get("op") not in K.OPS:
        return "The comparison is >=, >, <= or <."
    try:
        float(d.get("threshold"))
    except (TypeError, ValueError):
        return "The threshold is a number."
    if not 1 <= int(d.get("for_minutes") or 0) <= 1440:
        return "The period is 1 to 1440 minutes."
    if not 1 <= int(d.get("severity") or 0) <= 5:
        return "Severity is 1 to 5."
    sc = d.get("scope") or {"kind": "all"}
    if sc.get("kind") not in ("all", "agents") or (sc.get("kind") == "agents" and not sc.get("names")):
        return "Choose all machines, or name at least one."
    return None


def custom_id(rule: AlertMetricRules) -> str:
    return f"CUSTOM-{rule.id}"


def describe(rule: AlertMetricRules) -> str:
    m = K.metric(rule.feature, rule.metric) or {"label": rule.metric, "unit": ""}
    return f"{m['label']} {rule.op} {rule.threshold:g}{(' ' + m['unit']) if m['unit'] else ''} over {rule.for_minutes} min"


async def evaluate_custom(db=None) -> dict:
    """Checks every enabled custom rule once. For each entity whose value breaks the threshold an alert is raised
    through the detection engine (so it is de-duplicated, shown in the SOC feed, and delivered by the settings)."""
    from db.db import get_async_session
    from detections import engine
    done = {"rules": 0, "raised": 0}
    async with get_async_session() as s:
        rules = (await s.execute(select(AlertMetricRules).where(AlertMetricRules.enabled.is_(True)))).scalars().all()
        at = now()
        for r in rules:
            m = K.metric(r.feature, r.metric)
            if m is None:
                continue
            done["rules"] += 1
            try:
                rows = await K.measure(s, r.feature, r.metric, r.for_minutes, at)
            except Exception as e:  # noqa: BLE001
                r.last_value = {"at": at.isoformat(), "error": f"{type(e).__name__}: {str(e)[:200]}"}
                continue
            names = set((r.scope or {}).get("names") or []) if (r.scope or {}).get("kind") == "agents" else None
            if names is not None:
                rows = [x for x in rows if x[0] in names or x[1] in names]
            hit = [x for x in rows if K.OPS[r.op](x[2], float(r.threshold))]
            r.last_value = {"at": at.isoformat(), "checked": len(rows), "breaching": [{"entity": e, "value": round(v, 2)} for _, e, v in hit[:20]]}
            rule = {"severity": r.severity, "name": r.name, "technique": "", "category": r.feature, "params": {"window_minutes": max(30, r.for_minutes)}}
            for agent, entity, v in hit:
                detail = f"{m['label']} is {v:.1f}{(' ' + m['unit']) if m['unit'] else ''} (average of the last {r.for_minutes} min); the rule's limit is {r.op} {r.threshold:g}"
                if await engine.raise_alert(s, custom_id(r), rule, agent or entity, entity, detail, category=r.feature):
                    done["raised"] += 1
        await s.commit()
    return done
