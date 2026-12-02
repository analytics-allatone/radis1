"""Alert delivery — routes raised detections to the channels the admin configured.

Severity gate: ALERT_NOTIFY_MIN_SEVERITY (default 4 = high+critical). Channels
are whichever of these are set in .env:
  ALERT_EMAIL_TO       (uses Gmail or Outlook creds already known to notifier.py)
  ALERT_SLACK_WEBHOOK
  ALERT_TEAMS_WEBHOOK
  ALERT_TELEGRAM       ("bot_token:chat_id")
Nothing configured → the alert still lands in the SOC feed; delivery is logged
as skipped. Failures never propagate back into detection.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from core.settings import settings
import notifier

SEV_LABEL = {5: "CRITICAL", 4: "HIGH", 3: "MEDIUM", 2: "LOW", 1: "INFO"}
LOG: list[dict] = []        # last deliveries, shown on the Detections page


def channels() -> list[str]:
    out = []
    if settings.alert_email_to and (notifier.gmail_ready() or notifier.outlook_ready()):
        out.append("email")
    if settings.alert_slack_webhook:
        out.append("slack")
    if settings.alert_teams_webhook:
        out.append("teams")
    if settings.alert_telegram:
        out.append("telegram")
    return out


def format_alert(rule_id: str, rule: dict, agent: str, entity: str, detail: str) -> tuple[str, str]:
    sev = int(rule.get("severity", 3))
    subject = f"[RADIS {SEV_LABEL.get(sev, sev)}] {rule.get('name', rule_id)} — {agent}"
    body = (f"{rule.get('name', rule_id)} ({rule_id})\n"
            f"Severity: {SEV_LABEL.get(sev, sev)}\n"
            f"Agent: {agent}\nEntity: {entity}\n"
            f"Detail: {detail}\n"
            f"Technique: {rule.get('technique') or '—'}\n"
            f"Time: {datetime.now(timezone.utc).isoformat()}\n"
            f"Open the SOC Center for context and response actions.")
    return subject, body


async def deliver(rule_id: str, rule: dict, agent: str, entity: str, detail: str, category: str = "") -> dict:
    # v9.18.0: the alert settings (Alerts -> Alert settings) decide who is told. Only when nothing at all is saved there
    # the installation keeps its pre-9.18 behaviour: the ALERT_* channels of .env, below.
    try:
        from alerting import service as _alerting
        res = await _alerting.deliver(rule_id, rule, agent, entity, detail, category=category or _category_of(rule_id, rule))
        if not res.get("legacy"):
            _log({"at": datetime.now(timezone.utc).isoformat(), "rule_id": rule_id, "agent": agent, "entity": entity, "severity": int(rule.get("severity", 3)),
                  "skipped": res.get("skipped"), "channels": [{"channel": f"{r.get('type')}:{r.get('to')}", "ok": r.get("ok"), "error": r.get("error")} for r in res.get("results") or []]})
            return res
    except Exception as e:  # noqa: BLE001
        print(f"[notify] alert settings not applied ({e!r}); using the .env channels")
    sev = int(rule.get("severity", 3))
    entry = {"at": datetime.now(timezone.utc).isoformat(), "rule_id": rule_id, "agent": agent,
             "entity": entity, "severity": sev, "channels": [], "skipped": None}
    if sev < settings.alert_notify_min_severity:
        entry["skipped"] = f"severity {sev} below notify threshold {settings.alert_notify_min_severity}"
        _log(entry); return entry
    chans = channels()
    if not chans:
        entry["skipped"] = "no delivery channel configured (ALERT_EMAIL_TO / ALERT_SLACK_WEBHOOK / ALERT_TEAMS_WEBHOOK / ALERT_TELEGRAM)"
        _log(entry); return entry

    subject, body = format_alert(rule_id, rule, agent, entity, detail)
    tasks = []
    if "email" in chans:
        send = notifier.send_gmail if notifier.gmail_ready() else notifier.send_outlook
        tasks.append(("email", send(settings.alert_email_to, subject, body)))
    if "slack" in chans:
        tasks.append(("slack", notifier.send_slack(settings.alert_slack_webhook, f"*{subject}*\n{body}")))
    if "teams" in chans:
        tasks.append(("teams", notifier.send_teams(settings.alert_teams_webhook, f"{subject}\n{body}")))
    if "telegram" in chans:
        tasks.append(("telegram", notifier.send_telegram(settings.alert_telegram, f"{subject}\n{body}")))
    results = await asyncio.gather(*[t for _, t in tasks], return_exceptions=True)
    for (name, _), res in zip(tasks, results):
        entry["channels"].append({"channel": name, "ok": not isinstance(res, Exception),
                                  "error": str(res) if isinstance(res, Exception) else None})
    _log(entry)
    return entry


def _log(entry: dict) -> None:
    LOG.append(entry)
    del LOG[:-50]
    status = entry["skipped"] or ", ".join(f"{c['channel']}:{'ok' if c['ok'] else 'FAIL'}" for c in entry["channels"])
    print(f"[notify] {entry['rule_id']} {entry['agent']} {entry['entity']} → {status}")


_CATEGORIES: dict = {}


def _category_of(rule_id: str, rule: dict) -> str:
    """The category of a rule id (from the rule list of the engine), for the feature its alert settings belong to."""
    if rule.get("category"):
        return rule["category"]
    if not _CATEGORIES:
        from detections.engine import DEFAULT_RULES
        _CATEGORIES.update({r["rule_id"]: r["category"] for r in DEFAULT_RULES})
    return _CATEGORIES.get(rule_id, "")
