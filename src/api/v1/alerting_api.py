"""v9.18.0 - alert settings (console: Alerts -> Alert settings): for every feature which alerts exist, their
thresholds, who is told and with which text; recipient groups; message templates; custom threshold rules; the
delivery history. Reading needs a signed-in user; every change needs an admin and is audited."""
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from alerting import catalog as K
from alerting import service as S
from auth.jwt_auth import verify_admin_token, verify_token
from db.db import get_async_db
from models.alerting_model import AlertDeliveries, AlertMetricRules, AlertPolicies, AlertRecipientGroups, AlertTemplates
from models.detection_model import DetectionRules
from schemas.v1.standard_schema import standard_success_response as ok_
from utils.audit import audit

alerting_router = APIRouter(prefix="/alerting")
EMAIL_RE = __import__("re").compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")


def ok(data, message="ok"):
    return ok_(data=data, message=message)


def _pol(p: Optional[AlertPolicies]) -> dict:
    return {f: getattr(p, f, None) if p is not None else None for f in S.FIELDS} | {
        "updated_by": p.updated_by if p else None, "updated_at": p.updated_at.isoformat() if p and p.updated_at else None}


def _tpl(t: AlertTemplates) -> dict:
    return {"id": t.id, "name": t.name, "feature": t.feature, "subject": t.subject, "body": t.body, "builtin": t.builtin_key is not None,
            "created_by": t.created_by, "updated_at": t.updated_at.isoformat() if t.updated_at else None}


def _grp(g: AlertRecipientGroups) -> dict:
    return {"id": g.id, "name": g.name, "description": g.description, "members": g.members or []}


def _custom(r: AlertMetricRules) -> dict:
    return {"id": r.id, "rule_id": S.custom_id(r), "name": r.name, "feature": r.feature, "metric": r.metric, "op": r.op, "threshold": r.threshold,
            "for_minutes": r.for_minutes, "severity": r.severity, "scope": r.scope or {"kind": "all"}, "enabled": r.enabled, "summary": S.describe(r),
            "last_value": r.last_value}


async def _clean_recipients(db: AsyncSession, items: Optional[list], allow_groups: bool = True) -> Optional[list]:
    """Checks a receiver list: known kinds, existing groups / channels, well-formed addresses; at most 50."""
    from models.user_model import CommunicationChannel
    if items is None:
        return None
    if len(items) > 50:
        raise HTTPException(400, "At most 50 receivers.")
    out = []
    for r in items:
        kind = (r or {}).get("kind")
        if kind == "group" and allow_groups:
            if await db.get(AlertRecipientGroups, int(r.get("id") or 0)) is None:
                raise HTTPException(400, "A chosen group no longer exists.")
            out.append({"kind": "group", "id": int(r["id"])})
        elif kind == "channel":
            if await db.get(CommunicationChannel, int(r.get("id") or 0)) is None:
                raise HTTPException(400, "A chosen channel no longer exists.")
            out.append({"kind": "channel", "id": int(r["id"])})
        elif kind == "email":
            v = str(r.get("value") or "").strip().lower()
            if not EMAIL_RE.match(v):
                raise HTTPException(400, f"Not an e-mail address: {v or '(empty)'}")
            out.append({"kind": "email", "value": v})
        else:
            raise HTTPException(400, "A receiver is a group, a channel or an e-mail address." if allow_groups else "A member is a channel or an e-mail address.")
    seen, uniq = set(), []
    for r in out:
        k = (r["kind"], r.get("id") or r.get("value"))
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return uniq


@alerting_router.get("/overview")
async def overview(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Everything the Alert settings page shows: features [{id, label, rules [{rule_id, name, description, severity,
    enabled, params (its thresholds), policy (what is saved for this rule), effective (the settings in force with
    `from` = the level each comes from), fired (how often since the server started)}], custom [the feature's own
    threshold rules], policy, metrics (what a custom rule can watch)}], global_policy, groups, templates (built-in
    ones are marked), channels (receivers of the Channels tab), senders (sender accounts, without credentials),
    placeholders, legacy {active: nothing is saved here so the .env channels are used, channels}, and
    min_severity_default. Built-in templates are created on the first call."""
    from detections import engine, notify
    from models.channel_account_model import ChannelAccount
    from models.user_model import CommunicationChannel
    await engine.load_rules(db, force=True)
    if await S.seed_templates(db):
        await db.commit()
    pols = await S.policies(db)
    rules = (await db.execute(select(DetectionRules).order_by(DetectionRules.rule_id))).scalars().all()
    customs = (await db.execute(select(AlertMetricRules).order_by(AlertMetricRules.id))).scalars().all()
    feats = []
    for f in K.FEATURES:
        rs = [r for r in rules if K.feature_of(r.category) == f["id"]]
        cs = [c for c in customs if c.feature == f["id"]]
        if f["id"] == "other" and not rs and not cs:
            continue
        feats.append({"id": f["id"], "label": f["label"], "policy": _pol(pols.get(("feature", f["id"]))), "effective": S.resolve(pols, "", f["id"]),
                      "metrics": K.METRICS.get(f["id"], []),
                      "rules": [{"rule_id": r.rule_id, "name": r.name, "description": r.description, "category": r.category, "severity": r.severity,
                                 "enabled": r.enabled, "params": r.params or {}, "policy": _pol(pols.get(("rule", r.rule_id))),
                                 "effective": S.resolve(pols, r.rule_id, f["id"]), "fired": engine.STATS["by_rule"].get(r.rule_id, 0)} for r in rs],
                      "custom": [{**_custom(c), "policy": _pol(pols.get(("rule", S.custom_id(c)))), "effective": S.resolve(pols, S.custom_id(c), f["id"])} for c in cs]})
    chans = (await db.execute(select(CommunicationChannel).order_by(CommunicationChannel.name))).scalars().all()
    accts = (await db.execute(select(ChannelAccount).where(ChannelAccount.is_active.is_(True)).order_by(ChannelAccount.label))).scalars().all()
    return ok({"features": feats, "global_policy": _pol(pols.get(("global", ""))), "global_effective": S.resolve(pols, "", ""),
               "groups": [_grp(g) for g in (await db.execute(select(AlertRecipientGroups).order_by(AlertRecipientGroups.name))).scalars().all()],
               "templates": [_tpl(t) for t in (await db.execute(select(AlertTemplates).order_by(AlertTemplates.builtin_key.is_(None), AlertTemplates.name))).scalars().all()],
               "channels": [{"id": c.id, "name": c.name, "type": (c.type or "").lower(), "can_receive": (c.type or "").lower() in S.VIA} for c in chans],
               "senders": [{"id": a.id, "label": a.label, "type": a.channel_type, "identifier": a.identifier, "verified": bool(a.is_verified)} for a in accts],
               "placeholders": [{"key": k, "what": w} for k, w in K.PLACEHOLDERS], "ops": list(K.OPS),
               "legacy": {"active": not pols, "channels": notify.channels()}, "min_severity_default": S.settings.alert_notify_min_severity,
               "can_edit": user.get("role") in ("super_admin", "admin")})


class PolicyIn(BaseModel):
    notify: Optional[bool] = None
    min_severity: Optional[int] = Field(None, ge=1, le=5)
    recipients: Optional[list[dict[str, Any]]] = None
    sender_account_id: Optional[int] = None
    template_id: Optional[int] = None
    cooldown_minutes: Optional[int] = Field(None, ge=0, le=10080)


async def _scope(db: AsyncSession, kind: str, sid: str) -> str:
    if kind == "global":
        return ""
    if kind == "feature":
        if sid not in K.FEATURE_IDS:
            raise HTTPException(404, "no such feature")
        return sid
    if kind == "rule":
        if sid.startswith("CUSTOM-") and sid[7:].isdigit():
            if await db.get(AlertMetricRules, int(sid[7:])) is None:
                raise HTTPException(404, "no such rule")
        elif (await db.execute(select(DetectionRules.id).where(DetectionRules.rule_id == sid))).first() is None:
            raise HTTPException(404, "no such rule")
        return sid
    raise HTTPException(404, "the level is global, feature or rule")


@alerting_router.put("/policy/{kind}")
@alerting_router.put("/policy/{kind}/{scope_id}")
async def save_policy(kind: str, body: PolicyIn, request: Request, scope_id: str = "", db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_admin_token)):
    """Saves the delivery settings of one level: kind global (all features), feature/{feature id} or rule/{rule id}.
    Every field replaces what was saved; a field sent as null (or left out) means "as the level above": notify,
    min_severity (1-5), recipients [{kind: group|channel|email, id|value}], sender_account_id (an e-mail sender
    account), template_id, cooldown_minutes (0-10080). A level with every field empty is removed. Returns the saved
    level and the settings now in force. 400 for an unknown group, channel, sender or template or a malformed
    address; 404 for an unknown feature or rule. Admin only; audited (receivers as counts, not addresses)."""
    from models.channel_account_model import ChannelAccount
    sid = await _scope(db, kind, scope_id)
    rec = await _clean_recipients(db, body.recipients)
    if body.sender_account_id is not None:
        a = await db.get(ChannelAccount, body.sender_account_id)
        if a is None or not a.is_active or a.channel_type not in S.EMAIL_SENDERS:
            raise HTTPException(400, "The sender must be an active e-mail sender account (Channels tab).")
    if body.template_id is not None and await db.get(AlertTemplates, body.template_id) is None:
        raise HTTPException(400, "The chosen template no longer exists.")
    p = (await db.execute(select(AlertPolicies).where(AlertPolicies.scope_kind == kind, AlertPolicies.scope_id == sid))).scalars().first()
    vals = {"notify": body.notify, "min_severity": body.min_severity, "recipients": rec if rec else None, "sender_account_id": body.sender_account_id,
            "template_id": body.template_id, "cooldown_minutes": body.cooldown_minutes}
    empty = all(v is None for v in vals.values())
    if empty and kind != "global":
        if p is not None:
            await db.delete(p)
    else:
        if p is None:
            p = AlertPolicies(scope_kind=kind, scope_id=sid)
            db.add(p)
        for k, v in vals.items():
            setattr(p, k, v)
        p.updated_by = user.get("email")
    await audit(db, request, action="alerting.policy.update", actor=user, target_type="alert_policy", target_id=f"{kind}:{sid}" if sid else kind,
                detail={**{k: v for k, v in vals.items() if k != "recipients"}, "recipients": len(rec or []), "cleared": empty}, commit=False)
    await db.commit()
    pols = await S.policies(db)
    feature = sid if kind == "feature" else ""
    if kind == "rule":
        if sid.startswith("CUSTOM-"):
            feature = (await db.get(AlertMetricRules, int(sid[7:]))).feature
        else:
            feature = K.feature_of((await db.execute(select(DetectionRules.category).where(DetectionRules.rule_id == sid))).scalar() or "")
    return ok({"policy": _pol(pols.get((kind, sid))), "effective": S.resolve(pols, sid if kind == "rule" else "", feature)}, "Saved")


class GroupIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: Optional[str] = Field(None, max_length=300)
    members: list[dict[str, Any]] = Field(default_factory=list)


@alerting_router.post("/groups", status_code=201)
async def create_group(body: GroupIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Creates a recipient group: a name and its members [{kind: channel, id} | {kind: email, value}] (a group cannot
    hold another group). 409 when the name is taken; 400 for an unknown channel or a malformed address. Admin only."""
    name = " ".join(body.name.split())
    if (await db.execute(select(AlertRecipientGroups.id).where(func.lower(AlertRecipientGroups.name) == name.lower()))).first():
        raise HTTPException(409, "A group with this name exists.")
    g = AlertRecipientGroups(name=name, description=body.description, members=await _clean_recipients(db, body.members, allow_groups=False), created_by=user.get("email"))
    db.add(g)
    await audit(db, request, action="alerting.group.create", actor=user, target_type="alert_group", target_id=name, detail={"members": len(g.members)}, commit=False)
    await db.commit()
    return ok(_grp(g), "Group created")


@alerting_router.put("/groups/{group_id}")
async def update_group(group_id: int, body: GroupIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Replaces a recipient group's name, description and members. 404 unknown, 409 name taken. Admin only."""
    g = await db.get(AlertRecipientGroups, group_id)
    if g is None:
        raise HTTPException(404, "no such group")
    name = " ".join(body.name.split())
    if (await db.execute(select(AlertRecipientGroups.id).where(func.lower(AlertRecipientGroups.name) == name.lower(), AlertRecipientGroups.id != group_id))).first():
        raise HTTPException(409, "A group with this name exists.")
    g.name, g.description, g.members = name, body.description, await _clean_recipients(db, body.members, allow_groups=False)
    await audit(db, request, action="alerting.group.update", actor=user, target_type="alert_group", target_id=name, detail={"members": len(g.members)}, commit=False)
    await db.commit()
    return ok(_grp(g), "Group saved")


def _uses(pols, kind: str, ident: int) -> list[str]:
    out = []
    for (k, sid), p in pols.items():
        if kind == "group" and any(r.get("kind") == "group" and r.get("id") == ident for r in (p.recipients or [])):
            out.append(sid or "All features")
        if kind == "template" and p.template_id == ident:
            out.append(sid or "All features")
    return out


@alerting_router.delete("/groups/{group_id}")
async def delete_group(group_id: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Deletes a recipient group. Refused (409, with where) while an alert setting still sends to it. Admin only."""
    g = await db.get(AlertRecipientGroups, group_id)
    if g is None:
        raise HTTPException(404, "no such group")
    used = _uses(await S.policies(db), "group", group_id)
    if used:
        raise HTTPException(409, f"Still used by: {', '.join(used[:8])}. Remove it there first.")
    await db.delete(g)
    await audit(db, request, action="alerting.group.delete", actor=user, target_type="alert_group", target_id=g.name, commit=False)
    await db.commit()
    return ok({"id": group_id}, "Group deleted")


class TemplateIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    feature: str = Field("all", max_length=30)
    subject: str = Field(..., max_length=300)
    body: str = Field(..., max_length=8000)


@alerting_router.post("/templates", status_code=201)
async def create_template(body: TemplateIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Creates a message template for one feature or for all (feature "all"): name, subject and text with the
    placeholders of GET /alerting/overview. 400 for an unknown placeholder (it would be sent as text) or feature."""
    if body.feature != "all" and body.feature not in K.FEATURE_IDS:
        raise HTTPException(400, "unknown feature")
    why = K.template_problem(body.subject, body.body)
    if why:
        raise HTTPException(400, why)
    t = AlertTemplates(name=" ".join(body.name.split()), feature=body.feature, subject=body.subject.strip(), body=body.body, created_by=user.get("email"))
    db.add(t)
    await audit(db, request, action="alerting.template.create", actor=user, target_type="alert_template", target_id=t.name, commit=False)
    await db.commit()
    return ok(_tpl(t), "Template created")


@alerting_router.put("/templates/{template_id}")
async def update_template(template_id: int, body: TemplateIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Changes one of the installation's own templates. A built-in template cannot be changed (409) - copy it."""
    t = await db.get(AlertTemplates, template_id)
    if t is None:
        raise HTTPException(404, "no such template")
    if t.builtin_key is not None:
        raise HTTPException(409, "A built-in template cannot be changed. Copy it and change the copy.")
    if body.feature != "all" and body.feature not in K.FEATURE_IDS:
        raise HTTPException(400, "unknown feature")
    why = K.template_problem(body.subject, body.body)
    if why:
        raise HTTPException(400, why)
    t.name, t.feature, t.subject, t.body = " ".join(body.name.split()), body.feature, body.subject.strip(), body.body
    await audit(db, request, action="alerting.template.update", actor=user, target_type="alert_template", target_id=t.name, commit=False)
    await db.commit()
    return ok(_tpl(t), "Template saved")


@alerting_router.delete("/templates/{template_id}")
async def delete_template(template_id: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Deletes one of the installation's own templates. 409 for a built-in one, and while a setting still uses it."""
    t = await db.get(AlertTemplates, template_id)
    if t is None:
        raise HTTPException(404, "no such template")
    if t.builtin_key is not None:
        raise HTTPException(409, "A built-in template cannot be deleted.")
    used = _uses(await S.policies(db), "template", template_id)
    if used:
        raise HTTPException(409, f"Still used by: {', '.join(used[:8])}. Choose another template there first.")
    await db.delete(t)
    await audit(db, request, action="alerting.template.delete", actor=user, target_type="alert_template", target_id=t.name, commit=False)
    await db.commit()
    return ok({"id": template_id}, "Template deleted")


class PreviewIn(BaseModel):
    subject: str = Field(..., max_length=300)
    body: str = Field(..., max_length=8000)
    feature: str = Field("all", max_length=30)


@alerting_router.post("/templates/preview")
async def preview_template(body: PreviewIn, user: dict = Depends(verify_token)):
    """Renders a subject and text with sample values (nothing is sent): {subject, body, problem}. `problem` names an
    unknown placeholder."""
    f = body.feature if body.feature in K.FEATURE_IDS else "capacity"
    ctx = S.context("SAMPLE-RULE", {"severity": 4, "name": "Sample alert", "technique": "T1110"}, f, "web-01", "sample entity",
                    "CPU is 93.0 % (average of the last 5 min); the rule's limit is >= 90")
    return ok({"subject": K.render(body.subject, ctx), "body": K.render(body.body, ctx), "problem": K.template_problem(body.subject, body.body)})


class CustomIn(BaseModel):
    name: str = Field("", max_length=160)
    feature: str = Field(..., max_length=30)
    metric: str = Field(..., max_length=60)
    op: str = Field(">=", max_length=2)
    threshold: float
    for_minutes: int = 5
    severity: int = 3
    scope: dict[str, Any] = Field(default_factory=lambda: {"kind": "all"})
    enabled: bool = True


def _apply(r: AlertMetricRules, body: CustomIn):
    r.name, r.feature, r.metric, r.op = " ".join(body.name.split()), body.feature, body.metric, body.op
    r.threshold, r.for_minutes, r.severity, r.enabled = float(body.threshold), int(body.for_minutes), int(body.severity), bool(body.enabled)
    sc = body.scope or {"kind": "all"}
    r.scope = {"kind": "agents", "names": sorted({str(n)[:255] for n in sc.get("names") or []})[:500]} if sc.get("kind") == "agents" else {"kind": "all"}


@alerting_router.post("/custom-rules", status_code=201)
async def create_custom(body: CustomIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Creates the installation's own threshold rule: feature, metric (one of that feature's metrics in the
    overview), comparison (>=, >, <=, <), threshold, for_minutes (the average of that many minutes is compared; 1 to
    1440), severity 1-5, scope {kind: all} or {kind: agents, names}. It is checked with every detection sweep (once a
    minute by default); each machine / site / web server over the limit raises one alert, repeated at most every 30
    minutes. 400 with the reason in words for an invalid rule. Admin only; audited."""
    why = S.rule_problem(body.model_dump())
    if why:
        raise HTTPException(400, why)
    r = AlertMetricRules(created_by=user.get("email"))
    _apply(r, body)
    db.add(r)
    await db.flush()
    await audit(db, request, action="alerting.custom_rule.create", actor=user, target_type="alert_rule", target_id=S.custom_id(r), detail={"rule": S.describe(r)}, commit=False)
    await db.commit()
    return ok(_custom(r), "Rule created")


@alerting_router.put("/custom-rules/{rule_id}")
async def update_custom(rule_id: int, body: CustomIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Changes a custom threshold rule (same fields as creating one). 404 unknown, 400 invalid. Admin only."""
    r = await db.get(AlertMetricRules, rule_id)
    if r is None:
        raise HTTPException(404, "no such rule")
    why = S.rule_problem(body.model_dump())
    if why:
        raise HTTPException(400, why)
    _apply(r, body)
    await audit(db, request, action="alerting.custom_rule.update", actor=user, target_type="alert_rule", target_id=S.custom_id(r), detail={"rule": S.describe(r), "enabled": r.enabled}, commit=False)
    await db.commit()
    return ok(_custom(r), "Rule saved")


@alerting_router.delete("/custom-rules/{rule_id}")
async def delete_custom(rule_id: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Deletes a custom threshold rule and its own delivery settings. Alerts it raised stay in the SOC feed."""
    r = await db.get(AlertMetricRules, rule_id)
    if r is None:
        raise HTTPException(404, "no such rule")
    await db.execute(delete(AlertPolicies).where(AlertPolicies.scope_kind == "rule", AlertPolicies.scope_id == S.custom_id(r)))
    await db.delete(r)
    await audit(db, request, action="alerting.custom_rule.delete", actor=user, target_type="alert_rule", target_id=f"CUSTOM-{rule_id}", commit=False)
    await db.commit()
    return ok({"id": rule_id}, "Rule deleted")


class TestIn(BaseModel):
    kind: str = Field("global", max_length=10)
    scope_id: str = Field("", max_length=80)
    recipients: Optional[list[dict[str, Any]]] = None


@alerting_router.post("/test")
async def send_test(body: TestIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Sends ONE test message, marked [TEST], for a level (global, feature/{id} or rule/{id}): to `recipients` when
    given (so a list can be tried before it is saved), else to the receivers in force for that level, with the
    template and sender in force. Returns {subject, results [{to, type, via, ok, error}], skipped} - a receiver that
    could not be reached is listed with the reason; nothing is reported as sent that was not. 400 when there is no
    receiver. Admin only; in the history marked as a test."""
    sid = await _scope(db, body.kind, body.scope_id)
    pols = await S.policies(db)
    feature, rule = (sid if body.kind == "feature" else "capacity"), {"severity": 4, "name": "Test alert", "technique": ""}
    rid = "TEST-ALERT"
    if body.kind == "rule":
        if sid.startswith("CUSTOM-"):
            c = await db.get(AlertMetricRules, int(sid[7:]))
            feature, rule, rid = c.feature, {"severity": c.severity, "name": c.name, "technique": ""}, sid
        else:
            d = (await db.execute(select(DetectionRules).where(DetectionRules.rule_id == sid))).scalars().first()
            feature, rule, rid = K.feature_of(d.category), {"severity": d.severity, "name": d.name, "technique": d.technique or ""}, sid
    rec = await _clean_recipients(db, body.recipients) if body.recipients is not None else S.resolve(pols, sid if body.kind == "rule" else "", feature)["recipients"]
    if not rec:
        raise HTTPException(400, "There is no receiver to send a test to. Choose one first.")
    res = await S.deliver(rid, {**rule, "category": feature}, "test-machine", "test", f"This is a test of the alert settings, sent by {user.get('email')}. Nothing happened.",
                          category=feature, test_to=rec, actor=user.get("email"))
    await audit(db, request, action="alerting.test", actor=user, target_type="alert_policy", target_id=f"{body.kind}:{sid}" if sid else body.kind,
                detail={"receivers": len(res.get("results") or []), "ok": sum(1 for r in res.get("results") or [] if r.get("ok"))})
    return ok({"subject": res.get("subject"), "results": res.get("results") or [], "skipped": res.get("skipped")},
              "Test sent" if any(r.get("ok") for r in res.get("results") or []) else "The test could not be sent")


@alerting_router.get("/deliveries")
async def deliveries(limit: int = Query(100, ge=1, le=500), feature: Optional[str] = Query(None, max_length=30), rule_id: Optional[str] = Query(None, max_length=80),
                     db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The delivery history, newest first: for every alert since 9.18 {at, rule_id, feature, agent, entity, severity,
    subject, test, skipped (why nothing was sent), results [{to, type, via, ok, error}]}. Filters: feature, rule_id."""
    q = select(AlertDeliveries).order_by(desc(AlertDeliveries.id)).limit(limit)
    if feature:
        q = q.where(AlertDeliveries.feature == feature)
    if rule_id:
        q = q.where(AlertDeliveries.rule_id == rule_id)
    rows = (await db.execute(q)).scalars().all()
    return ok([{"id": r.id, "at": r.at.isoformat(), "rule_id": r.rule_id, "feature": r.feature, "agent": r.agent, "entity": r.entity, "severity": r.severity,
                "subject": r.subject, "test": r.test, "skipped": r.skipped, "results": r.results or []} for r in rows])
