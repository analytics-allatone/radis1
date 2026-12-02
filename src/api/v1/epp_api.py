"""v9.20.0 - Endpoint protection API: overview, detections (+ Mitigate), policies, rules, hash blocklist,
exclusions, machines. Everything under /epp. Reading needs the "Endpoint protection" right (read); changing a
policy, rule, blocklist or exclusion needs write; Mitigate also needs write on Response actions.
"""
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from auth import rbac
from auth.jwt_auth import verify_token
from auth.rbac import Principal, require
from db.db import get_async_db
from epp import rules as R
from epp import service as S
from models.agent_model import AgentGroups, Agents
from models.epp_model import EppDetections, EppExclusions, EppHashes, EppPolicies, EppPolicyVersions, EppRules
from schemas.v1.standard_schema import standard_success_response as ok_
from utils.audit import audit

epp_router = APIRouter(prefix="/epp")
UTC = timezone.utc
MOD = "xdr-protect"
STATUSES = ("new", "investigating", "resolved", "false_positive")
# folders every user can write to: excluding them would give malware a place to hide
OPEN_FOLDERS = re.compile(r"^(/tmp|/var/tmp|/dev/shm|/home|/|c:|c:\\users|c:\\users\\public(\\.*)?|c:\\windows\\temp|.*\\downloads|.*/downloads|.*\\appdata\\local\\temp|c:\\programdata)[\\/]*$", re.I)


def ok(data, message="ok"):
    return ok_(data=data, message=message)


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "unknown"


async def _visible_agents(db: AsyncSession, p: Principal) -> Optional[list[str]]:
    """None = every agent; otherwise the names this user may see."""
    if p.agent_mode == "all":
        return None
    names = [a for (a,) in (await db.execute(select(Agents.agent_name))).all()]
    return [n for n in names if rbac.can_see_agent(p, n)]


# ── overview ─────────────────────────────────────────────────────────────────
@epp_router.get("/overview")
async def overview(days: int = Query(14, ge=1, le=90), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                   p: Principal = Depends(require(MOD, "read"))):
    """The numbers of the overview for the last `days`: detections (total, handled by the agents themselves, open,
    open critical, oldest open), mean seconds from detection to response, detections per day by severity, by engine,
    machines with open detections, and protection coverage (machines per state). Limited to the user's machines. v9.20.0."""
    names = await _visible_agents(db, p)
    data = await S.overview(db, days, names)
    cov: dict[str, int] = {}
    for m in await S.machines(db, names):
        cov[m["state"]] = cov.get(m["state"], 0) + 1
    data["coverage"] = cov
    data["machines"] = sum(cov.values())
    return ok(data)


# ── detections ───────────────────────────────────────────────────────────────
@epp_router.get("/detections")
async def detections(status: Optional[str] = Query(None, description="open | new | investigating | resolved | false_positive"),
                     severity: Optional[str] = Query(None, max_length=16), engine: Optional[str] = Query(None, max_length=16),
                     agent: Optional[str] = Query(None, max_length=255), q: Optional[str] = Query(None, max_length=200),
                     limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                     db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "read"))):
    """Findings of the agents, newest first, with filters (`status=open` means new + investigating; `q` searches
    file, rule, machine and hash). Returns {detections, count}. Limited to the user's machines. v9.20.0."""
    D = EppDetections
    where = []
    if status == "open":
        where.append(D.status.in_(S.OPEN))
    elif status:
        if status not in STATUSES:
            raise HTTPException(400, "status is open, " + ", ".join(STATUSES))
        where.append(D.status == status)
    if severity:
        where.append(D.severity == severity.lower())
    if engine:
        where.append(D.engine == engine.lower())
    if agent:
        where.append(D.agent_name == agent)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append(or_(D.file_path.ilike(like), D.rule_name.ilike(like), D.agent_name.ilike(like), D.file_sha256.ilike(like)))
    names = await _visible_agents(db, p)
    if names is not None:
        where.append(D.agent_name.in_(names))
    count = (await db.execute(select(func.count()).select_from(D).where(*where))).scalar() or 0
    rows = (await db.execute(select(D).where(*where).order_by(desc(D.timestamp), desc(D.id)).limit(limit).offset(offset))).scalars().all()
    return ok({"detections": [S.detection_view(d) for d in rows], "count": int(count)})


async def _detection(db: AsyncSession, p: Principal, did: int) -> EppDetections:
    d = await db.get(EppDetections, did)
    if d is None:
        raise HTTPException(404, "no such detection")
    rbac.ensure_agent(p, d.agent_name)
    return d


@epp_router.get("/detections/{did}")
async def detection(did: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "read"))):
    """One detection with its evidence: the finding, where else in the fleet the same file hash was found, and the
    response actions taken on that machine from 5 minutes before it to 24 hours after. 404 unknown. v9.20.0."""
    from models.response_model import ResponseActions
    d = await _detection(db, p, did)
    seen = []
    if d.file_sha256:
        seen = [{"agent_name": a, "count": c} for a, c in (await db.execute(
            select(EppDetections.agent_name, func.count()).where(EppDetections.file_sha256 == d.file_sha256).group_by(EppDetections.agent_name))).all()]
    ra = (await db.execute(select(ResponseActions).where(ResponseActions.agent_name == d.agent_name, ResponseActions.ts >= d.timestamp - timedelta(minutes=5),
                                                         ResponseActions.ts <= d.timestamp + timedelta(hours=24)).order_by(ResponseActions.ts).limit(40))).scalars().all()
    blocked = bool(d.file_sha256 and (await db.execute(select(EppHashes.id).where(EppHashes.sha256 == d.file_sha256.lower()))).scalar())
    return ok({**S.detection_view(d), "seen_on": seen, "on_blocklist": blocked,
               "responses": [{"ts": r.ts.isoformat() if r.ts else None, "kind": r.kind, "actor": r.actor, "result": r.result, "summary": r.summary} for r in ra]})


class DetectionPatch(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=200)
    status: Optional[str] = Field(None, max_length=16)
    owner: Optional[str] = Field(None, max_length=255, description='"" clears the owner; "me" = the caller')
    note: Optional[str] = Field(None, max_length=4000)


@epp_router.patch("/detections")
async def detections_update(body: DetectionPatch, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                            p: Principal = Depends(require(MOD, "write"))):
    """Change the handling of one or several detections: status (new, investigating, resolved, false_positive),
    owner ("me" = yourself, "" = nobody) and the analyst note. Taking a detection that is new sets it to
    investigating. Audited as `epp.detection.update`. 400 bad status, 403 a machine outside your scope. v9.20.0."""
    if body.status is not None and body.status not in STATUSES:
        raise HTTPException(400, "status is " + ", ".join(STATUSES))
    rows = (await db.execute(select(EppDetections).where(EppDetections.id.in_(body.ids)))).scalars().all()
    for d in rows:
        rbac.ensure_agent(p, d.agent_name)
    me = _who(user)
    for d in rows:
        if body.owner is not None:
            d.owner = me if body.owner == "me" else (body.owner or None)
            if d.owner and d.status == "new" and body.status is None:
                d.status = "investigating"
        if body.note is not None:
            d.note = body.note or None
        if body.status is not None and body.status != d.status:
            d.status = body.status
            d.handled_by, d.handled_at = (me, datetime.now(UTC)) if body.status in ("resolved", "false_positive") else (None, None)
    await audit(db, request, action="epp.detection.update", actor=user, target_type="epp_detection", target_id=",".join(str(d.id) for d in rows)[:200],
                detail={"status": body.status, "owner": body.owner, "note": body.note is not None, "count": len(rows)}, commit=False)
    await db.commit()
    return ok({"updated": len(rows), "detections": [S.detection_view(d) for d in rows]}, f"{len(rows)} detection(s) updated")


class MitigateIn(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=50)
    actions: list[str] = Field(..., min_length=1)
    reason: Optional[str] = Field(None, max_length=500)
    isolate_minutes: int = Field(240, ge=15, le=10080)


@epp_router.post("/mitigate")
async def mitigate(body: MitigateIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                   p: Principal = Depends(require(MOD, "write")), _r: Principal = Depends(require("response", "write"))):
    """Several response actions on one or several detections in one step. `actions` is any of: kill (the process of
    the detection, or every process running the file), quarantine (the file), blocklist (the file's hash, for every
    machine), isolate (the machine; it releases itself after `isolate_minutes`), resolve. They run in that order;
    one failing does not stop the rest. Returns per detection a list of {action, ok, text}. Each agent command is
    recorded as a response action and the whole call is audited as `epp.mitigate`. Needs write on Endpoint
    protection and on Response actions; 403 for a machine outside your scope; 400 unknown action. v9.20.0."""
    from utils.mqtt_utils import mqtt_request
    bad = [a for a in body.actions if a not in S.ACTIONS]
    if bad:
        raise HTTPException(400, f"unknown action {bad[0]!r}; choose from " + ", ".join(S.ACTIONS))
    rows = (await db.execute(select(EppDetections).where(EppDetections.id.in_(body.ids)).order_by(EppDetections.id))).scalars().all()
    if not rows:
        raise HTTPException(404, "no such detection")
    for d in rows:
        rbac.ensure_agent(p, d.agent_name)
    out, push, isolated = [], False, set()
    for d in rows:
        acts = [a for a in body.actions if not (a == "isolate" and d.agent_name in isolated)]
        res = await S.mitigate(db, d, acts, body.reason, _who(user), mqtt_request, body.isolate_minutes)
        if any(r["action"] == "isolate" and r["ok"] for r in res):
            isolated.add(d.agent_name)
        push = push or any(r.pop("push", False) for r in res)
        out.append({"id": d.id, "agent_name": d.agent_name, "results": res, "detection": S.detection_view(d)})
    done = sum(1 for o in out for r in o["results"] if r["ok"])
    failed = sum(1 for o in out for r in o["results"] if not r["ok"])
    await audit(db, request, action="epp.mitigate", actor=user, target_type="epp_detection", target_id=",".join(str(d.id) for d in rows)[:200],
                detail={"actions": body.actions, "reason": body.reason, "done": done, "failed": failed}, outcome="success" if not failed else "fail", commit=False)
    await db.commit()
    if push:
        S.schedule_push()
    return ok({"results": out, "done": done, "failed": failed}, f"{done} action(s) done" + (f", {failed} failed" if failed else ""))


# ── policies ─────────────────────────────────────────────────────────────────
class PolicyIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: Optional[str] = Field(None, max_length=400)
    mode: str = Field("audit", max_length=8)
    settings: dict[str, Any] = Field(default_factory=dict)
    group_ids: list[int] = Field(default_factory=list)


async def _check_policy(db: AsyncSession, body: PolicyIn, me: Optional[EppPolicies]) -> dict:
    if body.mode not in ("off", "audit", "protect"):
        raise HTTPException(400, "mode is off, audit or protect")
    try:
        settings = R.clean_settings(body.settings)
    except R.RuleError as e:
        raise HTTPException(400, str(e))
    name = body.name.strip()
    clash = (await db.execute(select(EppPolicies).where(func.lower(EppPolicies.name) == name.lower()))).scalars().first()
    if clash is not None and (me is None or clash.id != me.id):
        raise HTTPException(409, f"a policy named {name!r} exists already")
    gids = sorted(set(body.group_ids))
    if me is not None and me.is_default and gids:
        raise HTTPException(400, "the Default policy applies to every machine without another policy; it has no groups")
    if gids:
        known = {g for (g,) in (await db.execute(select(AgentGroups.id).where(AgentGroups.id.in_(gids)))).all()}
        if known != set(gids):
            raise HTTPException(400, "one of the groups does not exist")
        for other in (await db.execute(select(EppPolicies))).scalars().all():
            if (me is None or other.id != me.id) and set(other.group_ids or []) & set(gids):
                raise HTTPException(409, f"a group is already in the policy {other.name!r}; a group can have one policy")
    return {"name": name, "settings": settings, "group_ids": gids}


@epp_router.get("/policies")
async def policies(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "read"))):
    """Every policy with its settings, mode (off / audit / protect), groups and number of machines, plus the agent
    groups to choose from and whether the caller may change them. The Default policy is created on first use with
    mode off. v9.20.0."""
    await S.ensure_seed(db)
    rows = (await db.execute(select(EppPolicies).order_by(desc(EppPolicies.is_default), EppPolicies.name))).scalars().all()
    groups = (await db.execute(select(AgentGroups.id, AgentGroups.group_name).order_by(AgentGroups.group_name))).all()
    per_group = dict((await db.execute(select(Agents.group_id, func.count()).group_by(Agents.group_id))).all())
    total = sum(per_group.values())
    out, claimed = [], 0
    for r in rows:
        v = S.policy_view(r)
        if not r.is_default:
            v["machines"] = sum(per_group.get(g, 0) for g in v["group_ids"])
            claimed += v["machines"]
        out.append(v)
    for v in out:
        if v["is_default"]:
            v["machines"] = total - claimed
    return ok({"policies": out, "groups": [{"id": i, "name": n, "machines": per_group.get(i, 0)} for i, n in groups],
               "can_edit": p.can(MOD, "write"), "yara_on_server": R.YARA_AVAILABLE})


@epp_router.post("/policies", status_code=201)
async def policy_create(body: PolicyIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                        p: Principal = Depends(require(MOD, "write"))):
    """Create a policy for some agent groups. A group can be in one policy only (409). Audited as
    `epp.policy.create`; the machines of its groups receive it in the background. 400 bad settings / mode. v9.20.0."""
    c = await _check_policy(db, body, None)
    row = EppPolicies(name=c["name"], description=body.description, mode=body.mode, settings=c["settings"], group_ids=c["group_ids"], version=1,
                      is_default=False, updated_by=_who(user))
    db.add(row)
    await db.flush()
    await S.save_version(db, row, "created", _who(user))
    await audit(db, request, action="epp.policy.create", actor=user, target_type="epp_policy", target_id=str(row.id), detail={"name": row.name, "mode": row.mode}, commit=False)
    await db.commit()
    S.schedule_push()
    return ok(S.policy_view(row), "Policy created")


@epp_router.put("/policies/{pid}")
async def policy_update(pid: int, body: PolicyIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                        p: Principal = Depends(require(MOD, "write"))):
    """Save a policy: name, mode, settings, groups. The version goes up by one and the old state stays in the
    history. Audited as `epp.policy.update` with what changed; the agents receive it in the background. 404 unknown,
    409 name or group clash, 400 bad settings. v9.20.0."""
    row = await db.get(EppPolicies, pid)
    if row is None:
        raise HTTPException(404, "no such policy")
    c = await _check_policy(db, body, row)
    old = S.policy_view(row)
    row.name, row.description, row.mode, row.settings, row.group_ids = c["name"], body.description, body.mode, c["settings"], c["group_ids"]
    new = S.policy_view(row)
    summary = S.describe_change(old, new)
    if summary == "saved without changes":
        return ok(new, "Nothing changed")
    row.version, row.updated_by, row.updated_at = (row.version or 1) + 1, _who(user), datetime.now(UTC)
    await S.save_version(db, row, summary, _who(user))
    await audit(db, request, action="epp.policy.update", actor=user, target_type="epp_policy", target_id=str(row.id), detail={"name": row.name, "changes": summary}, commit=False)
    await db.commit()
    S.schedule_push()
    return ok(S.policy_view(row), f"Saved as version {row.version}. It is being sent to the agents.")


@epp_router.delete("/policies/{pid}")
async def policy_delete(pid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                        p: Principal = Depends(require(MOD, "write"))):
    """Delete a policy; its machines fall back to the Default policy. The Default policy cannot be deleted (400).
    Audited as `epp.policy.delete`. v9.20.0."""
    row = await db.get(EppPolicies, pid)
    if row is None:
        raise HTTPException(404, "no such policy")
    if row.is_default:
        raise HTTPException(400, "the Default policy cannot be deleted; set its mode to off instead")
    await db.execute(delete(EppExclusions).where(EppExclusions.policy_id == pid))
    await audit(db, request, action="epp.policy.delete", actor=user, target_type="epp_policy", target_id=str(pid), detail={"name": row.name}, commit=False)
    await db.delete(row)
    await db.commit()
    S.schedule_push()
    return ok({"deleted": pid}, "Policy deleted; its machines use the Default policy now")


@epp_router.get("/policies/{pid}/versions")
async def policy_versions(pid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "read"))):
    """The saved versions of a policy, newest first: who, when, what changed. v9.20.0."""
    rows = (await db.execute(select(EppPolicyVersions).where(EppPolicyVersions.policy_id == pid).order_by(desc(EppPolicyVersions.version)).limit(100))).scalars().all()
    return ok({"versions": [{"version": v.version, "mode": v.mode, "summary": v.summary, "changed_by": v.changed_by,
                             "changed_at": v.changed_at.isoformat() if v.changed_at else None} for v in rows]})


@epp_router.post("/policies/{pid}/versions/{version}/restore")
async def policy_restore(pid: int, version: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                         p: Principal = Depends(require(MOD, "write"))):
    """Put an earlier version of a policy back (mode and settings; name and groups stay). It is saved as a new
    version. Audited as `epp.policy.restore`. 404 unknown policy or version. v9.20.0."""
    row = await db.get(EppPolicies, pid)
    ver = (await db.execute(select(EppPolicyVersions).where(EppPolicyVersions.policy_id == pid, EppPolicyVersions.version == version))).scalars().first()
    if row is None or ver is None:
        raise HTTPException(404, "no such policy version")
    row.mode, row.settings = ver.mode, ver.settings
    row.version, row.updated_by, row.updated_at = (row.version or 1) + 1, _who(user), datetime.now(UTC)
    await S.save_version(db, row, f"version {version} put back", _who(user))
    await audit(db, request, action="epp.policy.restore", actor=user, target_type="epp_policy", target_id=str(pid), detail={"restored": version, "as": row.version}, commit=False)
    await db.commit()
    S.schedule_push()
    return ok(S.policy_view(row), f"Version {version} is back, saved as version {row.version}")


@epp_router.get("/policies/{pid}/audit-preview")
async def policy_audit_preview(pid: int, days: int = Query(14, ge=1, le=90), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                               p: Principal = Depends(require(MOD, "read"))):
    """Before switching a policy to Protect: how many detections of the last `days` on its machines were only
    reported (the agent would have acted on them), and how many of those were later marked false positive. v9.20.0."""
    row = await db.get(EppPolicies, pid)
    if row is None:
        raise HTTPException(404, "no such policy")
    names = [m["agent_name"] for m in await S.machines(db, None) if m["policy_id"] == pid]
    D = EppDetections
    base = [D.agent_name.in_(names or [""]), D.timestamp >= datetime.now(UTC) - timedelta(days=days), D.action == "detected", D.engine != "heuristic"]
    n = (await db.execute(select(func.count()).select_from(D).where(*base))).scalar() or 0
    fp = (await db.execute(select(func.count()).select_from(D).where(*base, D.status == "false_positive"))).scalar() or 0
    return ok({"days": days, "machines": len(names), "would_have_acted": int(n), "false_positives": int(fp)})


# ── rules ────────────────────────────────────────────────────────────────────
class RuleIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    kind: str = Field(..., max_length=8)
    severity: int = Field(4, ge=1, le=5)
    body: str = Field(..., max_length=R.MAX_BODY)
    enabled: bool = True


def _rule_view(r: EppRules, hits: dict, fps: dict) -> dict:
    key = f"RULE-{r.id}"
    return {"id": r.id, "name": r.name, "kind": r.kind, "severity": r.severity, "body": r.body, "enabled": bool(r.enabled), "builtin": bool(r.builtin),
            "source": r.source, "created_by": r.created_by, "hits": int(hits.get(key, 0)), "false_positives": int(fps.get(key, 0))}


@epp_router.get("/rules")
async def rules(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "read"))):
    """Every scan rule (pattern and YARA) with its detections and false positives of the last 30 days, and whether
    the RADIS server itself can check YARA syntax. v9.20.0."""
    await S.ensure_seed(db)
    since = datetime.now(UTC) - timedelta(days=30)
    D = EppDetections
    hits = dict((await db.execute(select(D.rule_id, func.count()).where(D.timestamp >= since).group_by(D.rule_id))).all())
    fps = dict((await db.execute(select(D.rule_id, func.count()).where(D.timestamp >= since, D.status == "false_positive").group_by(D.rule_id))).all())
    rows = (await db.execute(select(EppRules).order_by(desc(EppRules.builtin), EppRules.name))).scalars().all()
    return ok({"rules": [_rule_view(r, hits, fps) for r in rows], "yara_on_server": R.YARA_AVAILABLE, "can_edit": p.can(MOD, "write")})


class RuleTestIn(BaseModel):
    kind: str = Field(..., max_length=8)
    body: str = Field(..., max_length=R.MAX_BODY)
    sample: str = Field("", max_length=200_000)
    file_name: str = Field("", max_length=255)


@epp_router.post("/rules/test")
async def rule_test(body: RuleTestIn, user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "read"))):
    """Check a rule and try it on a pasted sample, without saving it or sending it anywhere. Returns {valid, error}
    and, when valid, {matched, strings_found, strings_total, note}. A YARA rule can only be tried when the RADIS
    server has the YARA module (`matched` is null otherwise). v9.20.0."""
    try:
        return ok(R.test_rule(body.kind, body.body, body.sample.encode("utf-8"), body.file_name))
    except R.RuleError as e:
        return ok({"valid": False, "error": str(e)}, "The rule is not valid")


def _validate(kind: str, body: str) -> dict:
    try:
        return R.validate(kind, body)
    except R.RuleError as e:
        raise HTTPException(400, str(e))


@epp_router.post("/rules", status_code=201)
async def rule_create(body: RuleIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                      p: Principal = Depends(require(MOD, "write"))):
    """Add a scan rule. kind pattern: JSON {strings: [{text|hex|regex}], condition: any|all|N, nocase, extensions};
    kind yara: YARA source. 400 says what is wrong with the rule in words. Audited as `epp.rule.create`; the agents
    receive it in the background. v9.20.0."""
    v = _validate(body.kind, body.body)
    row = EppRules(name=body.name.strip(), kind=body.kind, severity=body.severity, body=v["body"], enabled=body.enabled, builtin=False,
                   source="Yours", created_by=_who(user))
    db.add(row)
    await db.flush()
    await audit(db, request, action="epp.rule.create", actor=user, target_type="epp_rule", target_id=str(row.id), detail={"name": row.name, "kind": row.kind}, commit=False)
    await db.commit()
    S.schedule_push()
    return ok(_rule_view(row, {}, {}), "Rule saved" + ("" if v["checked"] == "server" else ". YARA is not installed on the RADIS server: the agents check it when they receive it"))


@epp_router.put("/rules/{rid}")
async def rule_update(rid: int, body: RuleIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                      p: Principal = Depends(require(MOD, "write"))):
    """Change a rule. A built-in rule can only be switched on / off and have its severity changed (its text is kept).
    Audited as `epp.rule.update`. 404 unknown, 400 invalid rule. v9.20.0."""
    row = await db.get(EppRules, rid)
    if row is None:
        raise HTTPException(404, "no such rule")
    if not row.builtin:
        if body.kind != row.kind:
            raise HTTPException(400, "the kind of a rule cannot be changed; add a new rule")
        row.name, row.body = body.name.strip(), _validate(row.kind, body.body)["body"]
    row.severity, row.enabled, row.updated_at = body.severity, body.enabled, datetime.now(UTC)
    await audit(db, request, action="epp.rule.update", actor=user, target_type="epp_rule", target_id=str(rid), detail={"name": row.name, "enabled": row.enabled}, commit=False)
    await db.commit()
    S.schedule_push()
    return ok(_rule_view(row, {}, {}), "Rule saved")


@epp_router.delete("/rules/{rid}")
async def rule_delete(rid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                      p: Principal = Depends(require(MOD, "write"))):
    """Delete one of your rules. Built-in rules cannot be deleted, only switched off (400). Audited as
    `epp.rule.delete`. v9.20.0."""
    row = await db.get(EppRules, rid)
    if row is None:
        raise HTTPException(404, "no such rule")
    if row.builtin:
        raise HTTPException(400, "a built-in rule cannot be deleted; switch it off instead")
    await audit(db, request, action="epp.rule.delete", actor=user, target_type="epp_rule", target_id=str(rid), detail={"name": row.name}, commit=False)
    await db.delete(row)
    await db.commit()
    S.schedule_push()
    return ok({"deleted": rid}, "Rule deleted")


class YaraImportIn(BaseModel):
    text: str = Field(..., min_length=1, max_length=2_000_000)
    file_name: str = Field("rules.yar", max_length=200)
    dry_run: bool = True


@epp_router.post("/rules/import-yara")
async def rules_import_yara(body: YaraImportIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                            p: Principal = Depends(require(MOD, "write"))):
    """Import a .yar file. Every rule is checked alone; with `dry_run` (default) the answer only lists the valid
    rules and the ones with errors. Without it the valid rules that do not exist yet (by name) are added, switched
    OFF, so they can be enabled one by one. Audited as `epp.rule.import`. v9.20.0."""
    parts = R.split_yara(body.text)
    if not parts:
        raise HTTPException(400, "no YARA rule was found in this text (a rule starts with: rule Name { ... })")
    have = {n.lower() for (n,) in (await db.execute(select(EppRules.name).where(EppRules.kind == "yara"))).all()}
    good, errors, dup = [], [], []
    for part in parts[:2000]:
        try:
            R.validate("yara", part["body"])
        except R.RuleError as e:
            errors.append({"name": part["name"], "error": str(e)[:300]})
            continue
        (dup if part["name"].lower() in have else good).append(part)
    added = 0
    if not body.dry_run:
        for part in good:
            db.add(EppRules(name=part["name"], kind="yara", severity=4, body=part["body"], enabled=False, builtin=False,
                            source=f"Imported: {body.file_name}"[:200], created_by=_who(user)))
            added += 1
        await audit(db, request, action="epp.rule.import", actor=user, target_type="epp_rule", target_id=body.file_name[:200],
                    detail={"added": added, "errors": len(errors), "existing": len(dup)}, commit=False)
        await db.commit()
    return ok({"valid": [g["name"] for g in good], "existing": [d["name"] for d in dup], "errors": errors, "added": added,
               "checked_by": "server" if R.YARA_AVAILABLE else "agents"},
              f"{added} rule(s) imported, switched off" if not body.dry_run else f"{len(good)} rule(s) can be imported")


# ── hash blocklist ───────────────────────────────────────────────────────────
class HashesIn(BaseModel):
    hashes: list[str] = Field(..., min_length=1, max_length=5000, description='"<sha256>" or "<sha256>,<name>" per entry')
    name: Optional[str] = Field(None, max_length=255)


@epp_router.get("/hashes")
async def hashes(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "read"))):
    """Your hash blocklist, newest first, and how many malicious file hashes the threat-intelligence feeds add to
    it for the agents. v9.20.0."""
    rows = (await db.execute(select(EppHashes).order_by(desc(EppHashes.id)).limit(5000))).scalars().all()
    shared = await S._shared(db)
    return ok({"hashes": [{"id": h.id, "sha256": h.sha256, "name": h.name, "source": h.source, "added_by": h.added_by,
                           "added_at": h.added_at.isoformat() if h.added_at else None} for h in rows],
               "from_feeds": max(len(shared["hashes"]) - len(rows), 0), "can_edit": p.can(MOD, "write")})


@epp_router.post("/hashes", status_code=201)
async def hashes_add(body: HashesIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                     p: Principal = Depends(require(MOD, "write"))):
    """Add SHA-256 hashes to the blocklist (one, or a pasted / uploaded list; "hash,name" per line is accepted).
    Returns how many were added, were there already, or are not a SHA-256. Audited as `epp.hash.add`; the agents
    receive the list in the background. v9.20.0."""
    have = {h for (h,) in (await db.execute(select(EppHashes.sha256))).all()}
    added, existing, invalid = 0, 0, []
    for line in body.hashes:
        sha, _, name = line.strip().partition(",")
        sha = sha.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            if line.strip():
                invalid.append(line.strip()[:80])
            continue
        if sha in have:
            existing += 1
            continue
        have.add(sha)
        db.add(EppHashes(sha256=sha, name=(name.strip() or body.name or None), source="manual" if len(body.hashes) == 1 else "import", added_by=_who(user)))
        added += 1
    if not added and invalid and not existing:
        raise HTTPException(400, "no SHA-256 found: a SHA-256 is 64 hex characters")
    await audit(db, request, action="epp.hash.add", actor=user, target_type="epp_hash", target_id=str(added), detail={"added": added, "existing": existing, "invalid": len(invalid)}, commit=False)
    await db.commit()
    if added:
        S.schedule_push()
    return ok({"added": added, "existing": existing, "invalid": invalid[:50]}, f"{added} hash(es) added" + (f", {len(invalid)} not a SHA-256" if invalid else ""))


@epp_router.delete("/hashes/{hid}")
async def hash_delete(hid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                      p: Principal = Depends(require(MOD, "write"))):
    """Take a hash off the blocklist. Audited as `epp.hash.delete`. 404 unknown. v9.20.0."""
    row = await db.get(EppHashes, hid)
    if row is None:
        raise HTTPException(404, "no such hash")
    await audit(db, request, action="epp.hash.delete", actor=user, target_type="epp_hash", target_id=row.sha256, detail={"name": row.name}, commit=False)
    await db.delete(row)
    await db.commit()
    S.schedule_push()
    return ok({"deleted": hid}, "Hash removed from the blocklist")


# ── exclusions ───────────────────────────────────────────────────────────────
class ExclusionIn(BaseModel):
    kind: str = Field(..., max_length=8)
    value: str = Field(..., min_length=1, max_length=1024)
    policy_id: Optional[int] = None
    reason: str = Field(..., min_length=3, max_length=500)
    expires_days: Optional[int] = Field(None, ge=1, le=3650)


@epp_router.get("/exclusions")
async def exclusions(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "read"))):
    """Every exclusion (folder, file hash, process name) with its policy, reason, who added it and when it
    expires; expired ones are marked. v9.20.0."""
    rows = (await db.execute(select(EppExclusions).order_by(desc(EppExclusions.id)))).scalars().all()
    names = dict((await db.execute(select(EppPolicies.id, EppPolicies.name))).all())
    t = datetime.now(UTC)
    return ok({"exclusions": [{"id": e.id, "kind": e.kind, "value": e.value, "policy_id": e.policy_id, "policy_name": names.get(e.policy_id) if e.policy_id else None,
                               "reason": e.reason, "added_by": e.added_by, "added_at": e.added_at.isoformat() if e.added_at else None,
                               "expires_at": e.expires_at.isoformat() if e.expires_at else None, "expired": bool(e.expires_at and e.expires_at <= t)} for e in rows],
               "can_edit": p.can(MOD, "write")})


@epp_router.post("/exclusions", status_code=201)
async def exclusion_add(body: ExclusionIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                        p: Principal = Depends(require(MOD, "write"))):
    """Add an exclusion. kind path: a folder (absolute) the agents do not scan - folders every user can write to
    (/tmp, Downloads, Temp, a whole drive, all of /home or C:\\Users) are refused; kind hash: a SHA-256 never
    reported; kind process: a program name the ransomware response never kills. A reason is required.
    Audited as `epp.exclusion.add`. 400 says why a value is refused. v9.20.0."""
    v = body.value.strip()
    if body.kind == "path":
        if not (v.startswith("/") or re.match(r"^[A-Za-z]:\\", v)):
            raise HTTPException(400, "give the whole path of the folder, e.g. /opt/app/data/ or C:\\ProgramData\\Veeam\\")
        if OPEN_FOLDERS.match(v):
            raise HTTPException(400, "refused: every user can write to this folder, so malware could hide there. Exclude a specific sub-folder or a file hash instead.")
        if not v.endswith(("/", "\\")):
            v += "\\" if "\\" in v else "/"
    elif body.kind == "hash":
        v = v.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", v):
            raise HTTPException(400, "a SHA-256 is 64 hex characters")
    elif body.kind == "process":
        if "/" in v or "\\" in v or len(v) > 100:
            raise HTTPException(400, "give the program's file name only, e.g. rsync or veeamagent.exe")
        v = v.lower()
    else:
        raise HTTPException(400, "kind is path, hash or process")
    if body.policy_id is not None and await db.get(EppPolicies, body.policy_id) is None:
        raise HTTPException(400, "no such policy")
    row = EppExclusions(kind=body.kind, value=v, policy_id=body.policy_id, reason=body.reason.strip(), added_by=_who(user),
                        expires_at=datetime.now(UTC) + timedelta(days=body.expires_days) if body.expires_days else None)
    db.add(row)
    await db.flush()
    await audit(db, request, action="epp.exclusion.add", actor=user, target_type="epp_exclusion", target_id=str(row.id), detail={"kind": row.kind, "value": row.value, "reason": row.reason}, commit=False)
    await db.commit()
    S.schedule_push()
    return ok({"id": row.id, "value": row.value}, "Exclusion added")


@epp_router.delete("/exclusions/{eid}")
async def exclusion_delete(eid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                           p: Principal = Depends(require(MOD, "write"))):
    """Remove an exclusion. Audited as `epp.exclusion.delete`. 404 unknown. v9.20.0."""
    row = await db.get(EppExclusions, eid)
    if row is None:
        raise HTTPException(404, "no such exclusion")
    await audit(db, request, action="epp.exclusion.delete", actor=user, target_type="epp_exclusion", target_id=str(eid), detail={"kind": row.kind, "value": row.value}, commit=False)
    await db.delete(row)
    await db.commit()
    S.schedule_push()
    return ok({"deleted": eid}, "Exclusion removed")


# ── machines ─────────────────────────────────────────────────────────────────
@epp_router.get("/machines")
async def machines(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "read"))):
    """Every machine with its policy and state: off, audit, protect, out_of_date (the agent runs an older policy
    than the current one) or not_reported (no answer yet: offline or an agent before 9.20), plus what its agent
    reported (YARA available, rules loaded, rule errors, files checked) and its open detections. v9.20.0."""
    return ok({"machines": await S.machines(db, await _visible_agents(db, p))})


@epp_router.post("/machines/{agent_name}/push")
async def machine_push(agent_name: str, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: Principal = Depends(require(MOD, "write"))):
    """Send this machine its policy now and return what the agent answered ({delivered, result | error}).
    404 unknown agent. v9.20.0."""
    from utils.mqtt_utils import mqtt_request
    rbac.ensure_agent(p, agent_name)
    if (await db.execute(select(Agents.id).where(Agents.agent_name == agent_name))).scalar() is None:
        raise HTTPException(404, "agent not found")
    r = await S.push(db, agent_name, mqtt_request)
    return ok(r, "Policy delivered" if r.get("delivered") else f"Not delivered: {r.get('error')}")


class ScanIn(BaseModel):
    path: str = Field(..., min_length=1, max_length=1024)
    quarantine: bool = False


@epp_router.post("/machines/{agent_name}/scan")
async def machine_scan(agent_name: str, body: ScanIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: Principal = Depends(require(MOD, "write"))):
    """Scan a file or folder on the machine now (at most 2,000 files and 90 seconds). Findings are reported like any
    other detection and, with `quarantine`, files matching a hash / pattern / YARA rule are quarantined.
    Returns {ok, files, detections, truncated} or {ok: false, error}. Audited as `epp.scan`. 404 unknown agent. v9.20.0."""
    from utils.mqtt_utils import mqtt_request
    rbac.ensure_agent(p, agent_name)
    if (await db.execute(select(Agents.id).where(Agents.agent_name == agent_name))).scalar() is None:
        raise HTTPException(404, "agent not found")
    reply = await mqtt_request(agent_name, "epp_scan", {"path": body.path, "quarantine": body.quarantine}, timeout=110.0)
    res = reply.get("result") if isinstance(reply, dict) and isinstance(reply.get("result"), dict) else reply if isinstance(reply, dict) else None
    if not res or ("ok" not in res):
        res = {"ok": False, "error": "the agent did not answer (offline, or older than 9.20)"}
    await audit(db, request, action="epp.scan", actor=user, target_type="agent", target_id=agent_name,
                detail={"path": body.path, "quarantine": body.quarantine, "files": res.get("files"), "detections": len(res.get("detections") or [])},
                outcome="success" if res.get("ok") else "fail", commit=True)
    return ok(res, f"{res.get('files')} file(s) checked, {len(res.get('detections') or [])} detection(s)" if res.get("ok") else res.get("error"))
