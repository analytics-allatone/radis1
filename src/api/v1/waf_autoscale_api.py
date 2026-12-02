"""WAF → Admin → HA group → Scaling (v9.4): automatic scale-out / scale-in of WAF HA groups.

Console (JWT; RBAC module "waf"; every change admin only and audited):
    GET    /waf/autoscale/groups                         every group with its policy mode / state and last action
    GET    /waf/autoscale/groups/{id}                    one group: policy, nodes with origin, live metrics vs thresholds,
                                                         decision now, next evaluation, OCI readiness, running action
    PUT    /waf/autoscale/groups/{id}/policy             save the scaling policy (validated)
    POST   /waf/autoscale/groups/{id}/pause              {paused, reason} pause / resume automatic scaling
    POST   /waf/autoscale/groups/{id}/scale-out          {count 1|2, confirm} start a scale-out now
    POST   /waf/autoscale/groups/{id}/scale-in           {gateway_id?, confirm} start a scale-in now (drain → terminate)
    GET    /waf/autoscale/groups/{id}/actions            history of scaling actions and recommendations
    GET    /waf/autoscale/actions/{id}                   one action with its full step log

The engine is waf_engine/autoscale.py; node creation / removal reuse cloud/provision.py.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.waf_autoscale_model import WafScalingActions, WafScalingPolicies
from models.waf_gateway_model import WafGatewayGroups
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from waf_engine import autoscale as AS

waf_autoscale_router = APIRouter(prefix="/waf/autoscale")


def _iso(d: Optional[datetime]) -> Optional[str]:
    return d.isoformat() if d else None


def _admin(user: dict) -> None:
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can change WAF autoscaling")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


async def _group(db: AsyncSession, gid: int) -> WafGatewayGroups:
    g = await db.get(WafGatewayGroups, gid)
    if not g:
        raise HTTPException(404, "gateway group not found")
    return g


async def _policy(db: AsyncSession, gid: int) -> Optional[WafScalingPolicies]:
    return (await db.execute(select(WafScalingPolicies).where(WafScalingPolicies.group_id == gid))).scalars().first()


def action_out(a: WafScalingActions, full: bool = False) -> dict:
    """An action for the console: the step list with done / current / failed, and (full) the timeline."""
    if a.kind == "recommend":
        steps = [{"step": "recommended", "label": "Recommendation recorded (nothing changed)", "status": "done"}]
    else:
        defs = AS.OUT_STEPS if a.direction == "out" else AS.IN_STEPS
        order = [s for s, _ in defs]
        cur = a.step if a.step in order else None
        steps = []
        for s, lbl in defs:
            if a.state == "succeeded":
                status = "done"
            elif cur is None:
                status = "pending"
            elif order.index(s) < order.index(cur):
                status = "done"
            elif s == cur:
                status = "failed" if a.state == "failed" else "current"
            else:
                status = "pending"
            steps.append({"step": s, "label": lbl, "status": status})
    end = a.finished_at or datetime.now(timezone.utc)
    out = {"id": a.id, "group_id": a.group_id, "group_name": a.group_name, "direction": a.direction, "kind": a.kind,
           "trigger": a.trigger, "state": a.state, "step": a.step, "count": a.count, "nodes_before": a.nodes_before,
           "nodes_target": a.nodes_target, "reasons": a.reasons or [], "metrics": a.metrics or {},
           "gateway_names": a.gateway_names or [], "gateway_ids": a.gateway_ids or [], "job_ids": a.job_ids or [],
           "drain": a.drain, "advice": a.advice, "error": a.error, "created_by": a.created_by,
           "created_at": _iso(a.created_at), "finished_at": _iso(a.finished_at),
           "elapsed_s": int((end - a.created_at).total_seconds()) if a.created_at else None, "steps": steps,
           "last_message": (a.steps or [{}])[-1].get("message") if a.steps else None}
    if full:
        out["timeline"] = list(a.steps or [])
    return out


def _metric_meta() -> list[dict]:
    return [{"key": k, "label": lbl, "unit": unit, "max": mx} for k, (lbl, unit, mx) in AS.METRICS.items()]


def _member_out(m: dict) -> dict:
    role = {"manual": "manual", "guardlynx": "auto-created (console)", "autoscaler": "auto-created (autoscaler)"}[m["origin"]]
    if m.get("pool"):
        role = {"building": "warm pool (being built)", "parking": "warm pool (stopping)", "standby": "warm pool (stopped standby)",
                "waking": "warm pool (starting)"}.get(m["pool"], role)
    return {**m, "created_at": _iso(m.get("created_at")), "role": role}


# ── read ─────────────────────────────────────────────────────────────────────
@waf_autoscale_router.get("/groups")
async def list_groups(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Every WAF HA group with its scaling policy summary: enabled, mode (off / recommend /
    automatic) and the mode that really applies (automatic needs an OCI Network Load Balancer;
    a manual group gets recommendations), paused (+ reason), min / max nodes, the number of
    nodes, the last evaluation (decision, why it did not act) and the latest action."""
    groups = (await db.execute(select(WafGatewayGroups).order_by(WafGatewayGroups.name))).scalars().all()
    pols = {p.group_id: p for p in (await db.execute(select(WafScalingPolicies))).scalars().all()}
    out = []
    for g in groups:
        p = pols.get(g.id)
        pd = AS.policy_dict(p)
        oci = await AS.oci_state(db, g, pd)
        nodes = await AS.group_nodes(db, g)
        last = (await db.execute(select(WafScalingActions).where(WafScalingActions.group_id == g.id)
                                 .order_by(WafScalingActions.id.desc()).limit(1))).scalars().first()
        out.append({"id": g.id, "name": g.name, "mode": g.mode, "saved": p is not None, "enabled": pd["enabled"],
                    "policy_mode": pd["mode"], "effective_mode": AS.effective_mode(pd, oci["is_oci"]), "is_oci": oci["is_oci"],
                    "paused": bool(p.paused) if p else False, "paused_reason": p.paused_reason if p else None,
                    "min_nodes": pd["min_nodes"], "max_nodes": pd["max_nodes"], "nodes": nodes["nodes"],
                    "last_evaluation": p.last_evaluation if p else None, "last_eval_at": _iso(p.last_eval_at) if p else None,
                    "last_action": action_out(last) if last else None})
    return standard_success_response(data=out, message="autoscaling groups")


@waf_autoscale_router.get("/groups/{gid}")
async def get_group(gid: int, minutes: int = Query(AS.CHART_MINUTES, ge=10, le=180), db: AsyncSession = Depends(get_async_db),
                    user: dict = Depends(verify_token)):
    """The Scaling tab of one HA group: the saved policy (or the defaults with saved=false), the
    metric definitions, the group's nodes with their origin (manual / auto-created by the console
    / by the autoscaler) and live load, the per-minute metrics of the last `minutes` against the
    thresholds, the evaluation (which thresholds hold and for how long), the decision RADIS
    would take now and why it would not act (cooldown, paused, max, in-flight action, OCI not
    ready…), the scheduled minimum in force, when the next evaluation runs, the OCI readiness
    (automatic mode needs an ACTIVE Network Load Balancer, an account and a node template), the
    running action and the add-node command for manual groups. Raises 404."""
    grp = await _group(db, gid)
    row = await _policy(db, gid)
    now = datetime.now(timezone.utc)
    g = await AS.evaluate_group(db, grp, row, now)
    if minutes != AS.CHART_MINUTES:
        g["series"] = await AS.group_series(db, [m["id"] for m in g["nodes"]["members"] if not m["drain"]], minutes, now)
    oci, act, dec = g["oci"], g["activity"], g["decision"]
    pd = g["policy"]
    nxt = None
    if pd["enabled"] and pd["mode"] != "off":
        base = (row.last_eval_at if row and row.last_eval_at else now)
        nxt = max(now, base + timedelta(seconds=AS.EVAL_EVERY_S))
    recent = (await db.execute(select(WafScalingActions).where(WafScalingActions.group_id == gid)
                               .order_by(WafScalingActions.id.desc()).limit(10))).scalars().all()
    manual_cmd = None
    if not oci["is_oci"]:
        manual_cmd = AS.manual_advice(grp, g["nodes"], "out", 1, AS.control_url_hint(oci))
    data = {
        "group": {"id": grp.id, "name": grp.name, "mode": grp.mode, "virtual_ip": grp.virtual_ip, "site_ids": grp.site_ids},
        "saved": row is not None, "policy": pd, "defaults": AS.policy_dict(None), "metrics_meta": _metric_meta(),
        "paused": bool(row.paused) if row else False, "paused_reason": row.paused_reason if row else None,
        "paused_by": row.paused_by if row else None, "paused_at": _iso(row.paused_at) if row else None,
        "updated_by": row.updated_by if row else None, "updated_at": _iso(row.updated_at) if row else None,
        "effective_mode": dec["mode"],
        "nodes": [_member_out(m) for m in g["nodes"]["members"]],
        "counts": {k: g["nodes"][k] for k in ("nodes", "manual", "guardlynx", "online")},
        "pool": g["nodes"].get("pool") or {},
        "removable": [{"id": m["id"], "name": m["name"], "origin": m["origin"]} for m in g["removable"]],
        "series": g["series"], "evaluation": g["evaluation"], "decision": dec,
        "last_evaluation": row.last_evaluation if row else None, "last_eval_at": _iso(row.last_eval_at) if row else None,
        "next_eval_at": _iso(nxt), "eval_every_s": AS.EVAL_EVERY_S,
        "oci": {"is_oci": oci["is_oci"], "ready": oci["ready"], "reason": oci["reason"], "lb_state": oci["lb_state"],
                "account": oci["account"].name if oci.get("account") else None, "template": oci.get("template"),
                "shape": (oci.get("spec") or {}).get("shape"), "provider": oci.get("provider", "oci"),
                "provider_label": oci.get("provider_label", "Oracle Cloud")},
        "in_flight": act["in_flight"], "changes_last_hour": act["changes_last_hour"],
        "running": action_out(act["running"], full=True) if act["running"] else None,
        "recent": [action_out(a) for a in recent], "manual_command": manual_cmd,
        "loop": {"last_error": AS._state.get("last_error")},
        "timezones_hint": ["UTC", "Asia/Kolkata", "Asia/Dubai", "Europe/London", "America/New_York"],
    }
    return standard_success_response(data=data, message=f"scaling of {grp.name}")


# ── policy ───────────────────────────────────────────────────────────────────
class PolicyIn(BaseModel):
    enabled: bool = False
    mode: str = Field("recommend", description="off | recommend | automatic")
    min_nodes: int = 1
    max_nodes: int = 4
    metrics: Optional[dict] = Field(None, description='{"cpu_pct": {"out": 75, "in": 30}, ...} (null = off)')
    out_window_min: int = 5
    in_window_min: int = 15
    step_out: int = 1
    step_in: int = 1
    cooldown_out_min: int = 5
    cooldown_in_min: int = 15
    schedules: list = Field(default_factory=list, description='[{"days": [0,1,2,3,4], "start": "09:00", "end": "19:00", "min_nodes": 3}]')
    timezone: str = "UTC"
    max_changes_per_hour: int = 4
    protect_manual: bool = True
    scale_in_scope: str = "autoscaled"
    scale_in_pick: str = "newest"
    drain_timeout_s: int = 300
    drain_connections: int = 1
    account_id: Optional[int] = None
    warm_pool: int = Field(0, description="v9.5: stopped standby nodes kept ready (0-10, Oracle Cloud groups)")


@waf_autoscale_router.put("/groups/{gid}/policy")
async def save_policy(gid: int, body: PolicyIn, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Saves the group's scaling policy after validation (400 with the field and the reason:
    min <= max, scale-in threshold below scale-out, windows 1-60 min, step +1/+2 and -1,
    cooldowns, schedules with days / HH:MM / minimum <= max, IANA time zone, max node changes
    per hour, drain timeout 30-3600 s; an enabled recommend / automatic policy needs a scale-out
    threshold or a schedule; account_id must exist; v9.5 warm_pool 0-10 stopped standby nodes). Pausing is separate (POST …/pause). Admin
    only, audited with the changed fields. Raises 403 / 404 / 400."""
    _admin(user)
    grp = await _group(db, gid)
    try:
        pol = AS.validate_policy(body.model_dump())
    except AS.PolicyError as e:
        raise HTTPException(400, str(e)) from None
    if pol["account_id"]:
        from models.cloud_model import CloudAccounts
        if not await db.get(CloudAccounts, pol["account_id"]):
            raise HTTPException(400, "the chosen Oracle Cloud account does not exist")
    row = await _policy(db, gid)
    before = AS.policy_dict(row) if row else None
    if row is None:
        row = WafScalingPolicies(group_id=gid, created_by=_who(user))
        db.add(row)
    for k, v in pol.items():
        setattr(row, k, v)
    row.updated_by = _who(user)
    changed = {k: {"from": (before or {}).get(k), "to": v} for k, v in pol.items() if before is None or before.get(k) != v}
    await audit(db, request, action="waf.autoscale.policy.save", actor=user, target_type="waf_gateway_group", target_id=grp.name,
                detail={"created": before is None, "changed": changed}, commit=False)
    await db.commit()
    await db.refresh(row)
    oci = await AS.oci_state(db, grp, pol)
    msg = "scaling policy saved"
    if pol["enabled"] and pol["mode"] == "automatic" and not oci["is_oci"]:
        msg += " - this group has no OCI Network Load Balancer, so RADIS only recommends (with the install command)"
    elif pol["enabled"] and pol["mode"] == "automatic" and not oci["ready"]:
        msg += f" - automatic scale-out cannot act yet: {oci['reason']}"
    return standard_success_response(data={"policy": AS.policy_dict(row), "saved": True,
                                           "effective_mode": AS.effective_mode(AS.policy_dict(row), oci["is_oci"])}, message=msg)


class PauseIn(BaseModel):
    paused: bool
    reason: Optional[str] = Field(None, max_length=500)


@waf_autoscale_router.post("/groups/{gid}/pause")
async def pause(gid: int, body: PauseIn, request: Request, db: AsyncSession = Depends(get_async_db),
                user: dict = Depends(verify_token)):
    """Pauses (paused=true) or resumes automatic scaling of the group. A running action is not
    interrupted; while paused nothing new starts automatically (recommendations continue, the
    console buttons still work). Resume also clears a pause set by a failed action. Admin only,
    audited. Raises 404, 409 when the group has no saved policy."""
    _admin(user)
    grp = await _group(db, gid)
    row = await _policy(db, gid)
    if row is None:
        raise HTTPException(409, "save a scaling policy for this group first")
    was = bool(row.paused)
    row.paused = body.paused
    row.paused_by, row.paused_at = _who(user), datetime.now(timezone.utc)
    row.paused_reason = ((body.reason or "").strip() or f"paused by {_who(user)}") if body.paused else None
    await audit(db, request, action="waf.autoscale.pause" if body.paused else "waf.autoscale.resume", actor=user,
                target_type="waf_gateway_group", target_id=grp.name, detail={"was_paused": was, "reason": row.paused_reason},
                commit=False)
    await db.commit()
    return standard_success_response(data={"paused": row.paused, "paused_reason": row.paused_reason},
                                     message="automatic scaling paused" if body.paused else "automatic scaling resumed")


# ── scale now ────────────────────────────────────────────────────────────────
class ScaleOutIn(BaseModel):
    count: int = Field(1, ge=1, le=2)
    confirm: bool = Field(False, description="must be true (the console asks in the page first)")


class ScaleInIn(BaseModel):
    gateway_id: Optional[int] = Field(None, description="the node to remove (default: the policy's pick)")
    confirm: bool = Field(False, description="must be true (the console asks in the page first)")


async def _start(db: AsyncSession, request: Request, user: dict, grp: WafGatewayGroups, direction: str, count: int,
                 gateway_id: Optional[int] = None) -> dict:
    row = await _policy(db, grp.id)
    g = await AS.evaluate_group(db, grp, row)
    if g["activity"]["in_flight"]:
        raise HTTPException(409, f"{g['activity']['in_flight']} - wait until it finishes")
    oci, pd, n = g["oci"], g["policy"], g["nodes"]["nodes"]
    if not oci["is_oci"]:
        raise HTTPException(400, "this group has no OCI Network Load Balancer, so RADIS cannot add or remove its nodes. "
                                 + AS.manual_advice(grp, g["nodes"], direction, count, AS.control_url_hint(oci)))
    sched, _ = AS.scheduled_min(pd, datetime.now(timezone.utc))
    floor = max(pd["min_nodes"], sched or 0)
    if direction == "out":
        if not oci["ready"]:
            raise HTTPException(400, f"cannot create nodes: {oci['reason']}")
        if n + count > pd["max_nodes"]:
            raise HTTPException(409, f"the group has {n} node(s); +{count} would exceed its maximum of {pd['max_nodes']} "
                                     "(raise it in the policy first)")
    else:
        if n - count < floor:
            raise HTTPException(409, f"the group has {n} node(s); removing one would go below its "
                                     f"{'scheduled ' if sched and sched > pd['min_nodes'] else ''}minimum of {floor}")
        if gateway_id is not None:
            m = next((x for x in g["nodes"]["members"] if x["id"] == gateway_id), None)
            if m is None:
                raise HTTPException(404, "that gateway is not a node of this group")
            if m["origin"] == "manual":
                raise HTTPException(409, f"{m['name']} was not created by RADIS - it is never removed automatically "
                                         "(drain it and remove it by hand)")
            if m["job_state"] != "done" or not m["private_ip"]:
                raise HTTPException(409, f"{m['name']}'s node job is {m['job_state']} - only finished nodes can be removed")
        else:
            cand = AS.removable(g["nodes"], pd) or AS.removable(g["nodes"], {**pd, "scale_in_scope": "guardlynx"})
            if not cand:
                raise HTTPException(409, "no RADIS-created Oracle Cloud node of this group can be removed")
            gateway_id = cand[0]["id"]                     # the policy's pick, fixed now so the log names it
    dec = {"action": direction, "count": count, "trigger": "console",
           "reasons": [f"{'scale out' if direction == 'out' else 'scale in'} now, requested in the console by {_who(user)}"]}
    a = await AS.new_action(db, grp, pd, dec, g["evaluation"], "manual", _who(user), n, gateway_id=gateway_id)
    await audit(db, request, action=f"waf.autoscale.scale_{direction}", actor=user, target_type="waf_gateway_group",
                target_id=grp.name, detail={"action_id": a.id, "count": count, "gateway_id": gateway_id, "nodes_before": n},
                commit=False)
    await db.commit()
    await db.refresh(a)
    return action_out(a, full=True)


@waf_autoscale_router.post("/groups/{gid}/scale-out", status_code=201)
async def scale_out_now(gid: int, body: ScaleOutIn, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Scale out now: starts an action that creates 1-2 Oracle Cloud nodes from the group's
    template (VM, bootstrap, gateway online, sites deployed, NLB backend) — progress on the
    action within ~10 s. Ignores cooldowns / pause / metrics but never exceeds max_nodes.
    Requires confirm=true. Admin only, audited. Raises 400 (manual group — the message carries
    the install command; OCI not ready), 404, 409 (another action or node job in flight, max)."""
    _admin(user)
    if not body.confirm:
        raise HTTPException(400, "confirm=true is required (the console confirms in the page)")
    grp = await _group(db, gid)
    a = await _start(db, request, user, grp, "out", body.count)
    return standard_success_response(data=a, message=f"scale-out of {grp.name} started (action #{a['id']})")


@waf_autoscale_router.post("/groups/{gid}/scale-in", status_code=201)
async def scale_in_now(gid: int, body: ScaleInIn, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Scale in now: drains one RADIS-created Oracle Cloud node (the chosen one, else the
    policy's pick) in the Network Load Balancer, waits for its connections to close (or the drain
    timeout), removes its backends, terminates the VM with its boot volume and unregisters the
    gateway. Never removes a manual node, never goes below the minimum / scheduled minimum.
    Requires confirm=true. Admin only, audited. Raises 400 (manual group), 404, 409."""
    _admin(user)
    if not body.confirm:
        raise HTTPException(400, "confirm=true is required (the console confirms in the page)")
    grp = await _group(db, gid)
    a = await _start(db, request, user, grp, "in", 1, gateway_id=body.gateway_id)
    return standard_success_response(data=a, message=f"scale-in of {grp.name} started (action #{a['id']})")


# ── history ──────────────────────────────────────────────────────────────────
@waf_autoscale_router.get("/groups/{gid}/actions")
async def list_actions(gid: int, kind: Optional[str] = Query(None, pattern="^(automatic|manual|recommend)$"),
                       state: Optional[str] = Query(None, pattern="^(running|succeeded|failed|recommended)$"),
                       limit: int = Query(25, ge=1, le=200), offset: int = Query(0, ge=0),
                       db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """History of the group's scaling actions and recommendations, newest first, with their
    step status and last message; filter by kind / state; paged (total included). Raises 404."""
    await _group(db, gid)
    q = select(WafScalingActions).where(WafScalingActions.group_id == gid)
    if kind:
        q = q.where(WafScalingActions.kind == kind)
    if state:
        q = q.where(WafScalingActions.state == state)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar() or 0
    rows = (await db.execute(q.order_by(WafScalingActions.id.desc()).offset(offset).limit(limit))).scalars().all()
    return standard_success_response(data={"items": [action_out(a) for a in rows], "total": total, "limit": limit,
                                           "offset": offset}, message="scaling actions")


@waf_autoscale_router.get("/actions/{aid}")
async def get_action(aid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One scaling action with its full step log (decision, every OCI call and node-job step it
    drove, drain progress, the error). Raises 404."""
    a = await db.get(WafScalingActions, aid)
    if not a:
        raise HTTPException(404, "scaling action not found")
    return standard_success_response(data=action_out(a, full=True), message=f"scaling action #{aid}")
