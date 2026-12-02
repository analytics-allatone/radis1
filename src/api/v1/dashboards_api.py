"""Dashboards like Grafana (v9.2): grids of panels saved per user or shared, a query builder over the
allow-listed data sources, variables, time range / refresh, versions, export / import, home dashboard and
alert rules from panel thresholds.

    GET    /dashboards                    mine + shared (creates the starter dashboards on first visit for sources with data)
    POST   /dashboards                    create {name, panels, layout, variables, refresh, time_range, tags, shared}
    GET    /dashboards/{id}               the document
    PUT    /dashboards/{id}               save (owner or admin for shared; version + 1, last 10 versions kept)
    DELETE /dashboards/{id}
    POST   /dashboards/{id}/duplicate
    GET    /dashboards/{id}/versions      the last 10 versions
    POST   /dashboards/{id}/versions/{v}/restore
    GET    /dashboards/{id}/export        JSON file
    POST   /dashboards/import             JSON document → new dashboard
    PUT    /dashboards/{id}/home          set as my home dashboard
    GET    /dashboards/home               my home dashboard id
    POST   /dashboards/query              run panel queries (see dashboards/query.py)
    GET    /dashboards/sources            the data-source catalogue built from the live schema
    POST   /dashboards/{id}/panels/{pid}/alert   threshold → DASHBOARD-THRESHOLD rule entry (admin / analyst)
    DELETE /dashboards/{id}/panels/{pid}/alert
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, delete, or_, func
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from dashboards import query as QE
from dashboards import starters as ST
from db.db import get_async_db
from models.dashboard_model import Dashboards, DashboardVersions, DashboardHomes
from models.detection_model import DetectionRules
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

dashboards_router = APIRouter(prefix="/dashboards")
PANEL_TYPES = ("timeseries", "area", "bars", "stat", "gauge", "table", "bar", "pie", "heatmap", "status", "text", "events")
REFRESH = ("off", "10s", "30s", "1m", "5m")
KEEP_VERSIONS = 10


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _is_admin(user: dict) -> bool:
    return user.get("role") in ("super_admin", "admin")


def _iso(d):
    return d.isoformat() if d else None


def _out(d: Dashboards, user: dict, full: bool = True, home_id: Optional[int] = None) -> dict:
    base = {"id": d.id, "name": d.name, "description": d.description, "owner": d.owner, "shared": d.shared, "starter": d.starter, "tags": d.tags or [],
            "refresh": d.refresh, "time_range": d.time_range or {"last": "6h"}, "version": d.version, "panels_count": len(d.panels or []),
            "can_edit": d.owner == _who(user) or _is_admin(user) or d.owner == "system" and user.get("role") in ("super_admin", "admin", "analyst"),
            "is_home": home_id == d.id, "updated_at": _iso(d.updated_at), "updated_by": d.updated_by, "created_at": _iso(d.created_at)}
    if full:
        base.update({"layout": d.layout or [], "panels": d.panels or [], "variables": d.variables or []})
    return base


def _validate_doc(doc: dict) -> dict:
    """Shape check of a dashboard document (panels, layout, variables, refresh, time_range)."""
    panels = doc.get("panels") or []
    layout = doc.get("layout") or []
    if not isinstance(panels, list) or len(panels) > 60:
        raise HTTPException(400, "panels must be a list of at most 60")
    ids = set()
    for p in panels:
        if not isinstance(p, dict) or not p.get("id") or not isinstance(p.get("id"), str):
            raise HTTPException(400, "every panel needs a string id")
        if p["id"] in ids:
            raise HTTPException(400, f"duplicate panel id {p['id']}")
        ids.add(p["id"])
        if p.get("type") not in PANEL_TYPES:
            raise HTTPException(400, f"panel {p['id']}: type must be one of {', '.join(PANEL_TYPES)}")
        p["title"] = str(p.get("title") or "")[:160]
        p["query"] = p.get("query") if isinstance(p.get("query"), dict) else {}
        p["options"] = p.get("options") if isinstance(p.get("options"), dict) else {}
    if not isinstance(layout, list):
        raise HTTPException(400, "layout must be a list")
    clean_layout = []
    for l in layout:
        if not isinstance(l, dict) or l.get("i") not in ids:
            continue
        clean_layout.append({"i": l["i"], "x": max(0, min(11, int(l.get("x", 0)))), "y": max(0, int(l.get("y", 0))), "w": max(1, min(12, int(l.get("w", 4)))), "h": max(1, min(60, int(l.get("h", 4))))})
    have = {l["i"] for l in clean_layout}
    y = max((l["y"] + l["h"] for l in clean_layout), default=0)
    for p in panels:
        if p["id"] not in have:
            clean_layout.append({"i": p["id"], "x": 0, "y": y, "w": 6, "h": 6})
            y += 6
    variables = doc.get("variables") or []
    if not isinstance(variables, list) or len(variables) > 20:
        raise HTTPException(400, "variables must be a list of at most 20")
    for v in variables:
        if not isinstance(v, dict) or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,31}", str(v.get("name") or "")):
            raise HTTPException(400, "variable names are identifiers like account, region, agent")
        if v.get("type") not in ("account", "region", "agent", "group", "site", "provider", "resource_type", "custom", "query"):
            raise HTTPException(400, f"variable {v['name']}: unknown type")
    refresh = doc.get("refresh") or "off"
    if refresh not in REFRESH:
        raise HTTPException(400, f"refresh must be one of {', '.join(REFRESH)}")
    tr = doc.get("time_range") or {"last": "6h"}
    if not isinstance(tr, dict) or not (tr.get("last") in QE.LAST or (tr.get("from") and tr.get("to"))):
        raise HTTPException(400, "time_range must be {last: '6h'} or {from, to}")
    tags = [str(t)[:40] for t in (doc.get("tags") or [])][:20]
    return {"panels": panels, "layout": clean_layout, "variables": variables, "refresh": refresh, "time_range": tr, "tags": tags}


class DashboardIn(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: Optional[str] = Field(None, max_length=2000)
    shared: bool = False
    panels: Optional[list] = None
    layout: Optional[list] = None
    variables: Optional[list] = None
    refresh: Optional[str] = None
    time_range: Optional[dict] = None
    tags: Optional[list] = None
    message: Optional[str] = Field(None, max_length=255)


async def _get(db: AsyncSession, did: int, user: dict) -> Dashboards:
    d = await db.get(Dashboards, did)
    if not d or (not d.shared and d.owner != _who(user) and not _is_admin(user)):
        raise HTTPException(404, "dashboard not found")
    return d


def _can_edit(d: Dashboards, user: dict) -> None:
    if d.owner == _who(user) or _is_admin(user) or (d.owner == "system" and user.get("role") == "analyst"):
        return
    raise HTTPException(403, "only the owner (or an admin) can change this dashboard — duplicate it to get your own copy")


async def _home_id(db, user) -> Optional[int]:
    h = (await db.execute(select(DashboardHomes).where(DashboardHomes.user_email == _who(user)))).scalars().first()
    return h.dashboard_id if h else None


@dashboards_router.get("")
async def list_dashboards(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists my dashboards and the shared ones (name, owner, tags, refresh, panel count, version, can_edit, is_home).
    On the first visit the starter dashboards ("Cloud overview", "Agents overview", "WAF overview", "Database
    health") are generated for the sources that really have data — never from sample data — and marked `starter`."""
    created = await ST.ensure_starters(db, _who(user))
    if created:
        await db.commit()
    rows = (await db.execute(select(Dashboards).where(or_(Dashboards.owner == _who(user), Dashboards.shared.is_(True))).order_by(Dashboards.name))).scalars().all()
    home = await _home_id(db, user)
    data = await ST.sources_with_data(db)
    return standard_success_response(data={"dashboards": [_out(d, user, False, home) for d in rows], "home": home, "created_starters": created,
                                           "sources_with_data": {k: v for k, v in data.items() if not k.startswith("_")}}, message="dashboards")


@dashboards_router.get("/sources")
async def sources(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The data-source catalogue for the query builder: sources → metrics (with units) → filter keys and group-bys,
    plus the selectable values read from the live schema (accounts, regions, resources, agents, groups, engines +
    services, WAF sites, rule ids). Advanced SQL lists its whitelisted tables (admin only)."""
    cat = QE.source_catalog()
    cat["sql"]["tables"] = sorted(QE.SQL_TABLES) if _is_admin(user) else []
    cat["sql"]["allowed"] = _is_admin(user)
    values = await QE.catalog_values(db)
    for eng, rows in (values.get("engine") or {}).items():
        pass
    db_metrics = {}
    for eng in (values.get("engine") or {}):
        try:
            db_metrics[eng] = [{"id": s["key"], "label": s["label"], "unit": s["unit"], "agg": s["agg"]} for s in QE.db_metric_specs(eng)]
        except QE.QueryError:
            continue
    cat["db"]["metrics_by_engine"] = db_metrics
    return standard_success_response(data={"sources": cat, "values": values, "steps": list(QE.STEPS), "last": list(QE.LAST), "aggs": list(QE.AGGS),
                                           "panel_types": list(PANEL_TYPES), "refresh": list(REFRESH)}, message="sources")


@dashboards_router.get("/home")
async def get_home(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """My home dashboard id (null when none is set)."""
    return standard_success_response(data={"home": await _home_id(db, user)}, message="home")


@dashboards_router.post("", status_code=201)
async def create_dashboard(body: DashboardIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Creates a dashboard owned by the caller (shared when `shared`); the document is validated (panel types,
    layout within 12 columns, variables, refresh, time range). Audited."""
    doc = _validate_doc(body.model_dump())
    d = Dashboards(name=body.name.strip(), description=body.description, owner=_who(user), shared=body.shared, version=1, created_by=_who(user), updated_by=_who(user), **doc)
    db.add(d)
    await db.flush()
    db.add(DashboardVersions(dashboard_id=d.id, version=1, snapshot=_snapshot(d), message=body.message or "created", saved_by=_who(user)))
    await audit(db, request, action="dashboard.create", actor=user, target_type="dashboard", target_id=d.name, commit=False)
    await db.commit()
    await db.refresh(d)
    return standard_success_response(data=_out(d, user), message="dashboard created")


def _snapshot(d: Dashboards) -> dict:
    return {"name": d.name, "description": d.description, "panels": d.panels or [], "layout": d.layout or [], "variables": d.variables or [], "refresh": d.refresh,
            "time_range": d.time_range or {}, "tags": d.tags or [], "shared": d.shared}


@dashboards_router.get("/{did}")
async def get_dashboard(did: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One dashboard with its panels, layout and variables (mine or shared)."""
    d = await _get(db, did, user)
    return standard_success_response(data=_out(d, user, True, await _home_id(db, user)), message="dashboard")


@dashboards_router.put("/{did}")
async def save_dashboard(did: int, body: DashboardIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Saves a dashboard (Save in the editor): the whole document replaces the stored one, version + 1, the previous
    document kept in the versions list (last 10). Owner or admin (analysts may edit the starter dashboards). Audited."""
    d = await _get(db, did, user)
    _can_edit(d, user)
    doc = _validate_doc(body.model_dump())
    d.name, d.description, d.shared = body.name.strip(), body.description, body.shared if _is_admin(user) or d.owner == _who(user) else d.shared
    for k, v in doc.items():
        setattr(d, k, v)
    d.version = int(d.version or 1) + 1
    d.updated_by = _who(user)
    db.add(DashboardVersions(dashboard_id=d.id, version=d.version, snapshot=_snapshot(d), message=body.message or "saved", saved_by=_who(user)))
    old = (await db.execute(select(DashboardVersions).where(DashboardVersions.dashboard_id == d.id).order_by(DashboardVersions.version.desc()).offset(KEEP_VERSIONS))).scalars().all()
    for o in old:
        await db.delete(o)
    await audit(db, request, action="dashboard.save", actor=user, target_type="dashboard", target_id=d.name, detail={"version": d.version}, commit=False)
    await db.commit()
    await db.refresh(d)
    return standard_success_response(data=_out(d, user), message=f"saved as version {d.version}")


@dashboards_router.delete("/{did}")
async def delete_dashboard(did: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes a dashboard and its versions (owner or admin). Audited."""
    d = await _get(db, did, user)
    _can_edit(d, user)
    await db.execute(delete(DashboardVersions).where(DashboardVersions.dashboard_id == d.id))
    await db.execute(delete(DashboardHomes).where(DashboardHomes.dashboard_id == d.id))
    await db.delete(d)
    await audit(db, request, action="dashboard.delete", actor=user, target_type="dashboard", target_id=d.name, commit=False)
    await db.commit()
    return standard_success_response(data={"id": did}, message="dashboard deleted")


@dashboards_router.post("/{did}/duplicate", status_code=201)
async def duplicate_dashboard(did: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Copies a dashboard into a private one owned by the caller ("<name> (copy)")."""
    d = await _get(db, did, user)
    n = Dashboards(name=f"{d.name} (copy)"[:160], description=d.description, owner=_who(user), shared=False, panels=d.panels, layout=d.layout, variables=d.variables,
                   refresh=d.refresh, time_range=d.time_range, tags=d.tags, version=1, created_by=_who(user), updated_by=_who(user))
    db.add(n)
    await db.flush()
    db.add(DashboardVersions(dashboard_id=n.id, version=1, snapshot=_snapshot(n), message=f"duplicated from #{d.id}", saved_by=_who(user)))
    await audit(db, request, action="dashboard.duplicate", actor=user, target_type="dashboard", target_id=n.name, commit=False)
    await db.commit()
    await db.refresh(n)
    return standard_success_response(data=_out(n, user), message="dashboard duplicated")


@dashboards_router.get("/{did}/versions")
async def versions(did: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The last 10 saved versions (version, message, saved by / at, panel count)."""
    d = await _get(db, did, user)
    rows = (await db.execute(select(DashboardVersions).where(DashboardVersions.dashboard_id == d.id).order_by(DashboardVersions.version.desc()))).scalars().all()
    return standard_success_response(data=[{"version": v.version, "message": v.message, "saved_by": v.saved_by, "saved_at": _iso(v.saved_at),
                                            "panels": len((v.snapshot or {}).get("panels") or [])} for v in rows], message="versions")


@dashboards_router.post("/{did}/versions/{ver}/restore")
async def restore_version(did: int, ver: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Restores a saved version as a new version (nothing is lost). Owner or admin. Audited."""
    d = await _get(db, did, user)
    _can_edit(d, user)
    v = (await db.execute(select(DashboardVersions).where(DashboardVersions.dashboard_id == d.id, DashboardVersions.version == ver))).scalars().first()
    if not v:
        raise HTTPException(404, "version not found")
    snap = v.snapshot or {}
    doc = _validate_doc(snap)
    for k, val in doc.items():
        setattr(d, k, val)
    d.name, d.description = snap.get("name") or d.name, snap.get("description")
    d.version = int(d.version or 1) + 1
    d.updated_by = _who(user)
    db.add(DashboardVersions(dashboard_id=d.id, version=d.version, snapshot=_snapshot(d), message=f"restored version {ver}", saved_by=_who(user)))
    await audit(db, request, action="dashboard.restore", actor=user, target_type="dashboard", target_id=d.name, detail={"from": ver, "version": d.version}, commit=False)
    await db.commit()
    await db.refresh(d)
    return standard_success_response(data=_out(d, user), message=f"version {ver} restored as version {d.version}")


@dashboards_router.get("/{did}/export")
async def export_dashboard(did: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The dashboard as a JSON file ({"guardlynx_dashboard": 1, name, panels, layout, variables, refresh, time_range, tags})."""
    d = await _get(db, did, user)
    doc = {"guardlynx_dashboard": 1, **_snapshot(d), "exported_at": datetime.now(timezone.utc).isoformat()}
    doc.pop("shared", None)
    fn = re.sub(r"[^A-Za-z0-9_-]+", "-", d.name).strip("-").lower() or "dashboard"
    return JSONResponse(doc, headers={"Content-Disposition": f'attachment; filename="{fn}.json"'})


class ImportIn(BaseModel):
    document: dict
    name: Optional[str] = Field(None, max_length=160)


@dashboards_router.post("/import", status_code=201)
async def import_dashboard(body: ImportIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Imports a RADIS dashboard JSON (the export format) as a new private dashboard; the document is validated
    the same way as a save. Unknown panel types are refused with their names."""
    doc = body.document
    if not isinstance(doc, dict) or not doc.get("guardlynx_dashboard"):
        raise HTTPException(400, "not a RADIS dashboard export (missing guardlynx_dashboard)")
    bad = [p.get("type") for p in (doc.get("panels") or []) if isinstance(p, dict) and p.get("type") not in PANEL_TYPES]
    if bad:
        raise HTTPException(400, f"unknown panel types: {', '.join(map(str, bad))}")
    clean = _validate_doc(doc)
    d = Dashboards(name=(body.name or doc.get("name") or "Imported dashboard").strip()[:160], description=doc.get("description"), owner=_who(user), shared=False, version=1,
                   created_by=_who(user), updated_by=_who(user), **clean)
    db.add(d)
    await db.flush()
    db.add(DashboardVersions(dashboard_id=d.id, version=1, snapshot=_snapshot(d), message="imported", saved_by=_who(user)))
    await audit(db, request, action="dashboard.import", actor=user, target_type="dashboard", target_id=d.name, commit=False)
    await db.commit()
    await db.refresh(d)
    return standard_success_response(data=_out(d, user), message="dashboard imported")


@dashboards_router.put("/{did}/home")
async def set_home(did: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Makes a dashboard my home (opened by /app/dashboards without an id)."""
    d = await _get(db, did, user)
    h = (await db.execute(select(DashboardHomes).where(DashboardHomes.user_email == _who(user)))).scalars().first()
    if h:
        h.dashboard_id = d.id
    else:
        db.add(DashboardHomes(user_email=_who(user), dashboard_id=d.id))
    await db.commit()
    return standard_success_response(data={"home": d.id}, message="home dashboard set")


class QueryIn(BaseModel):
    range: Optional[dict] = None
    last: Optional[str] = None
    step: Optional[str] = None
    max_points: Optional[int] = Field(None, ge=10, le=2000)
    variables: Optional[dict] = None
    queries: list


@dashboards_router.post("/query")
async def run_queries(body: QueryIn, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Executes panel queries: {range | last, step (auto), max_points, variables, queries: [{ref, source, metric,
    filters, group_by, agg, limit, legend}]} → {results: {ref: {series: [{name, labels, points}], unit, step}}}.
    Bucketing happens in SQL (date_trunc floored to the step), the step is widened so no series exceeds
    max_points, results are cached 10 s. The `sql` source (read-only, whitelisted tables, 10 s timeout) is admin only;
    a query error is returned per ref, not as a failure of the whole request."""
    try:
        res = await QE.execute(db, body.model_dump(), is_admin=_is_admin(user))
    except QE.QueryError as e:
        raise HTTPException(400, str(e)) from None
    return standard_success_response(data=res, message="query")


class AlertIn(BaseModel):
    op: str = Field(pattern="^(>|>=|<|<=)$")
    value: float
    for_minutes: int = Field(10, ge=1, le=1440)
    severity: int = Field(3, ge=1, le=5)
    name: Optional[str] = Field(None, max_length=160)


@dashboards_router.post("/{did}/panels/{pid}/alert")
async def panel_alert(did: int, pid: str, body: AlertIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Turns a panel threshold into an alert: the panel's query and condition are added to the DASHBOARD-THRESHOLD
    rule (params.panels), evaluated by the detection engine every sweep — the alert fires when every bucket of a
    series in the last `for_minutes` satisfies `op value`. Admin or analyst. Audited."""
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can create alert rules")
    d = await _get(db, did, user)
    panel = next((p for p in (d.panels or []) if p.get("id") == pid), None)
    if not panel:
        raise HTTPException(404, "panel not found")
    if (panel.get("query") or {}).get("source") in ("sql",) and not _is_admin(user):
        raise HTTPException(403, "SQL panels can only be alerted by an admin")
    rule = (await db.execute(select(DetectionRules).where(DetectionRules.rule_id == "DASHBOARD-THRESHOLD"))).scalars().first()
    if not rule:
        raise HTTPException(404, "the DASHBOARD-THRESHOLD rule is not installed yet — it appears after the detection engine's first sweep")
    params = dict(rule.params or {})
    panels = [p for p in (params.get("panels") or []) if not (p.get("dashboard_id") == d.id and p.get("panel_id") == pid)]
    panels.append({"dashboard_id": d.id, "panel_id": pid, "dashboard": d.name, "name": body.name or panel.get("title") or pid, "query": panel.get("query"),
                   "variables": {v["name"]: v.get("current") for v in (d.variables or []) if isinstance(v, dict) and v.get("name")},
                   "op": body.op, "value": body.value, "for_minutes": body.for_minutes, "severity": body.severity, "created_by": _who(user)})
    params["panels"] = panels[:200]
    rule.params, rule.updated_by = params, _who(user)
    panel.setdefault("options", {})["alert"] = {"op": body.op, "value": body.value, "for_minutes": body.for_minutes, "severity": body.severity}
    d.panels = [dict(p) for p in d.panels]
    from detections.engine import invalidate_rules
    invalidate_rules()
    await audit(db, request, action="dashboard.alert.create", actor=user, target_type="dashboard", target_id=f"{d.name}/{pid}", detail=body.model_dump(), commit=False)
    await db.commit()
    return standard_success_response(data={"panels": len(panels), "panel": panel["options"]["alert"]}, message="alert rule saved under DASHBOARD-THRESHOLD")


@dashboards_router.delete("/{did}/panels/{pid}/alert")
async def panel_alert_delete(did: int, pid: str, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Removes the panel's entry from DASHBOARD-THRESHOLD. Admin or analyst. Audited."""
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can change alert rules")
    d = await _get(db, did, user)
    rule = (await db.execute(select(DetectionRules).where(DetectionRules.rule_id == "DASHBOARD-THRESHOLD"))).scalars().first()
    if rule:
        params = dict(rule.params or {})
        params["panels"] = [p for p in (params.get("panels") or []) if not (p.get("dashboard_id") == d.id and p.get("panel_id") == pid)]
        rule.params = params
        from detections.engine import invalidate_rules
        invalidate_rules()
    for p in d.panels or []:
        if p.get("id") == pid:
            (p.get("options") or {}).pop("alert", None)
    d.panels = [dict(p) for p in (d.panels or [])]
    await audit(db, request, action="dashboard.alert.delete", actor=user, target_type="dashboard", target_id=f"{d.name}/{pid}", commit=False)
    await db.commit()
    return standard_success_response(data={"removed": True}, message="alert rule removed")
