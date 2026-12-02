"""
api/v1/monitor_credentials_api.py — Monitor credentials per technology, with Test (v9.3).

    GET    /monitor-credentials/technologies   the form of every technology (catalog)
    GET    /monitor-credentials                list (agent_name, engine / technology filters) — no secrets
    GET    /monitor-credentials/{id}           one credential — no secrets
    POST   /monitor-credentials/test           run `cred_test` on the agent with the form (or a stored secret)
    POST   /monitor-credentials                save a new credential and start its monitor on the agent
    PUT    /monitor-credentials/{id}           edit (blank secret = keep) and restart the monitor
    DELETE /monitor-credentials/{id}           stop the monitor and delete the credential

Rows live in credential_storage (the table the services panel, pause / restart and DB health already use);
passwords and other secrets are Fernet-encrypted with CRED_ENC_KEY, never returned, never logged or audited.
Writes and Test are for admins and analysts (verify_analyst_token) and audited.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_analyst_token, verify_token
from db.db import get_async_db
from models.agent_model import Agents
from models.credential_model import CredentialStorage
from monitor_creds import catalog as CAT
from monitor_creds import service as SVC
from schemas.v1.standard_schema import standard_success_response
from utils import mqtt_utils
from utils.audit import audit

monitor_credentials_router = APIRouter(prefix="/monitor-credentials")

TEST_TIMEOUT = 25.0      # the agent's own checks stop after 8 s each
START_TIMEOUT = 20.0


class CredIn(BaseModel):
    agent_name: str = Field(min_length=1, max_length=255)
    technology: str = Field(min_length=1, max_length=32, description="catalog key: oracle, postgresql, mysql, ...")
    engine: Optional[str] = Field(None, max_length=32, description="engine name the agent reported (jboss / httpd ...)")
    values: Dict[str, Any] = Field(default_factory=dict, description="the technology's form fields, secrets included")
    is_active: bool = True


class TestIn(BaseModel):
    agent_name: str = Field(min_length=1, max_length=255)
    technology: str = Field(min_length=1, max_length=32)
    engine: Optional[str] = None
    values: Dict[str, Any] = Field(default_factory=dict)
    credential_id: Optional[int] = Field(None, description="editing: blank secrets are taken from this stored credential")


def _who(user: dict) -> Optional[str]:
    return user.get("email") or user.get("sub")


def _audit_detail(n: SVC.Norm, **more) -> Dict[str, Any]:
    """What the audit log may hold: never a secret."""
    return {"technology": n.tech, "engine": n.engine, "name": n.name, "host": n.columns.get("host"),
            "port": n.columns.get("port"), "user": n.columns.get("user_name"), **more}


async def _agent_exists(db: AsyncSession, name: str) -> None:
    if not (await db.execute(select(Agents.id).where(Agents.agent_name == name))).first():
        raise HTTPException(404, f"Agent {name} not found")


async def _start_monitor(row, n: SVC.Norm, *, previous_name: Optional[str] = None) -> Dict[str, Any]:
    """Stop (old name) + start the inspector on the agent. Never fails the save: the outcome is reported."""
    t = CAT.BY_KEY.get(n.tech, {})
    if not t.get("inspector"):
        return {"started": False, "reason": t.get("monitor_note") or "no live inspector for this technology"}
    if not row.is_active:
        return {"started": False, "reason": "saved as inactive - start it from the services panel"}
    args = SVC.agent_args(n)
    stop = {"engine": n.engine, "service_name": previous_name or n.name, "category": t["category"]}
    try:
        await mqtt_utils.mqtt_request(agent_name=row.agent_name, command="stop", args=stop, timeout=10.0)
        if previous_name and previous_name != n.name:
            await mqtt_utils.mqtt_request(agent_name=row.agent_name, command="stop",
                                          args={**stop, "service_name": n.name}, timeout=10.0)
        reply = await mqtt_utils.mqtt_request(agent_name=row.agent_name, command="start", args=args, timeout=START_TIMEOUT)
    except HTTPException as e:                      # broker unreachable (503)
        return {"started": False, "reason": f"could not reach the broker: {e.detail}"}
    if reply is None:
        return {"started": False, "reason": "the agent did not answer (offline?) - the monitor starts when you "
                                            "enable it in the services panel once the agent is back"}
    res = reply.get("result") if isinstance(reply, dict) and "result" in reply else reply
    ok = isinstance(res, dict) and (res.get("ok") is True or res.get("success") is True or res.get("status") == "started")
    err = res.get("error") if isinstance(res, dict) else None
    return {"started": bool(ok), "reason": None if ok else (err or "the agent refused to start it")}


@monitor_credentials_router.get("/technologies")
async def technologies(user: dict = Depends(verify_token)):
    """The credential form of every technology the agent can test and monitor: key, label, group, engines
    (names the agent reports), category, inspector (true = Save starts a live monitor; false = stored,
    testable, monitored through APM log collection — monitor_note says how), help, fields (key, label,
    type text|number|password|select|checkbox, required, default, placeholder, help, options, show_if,
    secret, column) and grants {title, where, lang, text} with {user} / {dbname} placeholders."""
    return standard_success_response(data={"technologies": CAT.catalog()}, message="Technologies")


@monitor_credentials_router.get("")
async def list_credentials(agent_name: Optional[str] = Query(None), engine: Optional[str] = Query(None),
                           technology: Optional[str] = Query(None), db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token)):
    """Stored monitor credentials, optionally for one agent / engine / technology, newest first. Each item has
    the form values without any secret, `secrets_set` (which secrets are stored), has_password,
    password_reentry_required (saved before 9.3 as a one-way hash the agent cannot use), is_active,
    inspector, last_test (the last Test result: connected, server_version, latency_ms,
    missing_privileges, checks, error, hint, tested_at, tested_by) and who / when it was saved."""
    q = select(CredentialStorage)
    if agent_name:
        q = q.where(CredentialStorage.agent_name == agent_name)
    if engine:
        q = q.where(CredentialStorage.engine == engine)
    rows = (await db.execute(q.order_by(CredentialStorage.id.desc()))).scalars().all()
    items = [SVC.public(r) for r in rows]
    if technology:
        items = [i for i in items if i["technology"] == technology]
    return standard_success_response(data={"items": items}, message="Monitor credentials")


@monitor_credentials_router.get("/{cred_id}")
async def get_credential(cred_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One stored monitor credential (same shape as the list items; no secret). 404 when unknown."""
    row = await db.get(CredentialStorage, cred_id)
    if row is None:
        raise HTTPException(404, "Credential not found")
    return standard_success_response(data=SVC.public(row), message="Monitor credential")


@monitor_credentials_router.post("/test")
async def test_credential(body: TestIn, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_analyst_token)):
    """Runs `cred_test` on the agent over MQTT (25 s) with the form's values — before or without saving —
    and returns what the agent found: connected, server_version, latency_ms, missing_privileges (each with
    the grant that fixes it), checks [{name, ok, detail}], error (the exact driver / server message) and
    hint. With `credential_id` (editing), secrets left blank are taken from that stored credential and the
    result is kept as its last_test. Admins and analysts; audited without secrets. 422 for an invalid form,
    404 for an unknown agent / credential, 504 when the agent does not answer (offline)."""
    await _agent_exists(db, body.agent_name)
    existing = None
    row = None
    if body.credential_id is not None:
        row = await db.get(CredentialStorage, body.credential_id)
        if row is None or row.agent_name != body.agent_name:
            raise HTTPException(404, "Credential not found for this agent")
        existing = SVC.from_row(row)
    try:
        n = SVC.normalize(body.technology, body.values, engine_hint=body.engine, existing=existing)
    except SVC.CredError as e:
        raise HTTPException(422, str(e)) from None
    reply = await mqtt_utils.mqtt_request(agent_name=body.agent_name, command="cred_test", args=SVC.agent_args(n),
                                          timeout=TEST_TIMEOUT)
    if reply is None:
        await audit(db, request, action="monitor_credential.test", actor=user, target_type="agent",
                    target_id=body.agent_name, outcome="failure", detail=_audit_detail(n, result="agent offline"))
        raise HTTPException(504, f"{body.agent_name} did not answer within {TEST_TIMEOUT:.0f} s (offline?)")
    res = SVC.summarize_test(reply)
    res["tested_at"] = datetime.now(timezone.utc).isoformat()
    res["tested_by"] = _who(user)
    if row is not None:
        row.last_test = res
    await audit(db, request, action="monitor_credential.test", actor=user, target_type="agent", target_id=body.agent_name,
                outcome="success" if res.get("connected") else "failure",
                detail=_audit_detail(n, connected=res.get("connected"), missing=len(res.get("missing_privileges") or [])),
                commit=False)
    await db.commit()
    return standard_success_response(data=res, message="Connected" if res.get("connected") else "Test failed")


@monitor_credentials_router.post("", status_code=201)
async def create_credential(body: CredIn, request: Request, db: AsyncSession = Depends(get_async_db),
                            user: dict = Depends(verify_analyst_token)):
    """Saves a monitor credential for one agent and technology (admins and analysts; audited without
    secrets). The values are validated against the technology's form (422 with the reason); secrets are
    Fernet-encrypted. The monitor name must be unique on the agent (409). When the agent has a live
    inspector for the technology and the credential is active, the monitor is (re)started on the agent:
    `monitor` {started, reason} says whether that worked — an offline agent does not fail the save.
    Returns {credential (no secrets), monitor}."""
    await _agent_exists(db, body.agent_name)
    try:
        n = SVC.normalize(body.technology, body.values, engine_hint=body.engine)
    except SVC.CredError as e:
        raise HTTPException(422, str(e)) from None
    clash = (await db.execute(select(CredentialStorage).where(CredentialStorage.agent_name == body.agent_name,
                                                              CredentialStorage.service_name == n.name))).scalars().first()
    if clash:
        raise HTTPException(409, f"{body.agent_name} already has a monitor named {n.name} - edit it or pick another name")
    row = CredentialStorage(agent_name=body.agent_name, engine=n.engine, service_name=n.name, host="127.0.0.1")
    SVC.apply(row, n, agent_name=body.agent_name, user_email=_who(user))
    row.is_active = body.is_active
    db.add(row)
    await db.flush()
    await audit(db, request, action="monitor_credential.create", actor=user, target_type="monitor_credential",
                target_id=f"{body.agent_name}/{n.name}", detail=_audit_detail(n), commit=False)
    await db.commit()
    await db.refresh(row)
    monitor = await _start_monitor(row, n)
    return standard_success_response(data={"credential": SVC.public(row), "monitor": monitor},
                                     message="Credential saved" + ("" if monitor["started"] else f" ({monitor['reason']})"))


@monitor_credentials_router.put("/{cred_id}")
async def update_credential(cred_id: int, body: CredIn, request: Request, db: AsyncSession = Depends(get_async_db),
                            user: dict = Depends(verify_analyst_token)):
    """Edits a stored monitor credential (admins and analysts; audited without secrets). Secrets left blank
    keep the stored ones; a credential saved before 9.3 needs its password typed again (422 when the
    technology requires one). Renaming stops the monitor under the old name. The monitor is restarted on
    the agent with the new values (`monitor` {started, reason}). 404 unknown id, 409 name taken."""
    row = await db.get(CredentialStorage, cred_id)
    if row is None or row.agent_name != body.agent_name:
        raise HTTPException(404, "Credential not found for this agent")
    old_name = row.service_name
    existing = SVC.from_row(row)
    try:
        n = SVC.normalize(body.technology, body.values, engine_hint=body.engine or row.engine, existing=existing)
    except SVC.CredError as e:
        raise HTTPException(422, str(e)) from None
    if n.name != old_name:
        clash = (await db.execute(select(CredentialStorage).where(CredentialStorage.agent_name == body.agent_name,
                                                                  CredentialStorage.service_name == n.name))).scalars().first()
        if clash:
            raise HTTPException(409, f"{body.agent_name} already has a monitor named {n.name}")
    SVC.apply(row, n, agent_name=body.agent_name, user_email=_who(user))
    row.is_active = body.is_active
    await audit(db, request, action="monitor_credential.update", actor=user, target_type="monitor_credential",
                target_id=f"{body.agent_name}/{n.name}", detail=_audit_detail(n, renamed_from=old_name if old_name != n.name else None),
                commit=False)
    await db.commit()
    await db.refresh(row)
    monitor = await _start_monitor(row, n, previous_name=old_name)
    return standard_success_response(data={"credential": SVC.public(row), "monitor": monitor},
                                     message="Credential updated" + ("" if monitor["started"] else f" ({monitor['reason']})"))


@monitor_credentials_router.delete("/{cred_id}")
async def delete_credential(cred_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                            user: dict = Depends(verify_analyst_token)):
    """Stops the credential's monitor on the agent (10 s; an offline agent does not block the delete) and
    deletes the credential (admins and analysts; audited). Health history already collected is kept.
    Returns {id, name, stopped}. 404 when unknown."""
    row = await db.get(CredentialStorage, cred_id)
    if row is None:
        raise HTTPException(404, "Credential not found")
    tech = (row.extra or {}).get("technology") or CAT.technology_for(row.engine) or row.engine
    category = (CAT.BY_KEY.get(tech) or {}).get("category")
    stopped = None
    if category:
        try:
            r = await mqtt_utils.mqtt_request(agent_name=row.agent_name, command="stop",
                                              args={"engine": row.engine, "service_name": row.service_name,
                                                    "category": category}, timeout=10.0)
            stopped = r is not None
        except HTTPException:
            stopped = False
    name, agent = row.service_name, row.agent_name
    await db.delete(row)
    await audit(db, request, action="monitor_credential.delete", actor=user, target_type="monitor_credential",
                target_id=f"{agent}/{name}", detail={"technology": tech, "engine": row.engine, "host": row.host,
                                                      "agent_stopped": stopped}, commit=False)
    await db.commit()
    return standard_success_response(data={"id": cred_id, "name": name, "stopped": stopped}, message="Credential deleted")


class RestoreIn(BaseModel):
    agent_name: str = Field(..., min_length=1, max_length=255)
    service_name: Optional[str] = Field(None, max_length=255, description="one monitor; empty = every active one")


@monitor_credentials_router.post("/restore")
async def restore_inspectors(body: RestoreIn, request: Request, db: AsyncSession = Depends(get_async_db),
                             user: dict = Depends(verify_analyst_token)):
    """Starts the agent's active database inspectors that are not running on it now (admins and
    analysts; audited as monitor.inspector.restore). An agent restart (upgrade, reboot) stops them;
    RADIS also does this by itself every minute (monitor_creds/keeper.py). Paused inspectors stay
    paused. Returns {reachable, running, started, failed [{service_name, reason}]}; 404 for an
    unknown agent; reachable=false when the agent did not answer."""
    from monitor_creds import keeper as KP
    await _agent_exists(db, body.agent_name)
    res = await KP.restore_agent(db, body.agent_name, force=True, only=(body.service_name or None))
    await audit(db, request, action="monitor.inspector.restore", actor=user, target_type="agent", target_id=body.agent_name,
                detail={"service_name": body.service_name, "started": res["started"], "failed": res["failed"]})
    if not res["reachable"]:
        msg = f"{body.agent_name} did not answer — is it online?"
    elif res["failed"]:
        msg = "; ".join(f"{f['service_name']}: {f['reason']}" for f in res["failed"])
    elif res["started"]:
        msg = f"started {', '.join(res['started'])}"
    else:
        msg = "already running" if (body.service_name in res["running"] or not body.service_name) else "nothing to start"
    return standard_success_response(data=res, message=msg)
