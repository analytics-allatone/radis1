"""Agent releases and one-click upgrades (v9.1) — Administration → Agent updates.

/agent-releases                 GET list · POST /upload (multipart exe + version) · /latest?os= · /fleet
/agent-releases/{id}            DELETE (not the current one, not one a running job uses) · POST /current
/agent-releases/{id}/download   the agents fetch the binary with a one-time token (no login; public router)
/agent-updates/batches          POST create (agents | group_ids | all, os, release ids, concurrency,
                                stop_after_failures, start_at; preview=true only plans) · GET list
/agent-updates/batches/{id}     GET with jobs · POST /pause | /resume | /cancel
/agent-updates/agents/{name}    GET history · POST /retry

Everything but the agents' download is admin only and audited.
"""
from __future__ import annotations

import os
import shutil
import tempfile
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from agent_updates import releases as R
from agent_updates import service as S
from auth.jwt_auth import verify_token
from core.settings import settings
from db.db import get_async_db
from models.agent_update_model import AgentReleases, AgentUpdateBatches, AgentUpdateJobs
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

agent_updates_router = APIRouter()
agent_updates_public_router = APIRouter()


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can manage agent releases and upgrades")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _base(request: Request) -> str:
    if settings.public_base_url:
        return settings.public_base_url.rstrip("/")
    proto = request.headers.get("x-forwarded-proto")
    host = request.headers.get("x-forwarded-host")
    if proto and host:
        return f"{proto}://{host}"
    return str(request.base_url).rstrip("/")


def _iso(ts):
    return ts.isoformat() if ts else None


def release_view(r: AgentReleases) -> dict:
    return {"id": r.id, "os": r.os, "version": r.version, "file_name": r.file_name, "sha256": r.sha256, "size": r.size,
            "min_from_version": r.min_from_version, "notes": r.notes, "source": r.source, "uploaded_by": r.uploaded_by,
            "uploaded_at": _iso(r.uploaded_at), "is_current": bool(r.is_current), "present": os.path.isfile(r.path or ""),
            "path": R.host_path(r.path)}   # v9.3.1: where the file lives on the server (src/binaries/releases/...)


async def _release(db: AsyncSession, rid: int) -> AgentReleases:
    r = await db.get(AgentReleases, rid)
    if r is None:
        raise HTTPException(404, "release not found")
    return r


# ── releases ────────────────────────────────────────────────────────────────
@agent_updates_router.get("/agent-releases", response_model=standard_success_response, status_code=200)
async def list_releases(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Every agent release on the server, newest first: id, os (linux | windows), version, file name,
    sha256, size, min_from_version, notes, source (bundled = shipped with the server, upload), uploaded_by /
    uploaded_at, is_current (the release "Update available" and batches use for that OS) and `present`
    (the file still exists on disk). `bundled` says how the server read the bundled linux_agent's version
    at start (or why it could not)."""
    rows = (await db.execute(select(AgentReleases).order_by(AgentReleases.os, AgentReleases.uploaded_at.desc()))).scalars().all()
    rows.sort(key=lambda r: (r.os, R.version_tuple(r.version)), reverse=True)
    return standard_success_response(data={"releases": [release_view(r) for r in rows], "bundled": R.STATS["bundled"],
                                           "bundled_error": R.STATS["bundled_error"], "max_upload_mb": R.MAX_UPLOAD // (1024 * 1024)},
                                     message="agent releases")


@agent_updates_router.get("/agent-releases/latest", response_model=standard_success_response, status_code=200)
async def latest_release(os: Optional[str] = Query(None, pattern="^(linux|windows)$"),
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The current release per OS ({linux: {...}, windows: {...}}; an OS without a release is absent),
    or only the one for `os`."""
    cur = await R.current_by_os(db)
    data = {k: release_view(v) for k, v in cur.items()}
    if os:
        data = {os: data.get(os)}
    return standard_success_response(data=data, message="current releases")


@agent_updates_router.get("/agent-releases/fleet", response_model=standard_success_response, status_code=200)
async def fleet_versions(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Agent versions across the fleet: total, outdated (older than the current release of their OS),
    up_to_date, unknown (agents that never reported a version — older than 9.1), outdated_agents (names),
    by_os ({linux: [{version, count}], windows: [...]}) and current (the current release per OS)."""
    return standard_success_response(data=await S.fleet(db), message="fleet versions")


@agent_updates_router.post("/agent-releases/upload", response_model=standard_success_response, status_code=201)
async def upload_release(request: Request, file: UploadFile = File(...), os_name: str = Form("windows", alias="os"),
                         version: Optional[str] = Form(None), version_file: Optional[UploadFile] = File(None),
                         notes: Optional[str] = Form(None), min_from_version: Optional[str] = Form(None),
                         set_current: Optional[str] = Form(None), db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_token)):
    """Admin: upload an agent build (multipart `file`, ≤ 200 MB; `os` windows (default) or linux). The
    version comes from `version_file` (the version.txt build-and-install.ps1 writes next to the exe) or
    the `version` field; the file must be a PE (MZ) / ELF binary; sha256 and size are computed here and
    the file stored under src/binaries/releases/<os>/<version>/ on the server. `set_current` (default true) makes it
    the release agents are upgraded to and copies it to src/binaries/<file> (what installs download). 409 when that os+version already exists. Audited."""
    _admin(user)
    if os_name not in R.OSES:
        raise HTTPException(400, "os must be linux or windows")
    set_current = str(set_current).strip().lower() not in ("false", "0", "no", "off") if set_current is not None else True
    ver = (version or "").strip()
    if version_file is not None:
        raw = (await version_file.read(256)).decode("utf-8", errors="ignore").strip()
        if not ver and raw:
            ver = raw.splitlines()[0].strip()
    if not R.valid_version(ver):
        raise HTTPException(400, "version is required (e.g. 9.1.1) — upload version.txt from the build or type it")
    if min_from_version and not R.valid_version(min_from_version):
        raise HTTPException(400, "min_from_version must look like 9.0.0")
    exists = (await db.execute(select(AgentReleases).where(AgentReleases.os == os_name, AgentReleases.version == ver))).scalars().first()
    if exists and os.path.isfile(exists.path or ""):
        raise HTTPException(409, f"a {os_name} release {ver} already exists (delete it first to replace it)")
    # v9.3.2: the row exists but its file is gone (e.g. lost with a pre-9.3.1 container): this upload replaces it
    file_name = R.FILE_NAME[os_name]
    not_writable = R.store_writable()
    if not_writable:
        raise HTTPException(507, not_writable)
    dest = R.store_path(os_name, ver, file_name)
    try:
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        tmp_fd, tmp_path = tempfile.mkstemp(prefix="agent-upload-", dir=os.path.dirname(dest))
    except OSError as e:
        raise HTTPException(507, f"cannot write to {os.path.dirname(dest)}: {e.strerror or e}")
    size = 0
    try:
        with os.fdopen(tmp_fd, "wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > R.MAX_UPLOAD:
                    raise HTTPException(413, f"the file is larger than {R.MAX_UPLOAD // (1024 * 1024)} MB")
                out.write(chunk)
        if size == 0:
            raise HTTPException(400, "the uploaded file is empty")
        bad = R.check_magic(tmp_path, os_name)
        if bad:
            raise HTTPException(400, bad)
        digest = R.sha256_file(tmp_path)
        shutil.move(tmp_path, dest)
    except Exception:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise
    if exists is not None:   # replace the release whose file was missing (keeps its id, history and current flag)
        row = exists
        row.file_name, row.path, row.sha256, row.size, row.source = file_name, dest, digest, size, "upload"
        row.notes = (notes or "").strip() or row.notes
        row.min_from_version = (min_from_version or "").strip() or row.min_from_version
        row.uploaded_by, row.uploaded_at = _who(user), datetime.now(timezone.utc)
        set_current = set_current or bool(row.is_current)
    else:
        row = AgentReleases(os=os_name, version=ver, file_name=file_name, path=dest, sha256=digest, size=size, source="upload",
                            notes=(notes or "").strip() or None, min_from_version=(min_from_version or "").strip() or None,
                            uploaded_by=_who(user), is_current=False)
        db.add(row)
    await db.flush()
    published = None
    if set_current:
        for r in (await db.execute(select(AgentReleases).where(AgentReleases.os == os_name))).scalars().all():
            r.is_current = (r.id == row.id)
        published = await R.publish_row(db, row)   # v9.3.1: src/binaries/<file> = current release
    await db.commit()
    await audit(db, request, actor=user, action="agent_release.upload", target_type="agent_release", target_id=row.id,
                detail={"os": os_name, "version": ver, "sha256": digest, "size": size, "current": bool(set_current)})
    return standard_success_response(data={**release_view(row), "publish_error": published},
                                     message=f"{os_name} agent {ver} uploaded ({size // (1024 * 1024)} MB) to {R.host_path(dest)}"
                                     + (f" and set as current (also {R.HOST_HINT}/{file_name})" if set_current and not published else "")
                                     + (f" - WARNING: {published}" if published else ""))


@agent_updates_router.post("/agent-releases/{rid}/current", response_model=standard_success_response, status_code=200)
async def set_current(rid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Admin: make this release the current one for its OS (the one agents are upgraded to and new installs
    download) and copy it to src/binaries/<file>. Audited."""
    _admin(user)
    row = await _release(db, rid)
    if not os.path.isfile(row.path or ""):
        raise HTTPException(409, "the release file is missing on the server")
    for r in (await db.execute(select(AgentReleases).where(AgentReleases.os == row.os))).scalars().all():
        r.is_current = (r.id == row.id)
    published = await R.publish_row(db, row)   # v9.3.1: src/binaries/<file> = current release
    await db.commit()
    await audit(db, request, actor=user, action="agent_release.set_current", target_type="agent_release", target_id=row.id,
                detail={"os": row.os, "version": row.version})
    return standard_success_response(data={**release_view(row), "publish_error": published},
                                     message=f"{row.os} agent {row.version} is now the current release"
                                     + (f" - WARNING: {published}" if published else f" ({R.HOST_HINT}/{row.file_name} updated)"))


@agent_updates_router.delete("/agent-releases/{rid}", response_model=standard_success_response, status_code=200)
async def delete_release(rid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Admin: delete a release and its file. Refused (409) for the current release of an OS (unless its file is
    missing), for the bundled linux_agent and while a queued or running job uses it. Audited."""
    _admin(user)
    row = await _release(db, rid)
    if row.is_current and os.path.isfile(row.path or ""):
        raise HTTPException(409, "this is the current release — set another one as current first")
    if row.source == "bundled":
        raise HTTPException(409, "the bundled linux_agent ships with the server and cannot be deleted")
    in_use = (await db.execute(select(AgentUpdateJobs.id).where(AgentUpdateJobs.release_id == rid,
                                                                AgentUpdateJobs.state.in_(("queued",) + S.ACTIVE)).limit(1))).first()
    if in_use:
        raise HTTPException(409, "a running upgrade job still uses this release")
    try:
        if row.path and row.path.startswith(R.RELEASES_DIR) and os.path.isfile(row.path):
            os.remove(row.path)
            try:
                os.rmdir(os.path.dirname(row.path))
            except OSError:
                pass
    except OSError as e:
        raise HTTPException(500, f"could not delete the file: {e}")
    await db.delete(row)
    await db.commit()
    await audit(db, request, actor=user, action="agent_release.delete", target_type="agent_release", target_id=rid,
                detail={"os": row.os, "version": row.version})
    return standard_success_response(data={"id": rid}, message=f"{row.os} agent {row.version} deleted")


@agent_updates_public_router.get("/agent-releases/{rid}/download", response_class=FileResponse)
async def download_release(rid: int, token: Optional[str] = Query(None), x_update_token: Optional[str] = Header(None),
                           db: AsyncSession = Depends(get_async_db)):
    """The agents download a release binary with the one-time token the server issued for their job
    (`X-Update-Token` header or `token` query). No login; 403 for a missing, used, expired or wrong-release
    token; 404 when the file is gone."""
    row = await db.get(AgentReleases, rid)
    if row is None or not os.path.isfile(row.path or ""):
        raise HTTPException(404, "release not found")
    ok, why = await R.consume_token(db, x_update_token or token or "", rid)
    if not ok:
        raise HTTPException(403, why)
    return FileResponse(row.path, media_type="application/octet-stream", filename=row.file_name)


# ── batches ─────────────────────────────────────────────────────────────────
class BatchRequest(BaseModel):
    name: Optional[str] = Field(None, max_length=200)
    agents: Optional[list[str]] = None          # explicit agent names
    group_ids: Optional[list[int]] = None       # or groups
    all: bool = False                           # or the whole fleet
    os: Optional[str] = Field(None, pattern="^(linux|windows)$")
    release_ids: dict[str, int] = Field(default_factory=dict)   # {linux: id, windows: id}; empty = current per OS
    concurrency: int = Field(5, ge=1, le=100)
    stop_after_failures: int = Field(3, ge=0, le=1000)
    start_at: Optional[datetime] = None
    allow_downgrade: bool = False
    preview: bool = False


def _scope(body: BatchRequest) -> dict:
    if body.all:
        return {"kind": "all", "os": body.os}
    if body.group_ids:
        return {"kind": "groups", "group_ids": [int(g) for g in body.group_ids], "os": body.os}
    if body.agents:
        return {"kind": "agents", "agents": [a.strip() for a in body.agents if a and a.strip()], "os": body.os}
    raise HTTPException(400, "give agents, group_ids or all=true")


@agent_updates_router.post("/agent-updates/batches", response_model=standard_success_response, status_code=201)
async def create_batch(body: BatchRequest, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Admin: start an upgrade. Scope: `agents` (names) | `group_ids` | `all: true`, optionally limited to
    one `os`; `release_ids` {linux, windows} (empty = the current release per OS); `concurrency` agents at
    a time (default 5); `stop_after_failures` (default 3, 0 = never); `start_at` (maintenance window:
    nothing is sent before); `allow_downgrade`. With `preview: true` nothing is created — the answer is
    the plan (per agent: os, from → to version, online, skip reason). Agents already on the target
    version, with no release for their OS or newer than it are skipped. Audited; the loop sends
    `agent_update` to online agents, offline ones wait up to 24 h."""
    _admin(user)
    scope = _scope(body)
    rel_ids = {k: int(v) for k, v in (body.release_ids or {}).items() if k in R.OSES and v}
    for osn, rid in rel_ids.items():
        r = await db.get(AgentReleases, rid)
        if r is None or r.os != osn:
            raise HTTPException(400, f"release {rid} is not a {osn} release")
    if body.preview:
        return standard_success_response(data=await S.plan(db, scope, rel_ids, body.allow_downgrade), message="plan")
    p = await S.plan(db, scope, rel_ids, body.allow_downgrade)
    if not p["agents"]:
        raise HTTPException(400, "no agents match this scope")
    if not p["releases"]:
        raise HTTPException(400, "no agent release on the server — upload one on Administration → Agent updates")
    name = (body.name or "").strip() or _default_name(scope, p)
    batch, jobs = await S.create_batch(db, name=name, scope=scope, release_ids=rel_ids, concurrency=body.concurrency,
                                       stop_after_failures=body.stop_after_failures, start_at=body.start_at, created_by=_who(user),
                                       base_url=_base(request), allow_downgrade=body.allow_downgrade)
    await audit(db, request, actor=user, action="agent_update.batch_create", target_type="agent_update_batch", target_id=batch.id,
                detail={"name": name, "scope": scope, "releases": batch.releases, "agents": len(jobs), "to_upgrade": p["to_upgrade"],
                        "concurrency": batch.concurrency, "stop_after_failures": batch.stop_after_failures, "start_at": _iso(batch.start_at)})
    data = {**S.batch_view(batch), "jobs": [S.job_view(j) for j in jobs]}
    return standard_success_response(data=data, message=f"upgrade batch #{batch.id}: {p['to_upgrade']} agent(s) queued, {p['skipped']} skipped")


def _default_name(scope: dict, p: dict) -> str:
    vers = "/".join(v["version"] for v in p["releases"].values())
    if scope["kind"] == "all":
        return f"All agents → {vers}"
    if scope["kind"] == "groups":
        return f"Groups {', '.join(str(g) for g in scope['group_ids'])} → {vers}"
    names = scope.get("agents") or []
    return f"{names[0] if len(names) == 1 else f'{len(names)} agents'} → {vers}"


@agent_updates_router.get("/agent-updates/batches", response_model=standard_success_response, status_code=200)
async def list_batches(limit: int = Query(50, ge=1, le=500), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Upgrade batches, newest first: id, name, scope, releases, concurrency, stop_after_failures, start_at,
    state (queued | running | paused | done | cancelled | stopped), counts {total, queued, active, done,
    failed, rolled_back, offline, skipped, cancelled}, error, created_by/at, started/finished."""
    rows = (await db.execute(select(AgentUpdateBatches).order_by(AgentUpdateBatches.id.desc()).limit(limit))).scalars().all()
    return standard_success_response(data=[S.batch_view(b) for b in rows], message="upgrade batches")


@agent_updates_router.get("/agent-updates/batches/{bid}", response_model=standard_success_response, status_code=200)
async def get_batch(bid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One batch with its jobs: per agent the state, every step the agent reported ({t, step, detail}),
    the error, the helper's apply.log tail (`helper_log`, why a rollback happened), attempts and elapsed
    seconds. Poll this (5 s) for live progress."""
    b = await db.get(AgentUpdateBatches, bid)
    if b is None:
        raise HTTPException(404, "batch not found")
    jobs = (await db.execute(select(AgentUpdateJobs).where(AgentUpdateJobs.batch_id == bid).order_by(AgentUpdateJobs.id))).scalars().all()
    return standard_success_response(data={**S.batch_view(b), "jobs": [S.job_view(j) for j in jobs]}, message="batch")


@agent_updates_router.post("/agent-updates/batches/{bid}/{action}", response_model=standard_success_response, status_code=200)
async def batch_action(bid: int, action: str, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Admin: `pause` (stop sending; running agents finish), `resume`, or `cancel` (queued agents are
    cancelled, agents already installing finish and are still verified). 409 when the batch is not in a
    state that allows it. Audited."""
    _admin(user)
    if action not in ("pause", "resume", "cancel"):
        raise HTTPException(404, "unknown action")
    b = await db.get(AgentUpdateBatches, bid)
    if b is None:
        raise HTTPException(404, "batch not found")
    try:
        state = await S.set_batch_state(db, b, action)
    except ValueError as e:
        raise HTTPException(409, str(e))
    await audit(db, request, actor=user, action=f"agent_update.batch_{action}", target_type="agent_update_batch", target_id=bid, detail={"state": state})
    return standard_success_response(data=S.batch_view(b), message=f"batch #{bid} {state}")


@agent_updates_router.get("/agent-updates/agents/{name}", response_model=standard_success_response, status_code=200)
async def agent_history(name: str, limit: int = Query(20, ge=1, le=200), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One agent's upgrade history, newest first (jobs with steps, errors and helper log), its reported
    version, the current release for its OS, whether an update is available and the last self-update
    report the agent sent (`update_report`: ok / failed marker, reason, apply.log tail)."""
    from models.agent_model import Agents
    a = (await db.execute(select(Agents).where(Agents.agent_name == name))).scalars().first()
    if a is None:
        raise HTTPException(404, "unknown agent")
    jobs = (await db.execute(select(AgentUpdateJobs).where(AgentUpdateJobs.agent_name == name)
                             .order_by(AgentUpdateJobs.id.desc()).limit(limit))).scalars().all()
    cur = (await R.current_by_os(db)).get(S.os_key(a.os) or "")
    return standard_success_response(data={
        "agent_name": name, "os": S.os_key(a.os), "agent_version": a.agent_version, "online": bool(a.is_active),
        "current_release": release_view(cur) if cur else None,
        "update_available": bool(cur and a.agent_version and R.newer(cur.version, a.agent_version)),
        "update_report": a.update_report, "jobs": [S.job_view(j) for j in jobs]}, message="agent upgrade history")


@agent_updates_router.post("/agent-updates/agents/{name}/retry", response_model=standard_success_response, status_code=201)
async def retry_agent(name: str, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Admin: queue the agent again — in its last batch when that is still open, else as a new one-agent
    batch to the current release. 409 when there is nothing to do (already on the release, no release for
    its OS, a job still running). Audited."""
    _admin(user)
    try:
        j = await S.retry_agent(db, name, _who(user), _base(request))
    except ValueError as e:
        raise HTTPException(409, str(e))
    await audit(db, request, actor=user, action="agent_update.retry", target_type="agent", target_id=name, detail={"job_id": j.id, "batch_id": j.batch_id})
    return standard_success_response(data=S.job_view(j), message=f"{name} queued again (batch #{j.batch_id})")


@agent_updates_router.get("/agent-updates/jobs/{job_id}/log", status_code=200)
async def job_log(job_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The complete log of one upgrade job as plain text (v9.2.1): header, every server- and agent-side step
    in order (token issued, command sent, binary fetched, the agent's raw answer, its progress events,
    rollback / verification), the helper's apply.log and the agent's last update report. 404 for an
    unknown job. `Content-Disposition` names the file for a download."""
    from fastapi.responses import PlainTextResponse
    from models.agent_model import Agents
    j = await db.get(AgentUpdateJobs, job_id)
    if j is None:
        raise HTTPException(404, "unknown job")
    b = await db.get(AgentUpdateBatches, j.batch_id) if j.batch_id else None
    a = (await db.execute(select(Agents).where(Agents.agent_name == j.agent_name))).scalars().first()
    text = S.job_log_text(j, b, a)
    return PlainTextResponse(text, headers={"Content-Disposition": f'inline; filename="agent-upgrade-job-{j.id}-{j.agent_name}.log"'})


@agent_updates_router.post("/agent-updates/jobs/{job_id}/fetch-log", response_model=standard_success_response, status_code=200)
async def job_fetch_log(job_id: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Ask the agent of this job for its current self-update status and apply.log tail (`agent_update_status`,
    20 s) and store the log on the job (v9.2.1). Returns the agent's answer; 404 unknown job, 409 when the
    agent did not answer or is older than 9.1.1 (no such command)."""
    j = await db.get(AgentUpdateJobs, job_id)
    if j is None:
        raise HTTPException(404, "unknown job")
    res = await S.fetch_agent_log(db, j)
    if res.get("error"):
        raise HTTPException(409, S.failure_reason(res) if "unsupported command" in str(res["error"]) else res["error"])
    await audit(db, request, action="agent_update.fetch_log", actor=user, target_type="agent_update_job", target_id=str(j.id))
    return standard_success_response(data={"job_id": j.id, "status": {k: v for k, v in res.items() if k not in ("apply_log", "log")},
                                           "has_log": bool(j.helper_log)}, message="agent status fetched")


# ── v9.26.0: encrypted agent connections ──────────────────────────────────────
class TransportSwitchIn(BaseModel):
    agents: Optional[list[str]] = Field(None, max_length=5000)   # None = every agent not connected that way yet
    encrypted: bool = True


@agent_updates_router.get("/agent-updates/transport", response_model=standard_success_response, status_code=200)
async def transport_overview(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.26.0 - how the agents are connected to the broker. Returns `enabled` (new agents are installed
    encrypted), `port` (the TLS port), `plain_port`, `ca_present`, `problem` (why encryption is not handed out
    although it is switched on, else null), `certificate` {found, source, names, not_after, error} of the
    broker's TLS listener, `agents` [{agent_name, host_name, os, agent_version, online, transport
    ("tls" | "plain" | null = not reported), can_switch, last_seen_at}], `counts` {total, encrypted, plain,
    unknown, online_not_encrypted, need_update} and `min_agent_version` (the first agent that can be switched
    from the console). Limited to the agents the caller may see."""
    from agents import transport as T
    from auth import rbac
    return standard_success_response(data=await T.overview(db, rbac.current_principal()), message="Agent connections")


@agent_updates_router.post("/agent-updates/transport/switch", response_model=standard_success_response, status_code=200)
async def transport_switch(body: TransportSwitchIn, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token)):
    """v9.26.0 - moves agents to the encrypted broker port (`encrypted` true, the default) or back to the port
    without encryption (false). Admin only, audited. `agents` = names; omitted = every agent that is not
    connected that way yet. Each agent first opens a trial connection with the new settings and changes nothing
    when it fails, so the answer lists per agent {agent_name, ok, changed, error}, plus sent / ok / failed.
    409 when encryption is not set up on this server (run `bash agent-tls.sh enable <address>` there)."""
    _admin(user)
    from agents import transport as T
    from auth import rbac
    try:
        res = await T.switch(db, body.agents, tls=body.encrypted, principal=rbac.current_principal())
    except ValueError as e:
        raise HTTPException(409, str(e)) from None
    await audit(db, request, action="agent.transport.switch", actor=user, target_type="agent",
                target_id=",".join(body.agents)[:200] if body.agents else "all",
                outcome="success" if not res["failed"] else "failure",
                detail={"encrypted": body.encrypted, "sent": res["sent"], "ok": res["ok"], "failed": res["failed"],
                        "errors": {r["agent_name"]: r["error"] for r in res["results"] if r["error"]}})
    return standard_success_response(data=res, message=f"{res['ok']} of {res['sent']} agents switched")
