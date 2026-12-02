"""Backup runs (v9.3): schedules, the run state machine, uploads with signed URLs, verification,
manifest, retention, alerts.

    queued -> sent -> dumping -> ready -> uploading -> completing -> verifying -> retention -> done
       |        |         |                   |             |              |
       +--------+---------+------ failed -----+-------------+--------------+      (cancelling -> cancelled)

Database / application-server runs execute on an agent: `backup_run` starts the dump there, the
server polls `backup_status` every few seconds, presigns the parts of the finished file in batches
(`backup_upload`), creates / completes the multipart upload itself, re-signs parts whose URL was
refused or expired (up to 3 times), HEADs the object (size must match), writes
<object>.manifest.json (sha256, size, tool, key id ...), asks the agent to delete its staging folder
(`backup_cancel` cleanup_only) and applies retention. RADIS self-backups run in this process
(backup/selfbackup.py) and upload through the same plan with backup/uploader.py.

The loop (run(), every LOOP_SECONDS) starts scheduled runs (inside the run window, one per policy
at a time, at most BACKUP_MAX_CONCURRENT overall, one per agent), keeps one driver task per active
run (resumed after a server restart - a self-backup interrupted by a restart fails with that
reason), and raises BACKUP-MISSED when a schedule produced no successful backup for more than one
interval. BACKUP-FAILED is raised for every failed run, BACKUP-RETENTION-ERROR when old backups
could not be deleted.

v9.6.0  Chains (backup/chains.py): a run is a FULL, INCREMENTAL or LOG backup. The schedule asks for the
type the policy's mode gives (the agent may answer with another one and says why); policies with
continuous log backup get a LOG run every few minutes, which does not use a slot and may run beside a
long dump. Retention deletes whole chains only and nothing at all while the policy is frozen
(BACKUP-RANSOMWARE: the agent saw ransomware signals in an incremental file backup). Once a day the
objects of every kept backup are checked in the bucket (BACKUP-TAMPERED when one is gone or changed).
Restores to a point in time are driven by backup/restore_run.py.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import select

from backup import chains as CH
from backup import schedule as SCH
from backup import retention as RET
from backup import stores as ST
from db.db import get_async_session
from models.backup_model import BackupDestinations, BackupPolicies, BackupRestores, BackupRuns

LOOP_SECONDS = 5
POLL_SECONDS = 4
BATCH_PARTS = 16
PART_RETRIES = 3
AGENT_WAIT = timedelta(minutes=60)            # a queued run waits this long for an offline agent
SILENT_LIMIT = timedelta(minutes=10)          # no answer from the agent for this long -> failed
STALL_LIMIT = timedelta(minutes=45)           # an upload batch without progress for this long -> failed
DUMP_LIMIT = timedelta(hours=24)
ACTIVE = ("queued", "sent", "dumping", "ready", "uploading", "completing", "verifying", "retention", "cancelling")
TERMINAL = ("done", "failed", "cancelled")
SELF_AGENT = "guardlynx-server"
BOOT_ID = uuid.uuid4().hex
STATS = {"ticks": 0, "started": 0, "done": 0, "failed": 0, "last_error": None, "last_tick": None, "leader": None}
SEND: dict = {}                               # tests: SEND["fn"] = fake mqtt_request
_drivers: dict[int, asyncio.Task] = {}
_verifying: set[int] = set()


def max_concurrent() -> int:
    try:
        return max(1, int(os.environ.get("BACKUP_MAX_CONCURRENT") or 3))
    except ValueError:
        return 3


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(d) -> Optional[str]:
    return d.isoformat() if d else None


def guardlynx_version() -> str:
    for path in ("/app/VERSION", os.path.join(os.path.dirname(__file__), "..", "..", "VERSION")):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return fh.read().strip() or "unknown"
        except OSError:
            continue
    return "unknown"


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")[:60] or "backup"


# ── destinations ────────────────────────────────────────────────────────────
def dest_dict(d: BackupDestinations) -> dict:
    return {"provider": d.provider, "bucket": d.bucket, "prefix": d.prefix, "region": d.region, "endpoint": d.endpoint,
            "path_style": bool(d.path_style), "storage_class": d.storage_class, "sse": d.sse, "kms_key_id": d.kms_key_id,
            "oci_namespace": d.oci_namespace, "account_name": d.account_name}


async def dest_creds(db, d: BackupDestinations) -> dict:
    """Decrypted credentials of a destination (OCI: the linked Cloud & SSH keys account's API key)."""
    from utils.crypto import decrypt
    if d.provider == "oci" and d.oci_account_id:
        from models.cloud_model import CloudAccounts
        a = await db.get(CloudAccounts, d.oci_account_id)
        if a is None:
            raise ST.StoreError("oci", "credentials", None, "NoKey", "the linked Cloud & SSH keys account was deleted",
                                "pick another account or enter an API key on the destination")
        sec = json.loads(decrypt(a.key_enc) or "{}")
        return {"tenancy": a.tenancy_ocid, "user": a.user_ocid, "fingerprint": a.fingerprint, "region": a.region,
                "private_key": sec.get("private_key"), "passphrase": sec.get("passphrase")}
    try:
        return json.loads(decrypt(d.credentials_enc) or "{}")
    except Exception:  # noqa: BLE001 — never echo ciphertext
        raise ST.StoreError(d.provider, "credentials", None, "Credentials",
                            "the stored credentials cannot be decrypted (CRED_ENC_KEY changed?) - enter them again") from None


async def store_for(db, d: BackupDestinations) -> ST.Store:
    return ST.make_store(dest_dict(d), await dest_creds(db, d))


# ── keys ────────────────────────────────────────────────────────────────────
def policy_key(p: BackupPolicies, key_id: Optional[str] = None) -> Optional[bytes]:
    from utils.crypto import decrypt
    import base64
    kid = key_id or p.encryption_key_id
    if not kid or not p.encryption_keys_enc:
        return None
    keys = json.loads(decrypt(p.encryption_keys_enc) or "{}")
    v = keys.get(kid)
    return base64.b64decode(v) if v else None


def add_key(p: BackupPolicies) -> tuple[str, str]:
    """New AES-256 key for the policy (old ones stay for old backups). Returns (key id, base64 key) - shown once."""
    import base64
    from backup import cryptfile as C
    from utils.crypto import decrypt, encrypt
    key = C.new_key()
    kid = C.key_id(key)
    keys = json.loads(decrypt(p.encryption_keys_enc) or "{}") if p.encryption_keys_enc else {}
    keys[kid] = base64.b64encode(key).decode()
    p.encryption_keys_enc = encrypt(json.dumps(keys))
    p.encryption_key_id = kid
    return kid, keys[kid]


# ── run rows ────────────────────────────────────────────────────────────────
def step(run: BackupRuns, name: str, detail: str = "", t: Optional[str] = None) -> None:
    steps = list(run.steps or [])
    steps.append({"t": t or _iso(_now()), "step": name, "detail": (detail or "")[:4000]})
    run.steps = steps[-2000:]


def run_dict(x: BackupRuns) -> dict:
    """A run as backup/chains.py reads it."""
    return {"id": x.id, "state": x.state, "backup_type": x.backup_type or "full", "chain_id": x.chain_id or x.id,
            "parent_run_id": x.parent_run_id, "finished_at": x.finished_at, "covers_from": x.covers_from, "covers_to": x.covers_to,
            "created_at": x.created_at, "started_at": x.started_at, "deleted": bool((x.retention or {}).get("deleted")),
            "position": x.position or {}, "size_bytes": x.size_bytes, "source_bytes": x.source_bytes, "objects": x.objects or [],
            "checksum": x.checksum, "encrypted": bool(x.encrypted), "key_id": x.key_id, "artifact": x.artifact or {}}


async def policy_runs(db, policy_id: int) -> list[dict]:
    rows = (await db.execute(select(BackupRuns).where(BackupRuns.policy_id == policy_id, BackupRuns.state.in_(("done", "failed")))
                             .order_by(BackupRuns.id))).scalars().all()
    return [run_dict(x) for x in rows]


async def active_run(db, policy_id: int, log: bool = False) -> Optional[BackupRuns]:
    """The active run of a policy: log backups and the other backups are counted apart (a log backup may run
    while a long dump runs)."""
    q = select(BackupRuns).where(BackupRuns.policy_id == policy_id, BackupRuns.state.in_(ACTIVE))
    q = q.where(BackupRuns.requested_type == "log") if log else q.where(BackupRuns.requested_type.is_distinct_from("log"))
    return (await db.execute(q.order_by(BackupRuns.id.desc()).limit(1))).scalars().first()


async def create_run(db, p: BackupPolicies, trigger: str, user: Optional[str] = None, retry_of: Optional[int] = None,
                     backup_type: Optional[str] = None) -> BackupRuns:
    """Queue a run of the policy. backup_type: full | incremental | log, or None for what the policy's mode gives
    (v9.6.0). Raises ValueError when one is already active or the destination is gone."""
    is_log = backup_type == "log"
    cur = await active_run(db, p.id, log=is_log)
    if cur is not None:
        raise ValueError(f"run #{cur.id} of this policy is still {cur.state}")
    if is_log and p.agent_name:
        from models.agent_model import Agents
        ag = (await db.execute(select(Agents).where(Agents.agent_name == p.agent_name))).scalars().first()
        if ag is not None and agent_too_old(ag.agent_version):
            raise ValueError(f"agent {p.agent_name} is version {ag.agent_version}: log backups need agent 9.6.0 or newer")
    runs = await policy_runs(db, p.id)
    why = ""
    if backup_type is None:
        backup_type, why = CH.next_type(p.options, p.kind, p.source, runs, _now())
    chain = CH.current_chain(runs)
    if backup_type in ("incremental", "log") and chain is None:
        if is_log:
            raise ValueError("no full backup yet - a log backup needs one")
        backup_type, why = "full", "no full backup in the bucket to continue from"
    prev = CH.previous_for(runs, chain["id"], backup_type) if (chain and backup_type != "full") else None
    dest = await db.get(BackupDestinations, p.destination_id)
    if dest is None:
        raise ValueError("the policy's destination was deleted - pick another one")
    run = BackupRuns(policy_id=p.id, policy_name=p.name, kind=p.kind, agent_name=p.agent_name if p.kind != "guardlynx" else SELF_AGENT,
                     destination_id=p.destination_id, trigger=trigger, retry_of=retry_of, state="queued", steps=[],
                     created_by=user, progress={"phase": "queued"}, requested_type=backup_type, backup_type=backup_type,
                     chain_id=chain["id"] if (chain and backup_type != "full") else None, parent_run_id=prev["id"] if prev else None,
                     encrypted=bool((p.options or {}).get("encrypt")), key_id=p.encryption_key_id if (p.options or {}).get("encrypt") else None)
    step(run, "queued", f"{trigger} {backup_type} backup of '{p.name}' ({p.kind}{' on ' + p.agent_name if p.agent_name and p.kind != 'guardlynx' else ''}) "
                        f"to {dest.provider}://{dest.bucket}/{dest.prefix or ''}" + (f" by {user}" if user else "") + (f" - {why}" if why else ""))
    db.add(run)
    if not is_log:
        p.last_run_at, p.last_run_state = _now(), "queued"
    await db.flush()
    STATS["started"] += 1
    return run


def object_key(store: ST.Store, p: BackupPolicies, run: BackupRuns, artifact_name: str) -> str:
    t = run.created_at or _now()
    stamp = t.strftime("%Y%m%d-%H%M%S")
    return store.full_key(slug(p.name), t.strftime("%Y/%m/%d"), f"{slug(p.name)}-{stamp}-run{run.id}-{artifact_name}")


# ── alerts ──────────────────────────────────────────────────────────────────
RULES = {
    "BACKUP-FAILED": {"severity": 4, "name": "Backup failed", "params": {"window_minutes": 60}},
    "BACKUP-MISSED": {"severity": 4, "name": "Scheduled backup missed", "params": {"window_minutes": 1440}},
    "BACKUP-RETENTION-ERROR": {"severity": 3, "name": "Backup retention error", "params": {"window_minutes": 1440}},
    # v9.6.0
    "BACKUP-RANSOMWARE": {"severity": 5, "name": "Backup: ransomware suspected on the source", "params": {"window_minutes": 60}},
    "BACKUP-TAMPERED": {"severity": 5, "name": "Backup object missing or changed in the bucket", "params": {"window_minutes": 1440}},
    "BACKUP-LOG-GAP": {"severity": 4, "name": "Continuous log backup is behind", "params": {"window_minutes": 60}},
}


async def alert(db, rule_id: str, agent: str, entity: str, detail: str) -> None:
    try:
        from detections.engine import raise_alert, load_rules
        rules = await load_rules(db)
        r = rules.get(rule_id)
        if r is not None and not r.get("enabled", True):
            return
        rule = {**RULES[rule_id], **({"severity": r["severity"], "params": r.get("params") or RULES[rule_id]["params"]} if r else {})}
        await raise_alert(db, rule_id, rule, agent or SELF_AGENT, entity, detail, category="backup", phase="Backup")
    except Exception as e:  # noqa: BLE001
        print(f"[backup] alert {rule_id} failed: {e!r}")


# ── the loop ────────────────────────────────────────────────────────────────
LEADER_LOCK = 0x6B61_6B75_7030_0093            # pg advisory lock key of the backup loop ("backup" v9.3)


async def run() -> None:
    """The loop. Only one API process drives backups: it holds a session-level PostgreSQL advisory lock on a
    connection of its own for as long as it lives; another worker / replica waits and takes over when that
    connection ends (process gone)."""
    from sqlalchemy import text
    from db.db import async_engine
    await asyncio.sleep(4)
    while True:
        conn = None
        try:
            conn = await async_engine.connect()
            got = (await conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": LEADER_LOCK})).scalar()
            await conn.commit()
            if not got:
                STATS["leader"] = False
                await conn.close()
                await asyncio.sleep(30)
                continue
            STATS["leader"] = True
            print("[backup] backup loop started (this process holds the backup lock)")
            while True:
                try:
                    await tick()
                except asyncio.CancelledError:
                    raise
                except Exception as e:  # noqa: BLE001
                    STATS["last_error"] = f"{e!r}"
                    print(f"[backup] tick failed: {e!r}")
                await asyncio.sleep(LOOP_SECONDS)
                await conn.execute(text("SELECT 1"))       # the lock lives with this connection: keep it alive
                await conn.commit()                        # (session-level lock: survives the commit, no idle transaction)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 — database restarted etc.: retry
            STATS["leader"] = False
            STATS["last_error"] = f"{e!r}"
            print(f"[backup] loop error, retrying in 15 s: {e!r}")
            await asyncio.sleep(15)
        finally:
            if conn is not None:
                try:
                    await conn.close()
                except Exception:  # noqa: BLE001
                    pass


async def tick(now: Optional[datetime] = None) -> None:
    """Start due scheduled runs, raise BACKUP-MISSED, keep a driver per active run, start queued runs."""
    STATS["ticks"] += 1
    now = now or _now()
    STATS["last_tick"] = _iso(now)
    async with get_async_session() as db:
        policies = (await db.execute(select(BackupPolicies).where(BackupPolicies.enabled.is_(True)))).scalars().all()
        for p in policies:
            sch = p.schedule or {"mode": "manual"}
            try:
                if (sch.get("mode") or "manual") == "manual":
                    if p.next_run_at is not None:
                        p.next_run_at = None
                    continue
                if p.next_run_at is None:
                    p.next_run_at = SCH.next_run(sch, now)
                    continue
                if p.next_run_at <= now and SCH.in_window(p.run_window, now, SCH.tz_of(sch)):
                    try:
                        await create_run(db, p, "schedule")
                    except ValueError as e:
                        print(f"[backup] scheduled run of {p.name} skipped: {e}")
                    p.next_run_at = SCH.next_run(sch, now)
                gap = SCH.missed(sch, now, p.last_success_at, p.created_at)
                if gap is not None and (p.missed_alerted_at is None or p.missed_alerted_at < gap):
                    p.missed_alerted_at = now
                    await alert(db, "BACKUP-MISSED", p.agent_name if p.kind != "guardlynx" else SELF_AGENT, f"policy-{p.id}",
                                f"Backup policy '{p.name}' ({SCH.describe(sch)}): no successful backup since the run due at "
                                f"{gap.isoformat()} (last success: {_iso(p.last_success_at) or 'never'}). See Administration -> Backups.")
            except SCH.ScheduleError as e:
                print(f"[backup] policy {p.name}: bad schedule: {e}")
        # v9.6.0: continuous log backups, and the daily integrity check (one policy per tick)
        verify: Optional[int] = None
        for p in policies:
            o = p.options or {}
            if o.get("pitr") and p.kind == "database" and (p.next_log_at is None or p.next_log_at <= now):
                p.next_log_at = now + CH.log_interval(o)
                try:
                    runs_p = await policy_runs(db, p.id)
                    if CH.log_due(o, p.kind, p.source, runs_p):
                        w = CH.windows(runs_p)[-1]
                        if w["to"] and now - w["to"] > 3 * CH.log_interval(o) + timedelta(minutes=10):
                            await alert(db, "BACKUP-LOG-GAP", p.agent_name, f"policy-{p.id}",
                                        f"Backup policy '{p.name}': the newest moment that can be restored is {w['to'].isoformat()} - log "
                                        f"backups are due every {int(CH.log_interval(o).total_seconds() // 60)} min. See the failed log "
                                        "backups in Administration -> Backups -> History.")
                        await create_run(db, p, "log", backup_type="log")
                except ValueError:
                    pass                                # the previous log backup is still running, or no full backup yet
            if verify is None and p.id not in _verifying and (p.verified_at is None or now - p.verified_at > VERIFY_EVERY) \
                    and p.last_success_at is not None:
                verify = p.id
        await db.commit()
        runs = (await db.execute(select(BackupRuns).where(BackupRuns.state.in_(ACTIVE)).order_by(BackupRuns.id))).scalars().all()
        running = [r for r in runs if r.state != "queued" and r.requested_type != "log"]
        busy_agents = {r.agent_name for r in running}
        slots = max_concurrent() - len(running)
        start: list[int] = []
        for r in runs:
            if r.id in _drivers and not _drivers[r.id].done():
                continue
            if r.state == "queued" and r.requested_type != "log":
                if slots <= 0 or r.agent_name in busy_agents:
                    continue
                slots -= 1
                busy_agents.add(r.agent_name)
            start.append(r.id)
    for rid in start:
        t = asyncio.create_task(drive(rid))
        _drivers[rid] = t
        t.add_done_callback(lambda _t, rid=rid: _drivers.pop(rid, None) if _drivers.get(rid) is _t else None)
    if verify is not None:
        _verifying.add(verify)
        vt = asyncio.create_task(verify_policy(verify))
        vt.add_done_callback(lambda _t, pid=verify: _verifying.discard(pid))
    from backup import restore_run as RR
    await RR.tick()


async def _load(db, run_id: int) -> tuple[BackupRuns, BackupPolicies, BackupDestinations]:
    r = await db.get(BackupRuns, run_id)
    p = await db.get(BackupPolicies, r.policy_id) if r else None
    d = await db.get(BackupDestinations, r.destination_id) if r else None
    return r, p, d


async def _fail(run_id: int, error: str, state: str = "failed") -> None:
    async with get_async_session() as db:
        r, p, d = await _load(db, run_id)
        if r is None or r.state in TERMINAL:
            return
        r.state, r.error, r.finished_at = state, error[:4000], _now()
        r.duration_s = (r.finished_at - (r.started_at or r.created_at or r.finished_at)).total_seconds()
        step(r, state, error)
        r.progress = {**(r.progress or {}), "phase": state}
        if p is not None and r.requested_type != "log":
            p.last_run_state = state
        if state == "failed":
            STATS["failed"] += 1
            await alert(db, "BACKUP-FAILED", r.agent_name, f"policy-{r.policy_id}",
                        f"Backup run #{r.id} of '{r.policy_name}' failed: {error[:600]} - see Administration -> Backups -> History.")
        await db.commit()


async def drive(run_id: int) -> None:
    """One run from queued to done / failed / cancelled. Never raises."""
    try:
        async with get_async_session() as db:
            r, p, d = await _load(db, run_id)
            if r is None:
                return
            if p is None or d is None:
                await db.commit()
                await _fail(run_id, "the policy or its destination was deleted")
                return
            kind = r.kind
            up = dict(r.upload or {})
            if kind == "guardlynx" and r.state not in ("queued", "cancelling") and up.get("boot") != BOOT_ID:
                await _fail(run_id, "interrupted: the RADIS server restarted during this self-backup - run it again")
                return
        if kind == "guardlynx":
            await _drive_self(run_id)
        else:
            await _drive_agent(run_id)
    except asyncio.CancelledError:
        raise
    except Exception as e:  # noqa: BLE001
        STATS["last_error"] = f"run {run_id}: {e!r}"
        await _fail(run_id, f"internal error: {e.__class__.__name__}: {e}")


async def _send(agent: str, command: str, args: dict, timeout: float = 30.0) -> Optional[dict]:
    fn = SEND.get("fn")
    if fn is None:
        from utils.mqtt_utils import mqtt_request as fn
    try:
        rep = await fn(agent, command, args, timeout=timeout)
    except Exception as e:  # noqa: BLE001 — broker down etc.
        return {"success": False, "error": f"MQTT: {getattr(e, 'detail', None) or e}", "transport_error": True}
    if isinstance(rep, dict) and isinstance(rep.get("result"), dict):
        return rep["result"]           # the agent's reply envelope {request_id, command, result}
    return rep


def _merge_agent_log(r: BackupRuns, log: list) -> None:
    seen = {(s.get("t"), s.get("step")) for s in (r.steps or []) if str(s.get("step", "")).startswith("agent: ")}
    for e in log or []:
        k = (e.get("t"), "agent: " + str(e.get("step")))
        if k not in seen:
            step(r, k[1], str(e.get("detail") or ""), t=e.get("t"))
            seen.add(k)


AGENT_MIN = (9, 6, 0)                          # the first agent with incremental / log backups and the restore commands


def agent_too_old(version: Optional[str]) -> bool:
    """True when the agent's reported version is older than 9.6.0 (unknown version: not judged)."""
    if not version:
        return False
    nums = re.findall(r"\d+", str(version))[:3]
    return bool(nums) and tuple(int(x) for x in nums) < AGENT_MIN


def typed(p: BackupPolicies) -> bool:
    """Does the policy use chains (v9.6.0)? Policies left on "full backup every time" without continuous log backup
    send the agent exactly what 9.5 sent - except file backups, which always carry their file list so that they
    can be restored."""
    o = p.options or {}
    return (o.get("mode") or "full") == "incremental" or bool(o.get("pitr")) or p.kind == "app"


def _agent_args(r: BackupRuns, p: BackupPolicies, prev: Optional[dict] = None, base: Optional[dict] = None) -> dict:
    import base64
    o = dict(p.options or {})
    src = dict(p.source or {})
    args: dict = {"job_id": f"glx-{r.id}", "kind": p.kind, "source": src,
                  "options": {"compression": o.get("compression") or "gzip", "level": int(o.get("level") or 6),
                              "encrypt": bool(o.get("encrypt"))}}
    if typed(p):
        args.update({"backup_type": r.requested_type or "full", "policy": p.id, "run_id": r.id, "pitr": bool(o.get("pitr")),
                     "ransomware_threshold": float(o.get("ransomware_threshold") or 30),
                     "previous": ({"run_id": prev["id"], "backup_type": prev["backup_type"], "position": prev.get("position") or {},
                                   "covers_to": _iso(prev.get("covers_to") or prev.get("finished_at"))} if prev else {}),
                     "chain": ({"id": base["id"], "base_position": base.get("position") or {}} if base else {})})
    if o.get("encrypt"):
        key = policy_key(p, r.key_id)
        if key is None:
            raise ValueError("encryption is on but the policy has no key - rotate the key on the policy")
        args["options"]["key_b64"] = base64.b64encode(key).decode()
    if p.backup_cred_enc:
        from utils.crypto import decrypt
        args["credential"] = json.loads(decrypt(p.backup_cred_enc) or "{}")
    return args


def _parse_t(v) -> Optional[datetime]:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


async def _apply_artifact(db, r: BackupRuns, art: dict) -> None:
    """What the agent really made (it may fall back to a full backup, or copy WAL instead of an incremental)."""
    bt = art.get("backup_type") or "full"         # an agent before 9.6.0 does not say: what it made is a full backup
    if r.requested_type and bt != r.requested_type:
        step(r, "backup type", f"{bt} instead of {r.requested_type}: "
                               f"{art.get('type_reason') or 'the agent is older than 9.6.0 and takes full backups only - update it (Administration -> Agent updates)'}")
    r.backup_type = bt
    if bt == "full":
        r.chain_id, r.parent_run_id = r.id, None
    elif bt == "log" and r.requested_type != "log" and r.chain_id:
        prev = CH.previous_for(await policy_runs(db, r.policy_id), r.chain_id, "log")
        r.parent_run_id = prev["id"] if prev else r.parent_run_id
    r.position = art.get("position") or None
    r.covers_from, r.covers_to = _parse_t(art.get("covers_from")), _parse_t(art.get("covers_to")) or _now()
    r.source_bytes = int(art["source_bytes"]) if art.get("source_bytes") else None
    flags = {}
    if art.get("ransomware"):
        flags["ransomware"] = art["ransomware"]
    if art.get("type_reason"):
        flags["type_reason"] = art["type_reason"]
    r.flags = flags or None


def _ttl(p: BackupPolicies) -> int:
    return max(5, min(int((p.options or {}).get("url_ttl_minutes") or 120), 720)) * 60


async def _plan_batch(store: ST.Store, up: dict, key: str, numbers: list[int], ttl: int) -> list[dict]:
    """Signed requests for the given part numbers, with their byte ranges."""
    ranges = {int(n): (int(o), int(ln)) for n, o, ln in up["ranges"]}
    if up["mode"] == "single":
        pu = await store.presign_put(key, ttl)
        if pu.get("par_id"):
            up["par_id"] = pu["par_id"]
        return [{"n": 1, "offset": 0, "length": ranges[1][1], "method": pu["method"], "url": pu["url"], "headers": pu.get("headers") or {}}]
    signed = await store.presign_parts(up["mp"], key, numbers, ttl)
    return [{**s, "offset": ranges[int(s["n"])][0], "length": ranges[int(s["n"])][1]} for s in signed]


async def _prepare_upload(db, r: BackupRuns, p: BackupPolicies, d: BackupDestinations, artifact: dict) -> tuple[ST.Store, dict, str]:
    store = await store_for(db, d)
    key = object_key(store, p, r, artifact["name"])
    part_size = max(5, min(int((p.options or {}).get("part_size_mb") or 64), 4096)) * ST.MiB
    mode, psize, ranges = ST.plan_parts(int(artifact["size"]), part_size, d.provider)
    up = {"mode": mode, "part_size": psize, "ranges": ranges, "key": key, "etags": {}, "tries": {}, "boot": (r.upload or {}).get("boot")}
    if mode == "multipart":
        mp_ttl = max(_ttl(p), 24 * 3600) if d.provider == "oci" else _ttl(p)
        up["mp"] = await store.start_multipart(key, mp_ttl)
    step(r, "upload planned", f"{key}: {artifact['size']} bytes, {mode}" + (f", {len(ranges)} parts of {psize // ST.MiB} MiB" if mode == "multipart" else "")
         + f" to {d.provider}://{d.bucket}; signed URLs valid {_ttl(p) // 60} min")
    return store, up, key


async def _complete(run_id: int, store: ST.Store, up: dict, artifact: dict, p_id: int, cleanup_agent: Optional[tuple] = None) -> None:
    """Complete the multipart upload, verify, write the manifest, clean up, apply retention, finish."""
    key = up["key"]
    async with get_async_session() as db:
        r, p, d = await _load(db, run_id)
        r.state = "completing"
        r.progress = {**(r.progress or {}), "phase": "completing"}
        await db.commit()
    try:
        if up["mode"] == "multipart":
            await store.complete_multipart(up["mp"], key, {int(k): v for k, v in up["etags"].items()})
        await store.finish(up.get("mp") or {"par_id": up.get("par_id")})
    except ST.StoreError as e:
        try:
            if up["mode"] == "multipart":
                await store.abort_multipart(up["mp"], key)
            await store.finish(up.get("mp") or {"par_id": up.get("par_id")})
        except Exception:  # noqa: BLE001
            pass
        raise
    async with get_async_session() as db:
        r, p, d = await _load(db, run_id)
        r.state = "verifying"
        step(r, "completed", f"{key} committed" + (f" ({len(up['etags'])} parts)" if up["mode"] == "multipart" else ""))
        await db.commit()
    h = await store.head(key)
    if h is None or int(h["size"]) != int(artifact["size"]):
        raise ST.StoreError(store.provider, "verify", None, "SizeMismatch",
                            f"the bucket reports {h['size'] if h else 'no object'} bytes, the backup file has {artifact['size']}")
    async with get_async_session() as db:
        r, p, d = await _load(db, run_id)
        manifest = {"format": "guardlynx-backup-manifest/1", "guardlynx_version": guardlynx_version(), "run_id": r.id,
                    "policy": {"id": p.id, "name": p.name, "kind": p.kind}, "agent": r.agent_name,
                    "source": {k: v for k, v in (p.source or {}).items() if k not in ("quiesce_before", "quiesce_after")},
                    "created_at": _iso(r.created_at), "finished_at": _iso(_now()),
                    "object": {"key": key, "size": int(artifact["size"]), "sha256": artifact["sha256"]},
                    "artifact": {k: v for k, v in artifact.items() if k not in ("path", "dir")},
                    "encrypted": bool(r.encrypted), "encryption": "AES-256-GCM GLXENC1 (tools/backup-decrypt.py)" if r.encrypted else None,
                    "key_id": r.key_id if r.encrypted else None,
                    "backup_type": r.backup_type or "full", "chain_id": r.chain_id or r.id, "parent_run_id": r.parent_run_id,
                    "position": r.position, "covers_from": _iso(r.covers_from), "covers_to": _iso(r.covers_to),
                    "source_bytes": r.source_bytes,
                    "restore": "Administration -> Backups -> Restore (point in time), or by hand: History -> run -> Restore steps"}
        objs = [{"key": key, "size": int(artifact["size"]), "sha256": artifact["sha256"], "role": "backup"}]
        if (p.options or {}).get("manifest", True):
            mkey = key + ".manifest.json"
            body = json.dumps(manifest, indent=2).encode()
            await store.put_bytes(mkey, body, "application/json")
            objs.append({"key": mkey, "size": len(body), "role": "manifest"})
        r.objects, r.size_bytes, r.checksum = objs, int(artifact["size"]), artifact["sha256"]
        step(r, "verified", f"{key}: {h['size']} bytes in the bucket = backup file; sha256 {artifact['sha256']}"
             + (" ; manifest written" if len(objs) > 1 else ""))
        r.state = "retention"
        await db.commit()
    if cleanup_agent:
        rep = await _send(cleanup_agent[0], "backup_cancel", {"job_id": cleanup_agent[1], "cleanup_only": True,
                                                              "staging_dir": cleanup_agent[2]}, timeout=60)
        async with get_async_session() as db:
            r, p, d = await _load(db, run_id)
            step(r, "staging cleaned" if rep and rep.get("success") else "staging cleanup failed",
                 "agent deleted its staging folder" if rep and rep.get("success") else f"{(rep or {}).get('error') or 'no answer'} - delete it by hand")
            await db.commit()
    await apply_retention(run_id, store)
    async with get_async_session() as db:
        r, p, d = await _load(db, run_id)
        r.state, r.finished_at = "done", _now()
        r.duration_s = (r.finished_at - (r.started_at or r.created_at)).total_seconds()
        r.progress = {**(r.progress or {}), "phase": "done"}
        if not r.backup_type:
            r.backup_type = "full"
        if r.backup_type == "full":
            r.chain_id = r.id
        if r.covers_to is None:
            r.covers_to = r.finished_at
        saved = CH.ratio(r.size_bytes, r.source_bytes)
        step(r, "done", f"{r.backup_type} backup: {r.size_bytes} bytes in {int(r.duration_s)} s"
             + (f"; {r.source_bytes} bytes before compression ({saved}% smaller)" if saved is not None else ""))
        if r.backup_type != "log":
            p.last_run_state, p.last_success_at = "done", r.finished_at
        rw = (r.flags or {}).get("ransomware") or {}
        if rw.get("suspected"):
            p.protect = {"frozen": True, "run_id": r.id, "at": _iso(_now()), "reason": "; ".join(rw.get("reasons") or [])[:1500]}
            step(r, "RANSOMWARE SUSPECTED", "retention is frozen for this policy: no older backup is deleted until an admin releases it "
                                            "(Administration -> Backups). " + p.protect["reason"])
            await alert(db, "BACKUP-RANSOMWARE", r.agent_name, f"policy-{p.id}",
                        f"Backup policy '{p.name}' on {r.agent_name}: the incremental backup #{r.id} shows ransomware signals - "
                        f"{p.protect['reason'][:600]}. The backup was kept as evidence; retention is frozen so the clean older backups "
                        "stay. Check the machine, restore from a backup taken before this one, then release the freeze.")
        STATS["done"] += 1
        await db.commit()


async def apply_retention(run_id: int, store: ST.Store) -> None:
    """Delete the chains the policy's rule no longer keeps (v9.6.0: whole chains - a full backup stays as long as an
    incremental or log backup that needs it; nothing while the policy is frozen; not after a log backup)."""
    async with get_async_session() as db:
        r, p, d = await _load(db, run_id)
        if (r.backup_type or "full") == "log":
            return
        if not p.keep_last and not p.keep_days:
            step(r, "retention", "no retention rule - every backup is kept")
            await db.commit()
            return
        rw = (r.flags or {}).get("ransomware") or {}
        if (p.protect or {}).get("frozen") or rw.get("suspected"):
            step(r, "retention", "frozen (ransomware suspected) - nothing is deleted until an admin releases the policy")
            await db.commit()
            return
        rows = (await db.execute(select(BackupRuns).where(BackupRuns.policy_id == p.id, BackupRuns.state == "done"))).scalars().all()
        cand = [run_dict(x) for x in rows if x.id != r.id]
        me = run_dict(r)
        me.update(state="done", finished_at=_now(), deleted=False, chain_id=r.id if (r.backup_type or "full") == "full" else (r.chain_id or r.id))
        cand.append(me)
        ids = CH.retention(cand, p.keep_last, p.keep_days, _now())
        old = {x.id: x for x in rows}
        deleted, errors, gone = [], [], 0
        for i in ids:
            x = old.get(i)
            if x is None or x.id == r.id:
                continue
            ok = True
            for o in x.objects or []:
                try:
                    await store.delete(o["key"])
                    deleted.append(o["key"])
                except Exception as e:  # noqa: BLE001
                    ok = False
                    errors.append(f"{o['key']}: {e}")
            if ok:
                x.retention = {"deleted": True, "at": _iso(_now()), "by_run": r.id}
                gone += 1
        rule = f"keep last {p.keep_last or '-'} / {p.keep_days or '-'} days"
        step(r, "retention", f"{rule}: {gone} old backup(s) in whole chains removed, {len(deleted)} object(s) deleted"
             + (f"; {len(errors)} error(s): {'; '.join(errors[:3])}" if errors else ""))
        r.retention = {"deleted_keys": deleted, "errors": errors}
        if errors:
            await alert(db, "BACKUP-RETENTION-ERROR", r.agent_name, f"policy-{p.id}",
                        f"Backup policy '{p.name}': {len(errors)} old backup object(s) could not be deleted ({rule}): {errors[0][:400]}")
        await db.commit()


VERIFY_EVERY = timedelta(hours=24)
VERIFY_MAX_OBJECTS = 2000


async def verify_policy(policy_id: int) -> dict:
    """Integrity check (v9.6.0): every object of every kept backup of the policy must be in the bucket with the size
    RADIS recorded. Returns {checked, missing: [...], changed: [...], error}. Raises BACKUP-TAMPERED."""
    out = {"checked": 0, "missing": [], "changed": [], "error": None, "at": _iso(_now())}
    async with get_async_session() as db:
        p = await db.get(BackupPolicies, policy_id)
        if p is None:
            return out
        d = await db.get(BackupDestinations, p.destination_id)
        rows = (await db.execute(select(BackupRuns).where(BackupRuns.policy_id == policy_id, BackupRuns.state == "done")
                                 .order_by(BackupRuns.id.desc()))).scalars().all()
        objs = [(x.id, o) for x in rows if not (x.retention or {}).get("deleted") for o in (x.objects or []) if o.get("size") is not None]
        objs = objs[:VERIFY_MAX_OBJECTS]
        try:
            if d is None:
                raise ValueError("the destination was deleted")
            async with await store_for(db, d) as s:
                for rid, o in objs:
                    h = await s.head(o["key"])
                    out["checked"] += 1
                    if h is None:
                        out["missing"].append({"run_id": rid, "key": o["key"]})
                    elif int(h["size"]) != int(o["size"]):
                        out["changed"].append({"run_id": rid, "key": o["key"], "size": int(h["size"]), "expected": int(o["size"])})
        except Exception as e:  # noqa: BLE001 - bucket unreachable: not a tamper finding
            out["error"] = str(e)[:500]
        p.verified_at = _now()
        prot = dict(p.protect or {})
        prot["verify"] = {k: (v[:20] if isinstance(v, list) else v) for k, v in out.items()}
        p.protect = prot
        bad = out["missing"] + out["changed"]
        if bad:
            await alert(db, "BACKUP-TAMPERED", p.agent_name if p.kind != "guardlynx" else SELF_AGENT, f"policy-{p.id}",
                        f"Backup policy '{p.name}': {len(out['missing'])} object(s) missing and {len(out['changed'])} with another size "
                        f"in the bucket, e.g. {bad[0]['key']} (run #{bad[0]['run_id']}). They were deleted or overwritten outside "
                        "RADIS - check the bucket's access log and turn on versioning / object lock on the bucket.")
        await db.commit()
    return out


async def _drive_agent(run_id: int) -> None:
    from models.agent_model import Agents
    store: Optional[ST.Store] = None
    try:
        # ── start ──
        async with get_async_session() as db:
            r, p, d = await _load(db, run_id)
            job_id = f"glx-{r.id}"
            staging = (p.source or {}).get("staging_dir")
            if r.state == "cancelling":
                r.state, r.finished_at = "cancelled", _now()
                step(r, "cancelled", "cancelled before it started")
                await db.commit()
                return
            if r.state == "queued":
                a = (await db.execute(select(Agents).where(Agents.agent_name == r.agent_name))).scalars().first()
                if a is None:
                    await db.commit()
                    await _fail(run_id, f"agent {r.agent_name} is not enrolled")
                    return
                if not a.is_active:
                    if _now() - (r.created_at or _now()) > AGENT_WAIT:
                        await db.commit()
                        await _fail(run_id, f"agent {r.agent_name} stayed offline for {int(AGENT_WAIT.total_seconds() // 60)} min")
                        return
                    if not any(s.get("step") == "waiting" for s in (r.steps or [])):
                        step(r, "waiting", f"agent {r.agent_name} is offline - waiting up to {int(AGENT_WAIT.total_seconds() // 60)} min")
                        await db.commit()
                    return                      # the loop retries on the next tick
                if r.requested_type == "log" and agent_too_old(a.agent_version):
                    await db.commit()
                    await _fail(run_id, f"agent {r.agent_name} is version {a.agent_version}: log backups need agent 9.6.0 or newer - "
                                "update it (Administration -> Agent updates)")
                    return
                prev = base = None
                if typed(p) and r.chain_id:
                    rd = {x["id"]: x for x in await policy_runs(db, p.id)}
                    prev, base = rd.get(r.parent_run_id), rd.get(r.chain_id)
                args = _agent_args(r, p, prev, base)
                r.state, r.started_at = "sent", _now()
                step(r, "sent", f"backup_run ({r.requested_type or 'full'}) sent to {r.agent_name} ({p.kind}: "
                                + (f"{(p.source or {}).get('engine')} {(p.source or {}).get('method')} service {(p.source or {}).get('service_name')}"
                                   if p.kind == "database" else f"{len((p.source or {}).get('paths') or [])} path(s)")
                                + (", encrypted" if r.encrypted else "") + ")")
                await db.commit()
                rep = await _send(r.agent_name, "backup_run", args, timeout=120)
                async with get_async_session() as db2:
                    r2, _, _ = await _load(db2, run_id)
                    if rep is None or not rep.get("success"):
                        _merge_agent_log(r2, (rep or {}).get("log") or [])
                        await db2.commit()
                        await _fail(run_id, (rep or {}).get("error") or f"agent {r.agent_name} did not answer backup_run "
                                    "(offline, or older than 9.3 without the backup commands)")
                        return
                    _merge_agent_log(r2, rep.get("log") or [])
                    r2.state = "dumping"
                    r2.last_poll_at = _now()
                    r2.progress = {"phase": "dumping"}
                    step(r2, "dumping", f"agent started the dump in {rep.get('staging')}" + (f" with {rep.get('tool_version')}" if rep.get("tool_version") else ""))
                    await db2.commit()
            elif r.state in ("completing", "verifying", "retention"):
                await db.commit()
                await _fail(run_id, f"interrupted: the RADIS server restarted while the run was {r.state} - run it again")
                return
            else:
                await db.commit()
        # ── poll ──
        up: Optional[dict] = None
        last_progress = _now()
        last_bytes = -1
        while True:
            await asyncio.sleep(POLL_SECONDS)
            async with get_async_session() as db:
                r, p, d = await _load(db, run_id)
                if r is None or r.state in TERMINAL:
                    return
                agent = r.agent_name
                if r.state == "cancelling":
                    await db.commit()
                    await _send(agent, "backup_cancel", {"job_id": job_id, "staging_dir": staging}, timeout=60)
                    if up and up.get("mp") and store:
                        try:
                            await store.abort_multipart(up["mp"], up["key"])
                            await store.finish(up["mp"])
                        except Exception:  # noqa: BLE001
                            pass
                    await _fail(run_id, "cancelled by an admin; the agent stopped and deleted its staging folder", state="cancelled")
                    return
                if up is None and r.upload and r.upload.get("ranges") and r.state in ("uploading",):
                    up = dict(r.upload)
                    store = await store_for(db, d)
                await db.commit()
            st = await _send(agent, "backup_status", {"job_id": job_id, "staging_dir": staging}, timeout=30)
            async with get_async_session() as db:
                r, p, d = await _load(db, run_id)
                if st is None or (st.get("transport_error")):
                    if _now() - (r.last_poll_at or _now()) > SILENT_LIMIT:
                        await db.commit()
                        await _fail(run_id, f"agent {agent} did not answer backup_status for {int(SILENT_LIMIT.total_seconds() // 60)} min")
                        return
                    await db.commit()
                    continue
                r.last_poll_at = _now()
                _merge_agent_log(r, st.get("log") or [])
                ast = st.get("state")
                if ast in ("failed", "cancelled", "unknown") or not st.get("success", True):
                    await db.commit()
                    await _fail(run_id, f"agent: {st.get('error') or ast}")
                    return
                if ast == "dumping":
                    if r.started_at and _now() - r.started_at > DUMP_LIMIT:
                        await db.commit()
                        await _send(agent, "backup_cancel", {"job_id": job_id, "staging_dir": staging})
                        await _fail(run_id, "the dump ran longer than 24 h and was stopped")
                        return
                    await db.commit()
                    continue
                if ast == "ready" and up is None:
                    art = st.get("artifact") or {}
                    r.artifact, r.state = art, "ready"
                    r.checksum = art.get("sha256")
                    await _apply_artifact(db, r, art)
                    step(r, "ready", f"agent produced {art.get('name')} ({art.get('size')} bytes, sha256 {art.get('sha256')})")
                    store, up, key = await _prepare_upload(db, r, p, d, art)
                    nums = [n for n, _, _ in up["ranges"]][:BATCH_PARTS]
                    batch = await _plan_batch(store, up, key, nums, _ttl(p))
                    up["sent"] = nums
                    r.upload, r.state = up, "uploading"
                    r.progress = {"phase": "uploading", "bytes_done": 0, "bytes_total": int(art["size"]), "parts_done": 0,
                                  "parts_total": len(up["ranges"])}
                    await db.commit()
                    rep = await _send(agent, "backup_upload", {"job_id": job_id, "parts": batch, "md5": store.md5,
                                                               "threads": int((p.options or {}).get("upload_threads") or 2)}, timeout=60)
                    if not rep or not rep.get("success"):
                        raise ST.StoreError(d.provider, "upload", None, "AgentRefused", (rep or {}).get("error") or "no answer to backup_upload")
                    last_progress = _now()
                    continue
                if ast in ("uploading", "batch_done") and up is not None:
                    bd = int(st.get("bytes_done") or 0)
                    if bd != last_bytes:
                        last_bytes, last_progress = bd, _now()
                    parts = st.get("parts") or {}
                    for n_s, res in parts.items():
                        if res.get("ok"):
                            up["etags"][str(int(n_s))] = res.get("etag") or ""
                    r.progress = {**(r.progress or {}), "bytes_done": bd, "parts_done": len(up["etags"])}
                    if ast == "uploading":
                        if _now() - last_progress > STALL_LIMIT:
                            await db.commit()
                            await _send(agent, "backup_cancel", {"job_id": job_id, "staging_dir": staging})
                            raise ST.StoreError(d.provider, "upload", None, "Stalled", f"no upload progress for {int(STALL_LIMIT.total_seconds() // 60)} min")
                        r.upload = dict(up)
                        await db.commit()
                        continue
                    # batch_done: failed parts are re-signed, the rest sent, or everything is complete
                    all_n = [n for n, _, _ in up["ranges"]]
                    failed = [int(n) for n in up.get("sent", []) if str(int(n)) not in up["etags"]]
                    for n in failed:
                        up["tries"][str(n)] = int(up["tries"].get(str(n), 0)) + 1
                        res = parts.get(str(n)) or {}
                        step(r, "part retry", f"part {n}: {res.get('error') or 'not uploaded'} - re-signing (attempt {up['tries'][str(n)] + 1})")
                    too_many = [n for n in failed if up["tries"][str(n)] >= PART_RETRIES]
                    if too_many:
                        res = parts.get(str(too_many[0])) or {}
                        r.upload = dict(up)
                        await db.commit()
                        raise ST.StoreError(d.provider, "upload", res.get("status"), "PartFailed",
                                            f"part {too_many[0]} failed {PART_RETRIES} times: {res.get('error')}")
                    todo = failed + [n for n in all_n if str(n) not in up["etags"] and n not in failed]
                    if not todo:
                        r.upload = dict(up)
                        step(r, "uploaded", f"{len(up['etags'])} part(s) uploaded by the agent")
                        await db.commit()
                        art = dict(r.artifact or {})
                        await _complete(run_id, store, up, art, p.id, cleanup_agent=(agent, job_id, staging))
                        return
                    nums = todo[:BATCH_PARTS]
                    batch = await _plan_batch(store, up, up["key"], nums, _ttl(p))
                    up["sent"] = nums
                    r.upload = dict(up)
                    step(r, "batch", f"signed {len(nums)} more part(s): {nums[0]}..{nums[-1]}")
                    await db.commit()
                    rep = await _send(agent, "backup_upload", {"job_id": job_id, "parts": batch, "md5": store.md5,
                                                               "threads": int((p.options or {}).get("upload_threads") or 2)}, timeout=60)
                    if not rep or not rep.get("success"):
                        raise ST.StoreError(d.provider, "upload", None, "AgentRefused", (rep or {}).get("error") or "no answer to backup_upload")
                    last_progress = _now()
                    continue
                await db.commit()
    except ST.StoreError as e:
        if store and up and up.get("mp"):
            try:
                await store.abort_multipart(up["mp"], up["key"])
                await store.finish(up["mp"])
            except Exception:  # noqa: BLE001
                pass
        await _fail(run_id, str(e))
    finally:
        if store is not None:
            await store.aclose()


async def _drive_self(run_id: int) -> None:
    from backup import selfbackup as SB
    from backup import uploader as UP
    job_id = f"glx-{run_id}"
    store: Optional[ST.Store] = None
    try:
        async with get_async_session() as db:
            r, p, d = await _load(db, run_id)
            if r.state == "cancelling":
                r.state, r.finished_at = "cancelled", _now()
                step(r, "cancelled", "cancelled before it started")
                await db.commit()
                return
            r.state, r.started_at = "dumping", _now()
            r.upload = {"boot": BOOT_ID}
            r.progress = {"phase": "dumping"}
            step(r, "dumping", "RADIS self-backup started on this server")
            include = list((p.source or {}).get("include") or SB.INCLUDE_DEFAULT)
            o = dict(p.options or {})
            server_major = None
            try:
                from sqlalchemy import text
                server_major = int(str((await db.execute(text("SHOW server_version_num"))).scalar()) or 0) // 10000 or None
            except Exception:  # noqa: BLE001
                server_major = None
            key = policy_key(p, r.key_id) if o.get("encrypt") else None
            if o.get("encrypt") and key is None:
                raise ValueError("encryption is on but the policy has no key - rotate the key on the policy")
            await db.commit()
        logs: list[tuple[str, str, str]] = []

        def log(name: str, detail: str) -> None:
            logs.append((_iso(_now()), name, detail))
        try:
            art = await SB.build(job_id, include, log, server_major=server_major, level=int(o.get("level") or 6))
        finally:
            async with get_async_session() as db:
                r, _, _ = await _load(db, run_id)
                for t, n, dt in logs:
                    step(r, n, dt, t=t)
                await db.commit()
        path = art["path"]
        if key is not None:
            from backup import cryptfile as C
            enc = path + ".enc"
            res = await asyncio.to_thread(C.encrypt_file, path, enc, key)
            os.remove(path)
            path, sha = enc, res["sha256"]
            enc_detail = f"AES-256-GCM, key id {C.key_id(key)}, {res['bytes_out']} bytes"
        else:
            sha = await asyncio.to_thread(SB._sha, path)
            enc_detail = None
        artifact = {"name": os.path.basename(path), "size": os.path.getsize(path), "sha256": sha, "format": art["format"],
                    "members": art["members"], "encrypted": key is not None}
        async with get_async_session() as db:
            r, p, d = await _load(db, run_id)
            if enc_detail:
                step(r, "encrypted", enc_detail)
            r.artifact, r.state, r.checksum = artifact, "ready", sha
            step(r, "ready", f"{artifact['name']} ({artifact['size']} bytes, sha256 {sha})")
            store, up, okey = await _prepare_upload(db, r, p, d, artifact)
            up["boot"] = BOOT_ID
            r.upload, r.state = up, "uploading"
            r.progress = {"phase": "uploading", "bytes_done": 0, "bytes_total": artifact["size"], "parts_done": 0, "parts_total": len(up["ranges"])}
            ttl, threads = _ttl(p), int((p.options or {}).get("upload_threads") or 2)
            await db.commit()
        done_bytes = [0]
        todo = [n for n, _, _ in up["ranges"]]
        while todo:
            async with get_async_session() as db:
                r, _, _ = await _load(db, run_id)
                if r.state == "cancelling":
                    await db.commit()
                    if up.get("mp"):
                        await store.abort_multipart(up["mp"], okey)
                        await store.finish(up["mp"])
                    await _fail(run_id, "cancelled by an admin", state="cancelled")
                    return
                await db.commit()
            nums = todo[:BATCH_PARTS]
            batch = await _plan_batch(store, up, okey, nums, ttl)
            res = await UP.upload_parts(path, batch, md5=store.md5, threads=threads, transport=ST.TRANSPORT.get("t"),
                                        progress=lambda k: done_bytes.__setitem__(0, done_bytes[0] + k))
            retry = []
            for n, x in res.items():
                if x["ok"]:
                    up["etags"][str(n)] = x.get("etag") or ""
                else:
                    up["tries"][str(n)] = int(up["tries"].get(str(n), 0)) + 1
                    if up["tries"][str(n)] >= PART_RETRIES:
                        raise ST.StoreError(d.provider, "upload", x.get("status"), "PartFailed", f"part {n} failed {PART_RETRIES} times: {x.get('error')}")
                    retry.append(n)
            todo = retry + [n for n in todo if n not in nums]
            async with get_async_session() as db:
                r, _, _ = await _load(db, run_id)
                r.upload = dict(up)
                r.progress = {**(r.progress or {}), "bytes_done": done_bytes[0], "parts_done": len(up["etags"])}
                for n in retry:
                    step(r, "part retry", f"part {n}: {res[n].get('error')} - re-signing")
                await db.commit()
        await _complete(run_id, store, up, artifact, p.id)
    except ST.StoreError as e:
        await _fail(run_id, str(e))
    except (RuntimeError, ValueError) as e:
        await _fail(run_id, str(e))
    finally:
        SB.cleanup(job_id)
        if store is not None:
            await store.aclose()


# ── on-demand helpers used by the API ───────────────────────────────────────
async def download_links(db, run: BackupRuns, ttl_minutes: int = 15) -> list[dict]:
    d = await db.get(BackupDestinations, run.destination_id)
    if d is None:
        raise ValueError("the destination of this run was deleted")
    if (run.retention or {}).get("deleted"):
        raise ValueError("retention already deleted this backup from the bucket")
    ttl = max(1, min(int(ttl_minutes), 720)) * 60
    out = []
    async with await store_for(db, d) as s:
        for o in run.objects or []:
            out.append({"key": o["key"], "role": o.get("role"), "size": o.get("size"), "url": await s.presign_get(o["key"], ttl),
                        "expires_at": _iso(_now() + timedelta(seconds=ttl))})
    return out
