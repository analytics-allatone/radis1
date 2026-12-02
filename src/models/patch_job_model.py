"""Patch jobs (v9.3): install updates, roll back an update, OS version upgrade.

PatchJobBatches   one order: kind (install | rollback | os_check | os_upgrade), which agents
                  (explicit list / groups / all, optionally one OS), what to do (`params`:
                  scope security | critical_important | all | items, items, reboot policy,
                  rollback target, upgrade method / ISO path / target), how many agents at a
                  time, stop after N failures, start time and optional maintenance-window end
                  (queued agents not started before it are skipped), the schedule that
                  created it; state + counters for the console.
PatchJobs         one row per agent per batch, driven by patching/service.py:
                  queued -> sent -> running -> rebooting -> verifying -> done / partial, or
                  failed / offline / skipped / cancelled. `steps` holds the server's and the
                  agent's progress lines, `progress` the last n/m, `result` what the agent
                  reported (installed / failed updates, leapp inhibitors, verification),
                  `log` the agent's text log of the job.
PatchSchedules    recurring patch windows: daily or weekly (weekdays), window start HH:MM in
                  an IANA time zone and its length; the loop creates one install batch per
                  window and skips the window when it was missed.
"""
from __future__ import annotations

from sqlalchemy import Column, Integer, String, Boolean, Text, TIMESTAMP, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class PatchJobBatches(Base):
    __tablename__ = "patch_job_batches"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    kind = Column(String(16), nullable=False, index=True)               # install | rollback | os_check | os_upgrade
    scope = Column(JSONB, nullable=False, default=dict)                 # {kind: agents|groups|all, agents, group_ids, os}
    params = Column(JSONB, nullable=False, default=dict)                # what to do on each agent (see module doc)
    concurrency = Column(Integer, nullable=False, default=5)
    stop_after_failures = Column(Integer, nullable=False, default=3)
    start_at = Column(TIMESTAMP(timezone=True))                         # nothing is sent before
    window_end = Column(TIMESTAMP(timezone=True))                       # queued agents are skipped after
    schedule_id = Column(Integer, index=True)
    state = Column(String(16), nullable=False, default="queued", index=True)   # queued | running | paused | done | cancelled | stopped
    counts = Column(JSONB, nullable=False, default=dict)
    error = Column(Text)
    # v9.16: {policy: apply deferral + exceptions, ha_order, ring, cycle: the schedule window this ring batch belongs to}
    options = Column(JSONB, nullable=False, default=dict)
    alerted = Column(Boolean, nullable=False, default=False)            # PATCH-INSTALL-FAILED raised for this batch
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, server_default=func.now())
    started_at = Column(TIMESTAMP(timezone=True))
    finished_at = Column(TIMESTAMP(timezone=True))


class PatchJobs(Base):
    __tablename__ = "patch_jobs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    batch_id = Column(Integer, nullable=False, index=True)
    agent_job_id = Column(String(64), index=True)                       # the job id the agent stores (unique per server)
    agent_name = Column(String(200), nullable=False, index=True)
    os = Column(String(16))
    kind = Column(String(16), nullable=False)
    state = Column(String(16), nullable=False, default="queued", index=True)
    phase = Column(String(32))                                          # the agent's last progress phase
    params = Column(JSONB, nullable=False, default=dict)                # per-agent extras (pre-check job id ...)
    progress = Column(JSONB)                                            # {phase, n, m, item}
    steps = Column(JSONB, nullable=False, default=list)                 # [{t, step, detail, src}]
    result = Column(JSONB)                                              # the agent's result / verification
    reboot = Column(JSONB)                                              # {required, policy, scheduled_at, delay_seconds, command}
    os_before = Column(JSONB)
    os_after = Column(JSONB)
    log = Column(Text)                                                  # the agent's text log (tail)
    error = Column(Text)
    alerts = Column(JSONB, nullable=False, default=dict)                # {rule_id: iso} raised once per job
    attempts = Column(Integer, nullable=False, default=0)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, server_default=func.now())
    sent_at = Column(TIMESTAMP(timezone=True))
    started_at = Column(TIMESTAMP(timezone=True))
    reboot_at = Column(TIMESTAMP(timezone=True))
    back_online_at = Column(TIMESTAMP(timezone=True))
    finished_at = Column(TIMESTAMP(timezone=True))
    last_event_at = Column(TIMESTAMP(timezone=True))
    last_poll_at = Column(TIMESTAMP(timezone=True))


class PatchSchedules(Base):
    __tablename__ = "patch_schedules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    scope = Column(JSONB, nullable=False, default=dict)                 # like a batch
    params = Column(JSONB, nullable=False, default=dict)                # install params (scope, items, reboot)
    frequency = Column(String(8), nullable=False, default="weekly")     # daily | weekly | monthly
    weekdays = Column(JSONB, nullable=False, default=list)              # 0 = Monday ... 6 = Sunday (weekly)
    window_start = Column(String(5), nullable=False, default="02:00")   # HH:MM local time
    window_minutes = Column(Integer, nullable=False, default=180)
    timezone = Column(String(64), nullable=False, default="UTC")        # IANA name
    concurrency = Column(Integer, nullable=False, default=5)
    stop_after_failures = Column(Integer, nullable=False, default=3)
    # v9.16
    monthly = Column(JSONB)                                             # the rule of a monthly schedule (patching/schedule.py)
    use_rings = Column(Boolean, nullable=False, default=False)          # Test -> Pilot -> Production, each only after the one before succeeded
    ring_gap_days = Column(Integer, nullable=False, default=0)          # 0 = one after the other in the same window; n = n days later, same time
    ha_order = Column(Boolean, nullable=False, default=True)            # machines of one HA set one at a time
    ring_state = Column(JSONB)                                          # the ring that comes next in the running cycle
    next_run_at = Column(TIMESTAMP(timezone=True), index=True)
    last_run_at = Column(TIMESTAMP(timezone=True))
    last_batch_id = Column(Integer)
    last_result = Column(Text)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, server_default=func.now())
    updated_by = Column(String(255))
    updated_at = Column(TIMESTAMP(timezone=True))
