"""WAF HA group autoscaling (v9.4): one scaling policy per gateway group and the history of
every scaling decision / action with its full step log.

WafScalingPolicies  — the policy of one HA group: enabled, mode (off | recommend | automatic),
                      paused, min / max nodes, per-metric scale-out / scale-in thresholds
                      (average CPU %, memory %, requests/s per node, active connections per
                      node, upstream p95 latency) with their evaluation windows, step sizes,
                      cooldowns, scheduled minimums in a time zone, max node changes per hour,
                      protection of the nodes RADIS did not create, drain settings.
                      Evaluated by waf_engine/autoscale.py every 30 s.
WafScalingActions   — one scale-out / scale-in (automatic, console "Scale out / in now") or one
                      recommendation (recommend-only mode, manual groups): the decision with
                      its reasons and the metrics at that moment, the node jobs it drives
                      (cloud/provision.py), the NLB drain state and a step timeline. A
                      persistent state machine: the loop resumes it after a restart.

Neither table is a TimescaleDB hypertable (ordinary primary keys).
"""
from sqlalchemy import Column, Integer, String, Text, Boolean, TIMESTAMP, Index, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class WafScalingPolicies(Base):
    __tablename__ = "waf_scaling_policies"

    id = Column(Integer, primary_key=True, autoincrement=True)
    group_id = Column(Integer, nullable=False, unique=True)            # WafGatewayGroups.id
    enabled = Column(Boolean, nullable=False, default=False)
    mode = Column(String(16), nullable=False, default="recommend")     # off | recommend | automatic
    paused = Column(Boolean, nullable=False, default=False)            # automatic actions paused (console or after a failure)
    paused_reason = Column(Text)
    paused_by = Column(String(255))
    paused_at = Column(TIMESTAMP(timezone=True))
    min_nodes = Column(Integer, nullable=False, default=1)
    max_nodes = Column(Integer, nullable=False, default=4)
    # {"cpu_pct": {"out": 75, "in": 30}, "rps_per_node": {"out": 400, "in": 100}, ...} (null = off)
    metrics = Column(JSONB)
    out_window_min = Column(Integer, nullable=False, default=5)        # ANY out-threshold held this long → scale out
    in_window_min = Column(Integer, nullable=False, default=15)        # ALL in-thresholds held this long → scale in
    step_out = Column(Integer, nullable=False, default=1)              # +1 / +2
    step_in = Column(Integer, nullable=False, default=1)               # -1
    cooldown_out_min = Column(Integer, nullable=False, default=5)
    cooldown_in_min = Column(Integer, nullable=False, default=15)
    # [{"days": [0..6] (Mon=0), "start": "09:00", "end": "19:00", "min_nodes": 3}] in `timezone`
    schedules = Column(JSONB)
    timezone = Column(String(64), nullable=False, default="UTC")
    max_changes_per_hour = Column(Integer, nullable=False, default=4)  # nodes added + removed in any 60 min
    protect_manual = Column(Boolean, nullable=False, default=True)     # never scale in below the non-RADIS nodes
    scale_in_scope = Column(String(16), nullable=False, default="autoscaled")   # autoscaled | guardlynx
    scale_in_pick = Column(String(16), nullable=False, default="newest")        # newest | least_loaded
    drain_timeout_s = Column(Integer, nullable=False, default=300)
    drain_connections = Column(Integer, nullable=False, default=1)     # "drained" at or below (nginx counts its status probe)
    account_id = Column(Integer)                                       # CloudAccounts.id (null = the NLB's account)
    warm_pool = Column(Integer, nullable=False, default=0)             # v9.5: stopped standby nodes kept ready (OCI)
    last_eval_at = Column(TIMESTAMP(timezone=True))
    last_evaluation = Column(JSONB)                                    # the last decision summary (console "next evaluation")
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class WafScalingActions(Base):
    __tablename__ = "waf_scaling_actions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    group_id = Column(Integer, nullable=False)
    group_name = Column(String(120))
    direction = Column(String(8), nullable=False)                      # out | in
    kind = Column(String(16), nullable=False)                          # automatic | manual | recommend
    trigger = Column(String(16))                                       # metrics | schedule | minimum | console
    # running | succeeded | failed | recommended
    state = Column(String(16), nullable=False, default="running")
    step = Column(String(32))                                          # see waf_engine/autoscale.py OUT_STEPS / IN_STEPS
    count = Column(Integer, nullable=False, default=1)
    nodes_before = Column(Integer)
    nodes_target = Column(Integer)
    reasons = Column(JSONB)                                            # ["average CPU 91% >= 75% for 5 min", ...]
    metrics = Column(JSONB)                                            # current values at the decision
    job_ids = Column(JSONB)                                            # WafCloudNodes.id driven by this action
    gateway_ids = Column(JSONB)
    gateway_names = Column(JSONB)
    # scale in: {"gateway_id", "job_id", "ip", "sets": {"http": "pending|draining|drained"}, "work_request_id",
    #            "drained_at", "connections"}
    drain = Column(JSONB)
    mirrored = Column(JSONB)                                           # {job_id: ts of the last job timeline entry copied}
    advice = Column(Text)                                              # recommendation text (+ manual install command)
    steps = Column(JSONB)                                              # [{ts, step, ok, message}]
    error = Column(Text)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())
    step_started_at = Column(TIMESTAMP(timezone=True))
    finished_at = Column(TIMESTAMP(timezone=True))

    __table_args__ = (
        Index("ix_waf_scaling_actions_group", "group_id", "created_at"),
        Index("ix_waf_scaling_actions_state", "state"),
    )
