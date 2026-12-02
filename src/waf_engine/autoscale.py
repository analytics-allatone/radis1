"""WAF HA group autoscaling (v9.4): scale a gateway group out and in automatically on load.

A scaling policy per group (models/waf_autoscale_model.py WafScalingPolicies) holds, per
metric, a scale-out and a scale-in threshold:

    cpu_pct          average CPU % of the group's nodes            (waf_node_metrics, every ~10 s)
    mem_pct          average memory %                              (waf_node_metrics)
    rps_per_node     requests/s per node                           (waf_node_metrics; rollups for old agents)
    conn_per_node    nginx active connections per node             (waf_node_metrics)
    upstream_p95_ms  p95 of the origin (upstream) response time    (waf_traffic_rollups.up_hist)

Every value already comes from the gateway's status report / traffic rollups — nothing new is
asked of the gateway, so the gateway package stays at its 9.3 version.

Decision (pure, `evaluate` + `decide`, unit-tested):
  * scale OUT when ANY out-threshold held for the whole out window (default 5 min), or when the
    group has fewer nodes than its minimum / the scheduled minimum in force (e.g. weekdays
    09:00-19:00 Asia/Kolkata min 3); step +1 or +2, never above max_nodes;
  * scale IN when ALL configured in-thresholds held for the whole in window (default 15 min);
    step -1, never below min_nodes / the scheduled minimum / (protect_manual) the number of
    nodes RADIS did not create; only RADIS-created OCI nodes are ever removed;
  * cooldowns after any action (out 5 min, in 15 min), at most `max_changes_per_hour` nodes
    added + removed in any 60 min, never two actions per group at once (an action or a node job
    in flight blocks), nothing while paused.

Modes: off; recommend (the decision is recorded as a "recommended" action and raised as
WAF-AUTOSCALE-RECOMMEND, nothing changes); automatic (only for groups behind an OCI Network Load
Balancer — a manual group always gets recommendations with the manual install command).

Actions (WafScalingActions, a persistent state machine advanced every 10 s, resumed after a
restart; every step goes to the action's timeline):
  scale out   launch (one cloud/provision.py node job per node: VM from the group's template,
              cloud-init bootstrap) → provision (VM running → gateway enrolled and online →
              the group's sites deployed on it → added to both NLB backend sets) → done
  scale in    select (the newest or least loaded RADIS-created node) → drain (OCI
              UpdateBackend isDrain=true on both backend sets + the gateway's drain flag: the NLB
              sends no NEW connections, existing ones continue) → wait_drain (until the node
              reports <= drain_connections open connections, or drain_timeout_s) → remove
              (cloud/provision.py removal: delete the backends, terminate the VM with its boot
              volume, unregister the gateway) → done
A failure stops the action (a drain is rolled back), raises WAF-AUTOSCALE-FAILED, pauses the
automatic mode of that group (an admin resumes it) and leaves the group serving.

The loop runs in every API process but acts only while holding a PostgreSQL advisory lock
(db/locks.advisory_lock) — one driver at a time.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timedelta, timezone
from typing import Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, or_, select, update

LOCK_KEY = 0x47_4C_58_94_A5                     # pg advisory lock id of the autoscale loop ("GLX" 9.4)
TICK_S = 10                                     # actions advance this often
FAST_TICK_S = 2                                 # v9.5: while an action is running
POOL_MAX = 10                                   # v9.5: at most this many stopped standby nodes per group
EVAL_EVERY_S = 30                               # policies are evaluated this often
CHART_MINUTES = 60                              # minutes of metrics shown / loaded
OUT_TIMEOUT_S = 60 * 60                         # a scale-out (VM + install + sites + NLB) must finish within this
REMOVE_TIMEOUT_S = 30 * 60                      # the removal (backends, terminate, unregister)
DRAIN_STEP_TIMEOUT_S = 15 * 60                  # the NLB drain work requests
FRESH_LOAD_S = 60                               # a node's load report counts as current this long
MODES = ("off", "recommend", "automatic")

# key: (label, unit, max accepted)
METRICS = {
    "cpu_pct": ("average CPU", "%", 100),
    "mem_pct": ("average memory", "%", 100),
    "rps_per_node": ("requests/s per node", "req/s", 10_000_000),
    "conn_per_node": ("active connections per node", "", 100_000_000),
    "upstream_p95_ms": ("upstream p95 latency", "ms", 600_000),
}
DEFAULTS: dict = {
    "enabled": False, "mode": "recommend", "min_nodes": 1, "max_nodes": 4,
    "metrics": {"cpu_pct": {"out": 75, "in": 30}, "mem_pct": {"out": None, "in": None},
                "rps_per_node": {"out": None, "in": None}, "conn_per_node": {"out": None, "in": None},
                "upstream_p95_ms": {"out": None, "in": None}},
    "out_window_min": 5, "in_window_min": 15, "step_out": 1, "step_in": 1,
    "cooldown_out_min": 5, "cooldown_in_min": 15, "schedules": [], "timezone": "UTC",
    "max_changes_per_hour": 4, "protect_manual": True, "scale_in_scope": "autoscaled", "scale_in_pick": "newest",
    "drain_timeout_s": 300, "drain_connections": 1, "account_id": None,
    "warm_pool": 0,
}
FIELDS = tuple(DEFAULTS)
OUT_STEPS = [("launch", "Create the VM(s) in Oracle Cloud"),
             ("provision", "VM running, gateway enrolled, sites deployed, added to the load balancer"),
             ("done", "Done")]
IN_STEPS = [("select", "Pick the node to remove"), ("drain", "Drain the node in the load balancer"),
            ("wait_drain", "Wait for open connections to close"),
            ("remove", "Remove the backends, terminate the VM and its boot volume, unregister"), ("done", "Done")]
_state: dict = {"last_eval": None, "last_error": None, "ticks": 0}

HHMM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
DAY_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


# ── validation ───────────────────────────────────────────────────────────────
class PolicyError(ValueError):
    """The policy is not acceptable; the message says which field and why."""


def _number(v, label: str, lo: float, hi: float, integer: bool = False):
    if v is None or v == "":
        return None
    if isinstance(v, bool):
        raise PolicyError(f"{label} must be a number")
    try:
        f = float(v)
    except (TypeError, ValueError):
        raise PolicyError(f"{label} must be a number") from None
    if f != f or not lo <= f <= hi:                    # NaN or out of range
        raise PolicyError(f"{label} must be between {lo:g} and {hi:g}")
    if integer:
        if f != int(f):
            raise PolicyError(f"{label} must be a whole number")
        return int(f)
    return int(f) if f == int(f) else round(f, 2)


def _required_int(d: dict, key: str, label: str, lo: int, hi: int) -> int:
    v = _number(d.get(key, DEFAULTS[key]), label, lo, hi, integer=True)
    if v is None:
        raise PolicyError(f"{label} is required")
    return v


def zone(name: Optional[str]) -> ZoneInfo:
    try:
        return ZoneInfo(name or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        raise PolicyError(f"unknown time zone '{name}' - use an IANA name such as Asia/Kolkata or UTC") from None


def validate_policy(d: Optional[dict]) -> dict:
    """A complete, normalised policy from the console's JSON (missing keys take DEFAULTS).
    Raises PolicyError naming the field: min <= max (1-32), thresholds within their range and
    scale-in below scale-out for the same metric, windows 1-60 min, steps (+1/+2, -1), cooldowns
    1-1440 min, schedules (days 0-6 = Mon-Sun, HH:MM start != end, minimum within min..max),
    time zone, max changes per hour 1-32, drain timeout 30-3600 s, drain connections 0-1000.
    An enabled policy in recommend / automatic mode needs a scale-out threshold or a schedule."""
    d = dict(d or {})
    out: dict = {}
    out["enabled"] = bool(d.get("enabled", DEFAULTS["enabled"]))
    mode = str(d.get("mode", DEFAULTS["mode"]) or "").strip()
    if mode not in MODES:
        raise PolicyError("mode must be off, recommend or automatic")
    out["mode"] = mode
    out["min_nodes"] = _required_int(d, "min_nodes", "minimum nodes", 1, 32)
    out["max_nodes"] = _required_int(d, "max_nodes", "maximum nodes", 1, 32)
    if out["min_nodes"] > out["max_nodes"]:
        raise PolicyError(f"minimum nodes ({out['min_nodes']}) must not exceed maximum nodes ({out['max_nodes']})")
    raw = d.get("metrics", DEFAULTS["metrics"])
    if raw is not None and not isinstance(raw, dict):
        raise PolicyError("metrics must be an object")
    unknown = sorted(set(raw or {}) - set(METRICS))
    if unknown:
        raise PolicyError(f"unknown metric(s): {', '.join(unknown)}")
    metrics: dict = {}
    for k, (label, unit, mx) in METRICS.items():
        th = (raw or {}).get(k) or {}
        if not isinstance(th, dict):
            raise PolicyError(f"{label}: thresholds must be an object {{out, in}}")
        o = _number(th.get("out"), f"{label} scale-out threshold", 0.01, mx)
        i = _number(th.get("in"), f"{label} scale-in threshold", 0.01, mx)
        if o is not None and i is not None and i >= o:
            raise PolicyError(f"{label}: the scale-in threshold ({i:g}{unit}) must be below the scale-out threshold "
                              f"({o:g}{unit}), otherwise the group would scale out and in again")
        metrics[k] = {"out": o, "in": i}
    out["metrics"] = metrics
    out["out_window_min"] = _required_int(d, "out_window_min", "scale-out window", 1, 60)
    out["in_window_min"] = _required_int(d, "in_window_min", "scale-in window", 1, 60)
    out["step_out"] = _required_int(d, "step_out", "scale-out step", 1, 2)
    out["step_in"] = _required_int(d, "step_in", "scale-in step", 1, 1)
    out["cooldown_out_min"] = _required_int(d, "cooldown_out_min", "scale-out cooldown", 1, 1440)
    out["cooldown_in_min"] = _required_int(d, "cooldown_in_min", "scale-in cooldown", 1, 1440)
    tz = str(d.get("timezone") or "UTC").strip()
    zone(tz)
    out["timezone"] = tz
    scheds = d.get("schedules") or []
    if not isinstance(scheds, list) or len(scheds) > 12:
        raise PolicyError("schedules must be a list of at most 12 entries")
    out["schedules"] = []
    for n, e in enumerate(scheds, 1):
        if not isinstance(e, dict):
            raise PolicyError(f"schedule {n} must be an object")
        days = e.get("days")
        if not isinstance(days, list) or not days or any(isinstance(x, bool) or not isinstance(x, int) or not 0 <= x <= 6 for x in days):
            raise PolicyError(f"schedule {n}: pick at least one day (0 = Monday ... 6 = Sunday)")
        st, en = str(e.get("start") or ""), str(e.get("end") or "")
        if not HHMM.match(st) or not HHMM.match(en):
            raise PolicyError(f"schedule {n}: start and end must be HH:MM (24 h)")
        if st == en:
            raise PolicyError(f"schedule {n}: start and end must differ (an end before the start runs past midnight)")
        mn = _number(e.get("min_nodes"), f"schedule {n} minimum nodes", 1, 32, integer=True)
        if mn is None:
            raise PolicyError(f"schedule {n}: minimum nodes is required")
        if mn > out["max_nodes"]:
            raise PolicyError(f"schedule {n}: minimum nodes ({mn}) exceeds the maximum ({out['max_nodes']})")
        out["schedules"].append({"days": sorted(set(days)), "start": st, "end": en, "min_nodes": mn})
    out["max_changes_per_hour"] = _required_int(d, "max_changes_per_hour", "max node changes per hour", 1, 32)
    out["protect_manual"] = bool(d.get("protect_manual", DEFAULTS["protect_manual"]))
    scope = str(d.get("scale_in_scope", DEFAULTS["scale_in_scope"]) or "")
    if scope not in ("autoscaled", "guardlynx"):
        raise PolicyError("scale-in scope must be autoscaled or guardlynx")
    out["scale_in_scope"] = scope
    pick = str(d.get("scale_in_pick", DEFAULTS["scale_in_pick"]) or "")
    if pick not in ("newest", "least_loaded"):
        raise PolicyError("scale-in pick must be newest or least_loaded")
    out["scale_in_pick"] = pick
    out["drain_timeout_s"] = _required_int(d, "drain_timeout_s", "drain timeout", 30, 3600)
    out["drain_connections"] = _required_int(d, "drain_connections", "drained at connections", 0, 1000)
    acct = d.get("account_id")
    out["account_id"] = _number(acct, "Oracle Cloud account", 1, 2 ** 31, integer=True) if acct not in (None, "", 0, "0") else None
    wp = _number(d.get("warm_pool", 0) if d.get("warm_pool") not in (None, "") else 0, "warm pool", 0, POOL_MAX, integer=True)
    out["warm_pool"] = int(wp or 0)
    if out["enabled"] and out["mode"] != "off" and not any(m["out"] is not None for m in metrics.values()) and not out["schedules"]:
        raise PolicyError("set at least one scale-out threshold (or a scheduled minimum) before enabling the policy")
    return out


def policy_dict(row) -> dict:
    """The policy row as the dict the engine and the console use (DEFAULTS for a missing row)."""
    if row is None:
        return {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v) for k, v in DEFAULTS.items()}
    out = {k: getattr(row, k, DEFAULTS.get(k)) for k in FIELDS}
    out["warm_pool"] = int(out.get("warm_pool") or 0)
    m = {k: {"out": None, "in": None} for k in METRICS}
    for k, v in (row.metrics or {}).items():
        if k in m and isinstance(v, dict):
            m[k] = {"out": v.get("out"), "in": v.get("in")}
    out["metrics"] = m
    out["schedules"] = list(row.schedules or [])
    out["paused"] = bool(row.paused)
    return out


# ── schedule ─────────────────────────────────────────────────────────────────
def _active(e: dict, wd: int, hm: str) -> bool:
    days = set(e.get("days") or [])
    st, en = e["start"], e["end"]
    if st < en:
        return wd in days and st <= hm < en
    return (wd in days and hm >= st) or (((wd - 1) % 7) in days and hm < en)     # past midnight


def scheduled_min(policy: dict, now: datetime) -> tuple[Optional[int], Optional[dict]]:
    """The highest scheduled minimum in force at `now` (wall-clock time in the policy's time zone,
    so DST changes move the window with the local clock), and its schedule entry."""
    tz = zone(policy.get("timezone"))
    loc = now.astimezone(tz)
    wd, hm = loc.weekday(), loc.strftime("%H:%M")
    best = None
    for e in policy.get("schedules") or []:
        if _active(e, wd, hm) and (best is None or e["min_nodes"] > best["min_nodes"]):
            best = e
    return (best["min_nodes"], best) if best else (None, None)


def schedule_label(e: Optional[dict], tzname: str) -> str:
    if not e:
        return ""
    days = e.get("days") or []
    if days == [0, 1, 2, 3, 4]:
        dl = "weekdays"
    elif len(days) == 7:
        dl = "every day"
    else:
        dl = ",".join(DAY_NAMES[d] for d in days)
    return f"{dl} {e['start']}-{e['end']} {tzname}: min {e['min_nodes']}"


# ── evaluation ───────────────────────────────────────────────────────────────
def fmt(v, unit: str = "") -> str:
    if v is None:
        return "-"
    v = float(v)
    s = f"{v:.0f}" if v >= 100 or v == int(v) else f"{v:.1f}"
    if unit == "%":
        return s + "%"
    return f"{s} {unit}".strip()


def _trim(series: list[dict]) -> list[dict]:
    s = list(series or [])
    while s and all(s[-1].get(k) is None for k in METRICS):
        s.pop()                                        # the minute in progress / an idle tail has no data yet
    return s


def _trailing(vals: list, ok) -> int:
    n = 0
    for v in reversed(vals):
        if v is None or not ok(v):
            break
        n += 1
    return n


def evaluate(policy: dict, series: list[dict]) -> dict:
    """series: per-minute group aggregates, oldest first ({"t", "nodes", <METRICS>}). A
    scale-out threshold counts when the last out_window_min minutes ALL have data and ALL are >=
    it; a scale-in threshold when the last in_window_min minutes ALL have data and ALL are <= it.
    Returns {"any_out", "all_in", "out_reasons", "in_reasons", "current", "per_metric", ...}."""
    s = _trim(series)
    nout, nin = int(policy["out_window_min"]), int(policy["in_window_min"])
    cur = s[-1] if s else {}
    per, out_r, in_r = {}, [], []
    in_set, in_all = 0, True
    for k, (label, unit, _) in METRICS.items():
        th = (policy.get("metrics") or {}).get(k) or {}
        o, i = th.get("out"), th.get("in")
        vals = [m.get(k) for m in s]
        out_min = _trailing(vals, lambda v: o is not None and float(v) >= float(o))
        in_min = _trailing(vals, lambda v: i is not None and float(v) <= float(i))
        out_hit = o is not None and out_min >= nout
        in_hit = i is not None and in_min >= nin
        per[k] = {"label": label, "unit": unit, "out": o, "in": i, "current": cur.get(k),
                  "out_minutes": out_min, "in_minutes": in_min, "out_breached": out_hit, "in_satisfied": in_hit}
        if out_hit:
            out_r.append(f"{label} {fmt(cur.get(k), unit)} >= {fmt(o, unit)} for {nout} min")
        if i is not None:
            in_set += 1
            if in_hit:
                in_r.append(f"{label} {fmt(cur.get(k), unit)} <= {fmt(i, unit)} for {nin} min")
            else:
                in_all = False
    return {"any_out": bool(out_r), "all_in": in_set > 0 and in_all, "out_reasons": out_r, "in_reasons": in_r,
            "in_thresholds": in_set, "current": {k: cur.get(k) for k in METRICS}, "nodes_reporting": cur.get("nodes"),
            "minute": cur.get("t"), "samples": len(s), "out_window_min": nout, "in_window_min": nin, "per_metric": per}


def effective_mode(policy: dict, is_oci: bool) -> str:
    """off | recommend | automatic — automatic only for a group behind an OCI load balancer."""
    if not policy.get("enabled") or policy.get("mode") == "off":
        return "off"
    if policy.get("mode") == "automatic" and is_oci:
        return "automatic"
    return "recommend"


def decide(policy: dict, ev: dict, st: dict, now: datetime) -> dict:
    """What to do now. `st`: {"nodes": members counted, "manual": nodes RADIS did not create,
    "removable": RADIS-created nodes eligible for removal, "in_flight": text or None,
    "last_change_at": end of the last real action (any direction) or None,
    "last_recommend_at": {"out": dt, "in": dt}, "changes_last_hour": nodes added + removed in the
    last 60 min, "is_oci": bool, "oci_blocker": text or None}. Returns {"action": out|in|None,
    "count", "trigger", "reasons", "blocked" (why it will not act now), "floor", "in_floor",
    "scheduled_min", "schedule", "mode", "nodes", "max_nodes", "note"}."""
    mode = effective_mode(policy, st.get("is_oci", False))
    sched, entry = scheduled_min(policy, now)
    floor = max(int(policy["min_nodes"]), sched or 0)
    in_floor = max(floor, int(st.get("manual") or 0) if policy.get("protect_manual", True) else 0)
    n = int(st.get("nodes") or 0)
    d = {"action": None, "count": 0, "trigger": None, "reasons": [], "blocked": None, "floor": floor, "in_floor": in_floor,
         "scheduled_min": sched, "schedule": schedule_label(entry, policy.get("timezone") or "UTC") or None, "mode": mode,
         "nodes": n, "max_nodes": int(policy["max_nodes"]), "note": None}
    if n < floor:
        trig = "schedule" if sched is not None and sched >= int(policy["min_nodes"]) and n < sched else "minimum"
        why = (f"scheduled minimum {sched} ({d['schedule']})" if trig == "schedule" else f"minimum {policy['min_nodes']}")
        d.update(action="out", count=floor - n, trigger=trig, reasons=[f"the group has {n} node(s), below its {why}"])
    elif ev.get("any_out"):
        d.update(action="out", count=int(policy["step_out"]), trigger="metrics", reasons=list(ev["out_reasons"]))
    elif ev.get("all_in"):
        if n > in_floor:
            d.update(action="in", count=min(int(policy["step_in"]), n - in_floor), trigger="metrics", reasons=list(ev["in_reasons"]))
        else:
            d["note"] = (f"load is below every scale-in threshold, but the group is at its floor of {in_floor} node(s)"
                         + (" (the nodes RADIS did not create are protected)" if in_floor > floor else ""))
    if d["action"] is None:
        return d
    if d["action"] == "out":
        room = int(policy["max_nodes"]) - n
        if room <= 0:
            d["blocked"] = f"the group already has {n} node(s) (maximum {policy['max_nodes']})"
            return d
        d["count"] = min(d["count"], room)
    if mode == "off":
        d["blocked"] = "the scaling policy is off" if policy.get("enabled") else "the scaling policy is not enabled"
        return d
    if policy.get("paused") and mode == "automatic":
        d["blocked"] = "automatic scaling is paused"
        return d
    if st.get("in_flight"):
        d["blocked"] = st["in_flight"]
        return d
    cool = int(policy["cooldown_out_min"] if d["action"] == "out" else policy["cooldown_in_min"])
    refs = [st.get("last_change_at")]
    if mode == "recommend":
        refs.append((st.get("last_recommend_at") or {}).get(d["action"]))
    last = max([r for r in refs if r is not None], default=None)
    if last is not None:
        left = cool * 60 - (now - last).total_seconds()
        if left > 0:
            d["blocked"] = f"cooldown: {int(-(-left // 60))} min left (scale-{d['action']} cooldown {cool} min)"
            return d
    if mode == "automatic":
        remaining = int(policy["max_changes_per_hour"]) - int(st.get("changes_last_hour") or 0)
        if remaining <= 0:
            d["blocked"] = (f"{st.get('changes_last_hour')} node change(s) in the last hour "
                            f"(limit {policy['max_changes_per_hour']} per hour)")
            return d
        d["count"] = min(d["count"], remaining)
        if d["action"] == "out" and st.get("oci_blocker"):
            d["blocked"] = st["oci_blocker"]
            return d
    if d["action"] == "in" and st.get("is_oci") and int(st.get("removable") or 0) <= 0:
        d["blocked"] = ("no node can be removed: only nodes RADIS created in Oracle Cloud"
                        + (" by the autoscaler" if policy.get("scale_in_scope", "autoscaled") == "autoscaled" else "")
                        + " are removed automatically (finished node jobs with a known private IP)")
    return d


# ── group data ───────────────────────────────────────────────────────────────
async def group_series(db, gateway_ids: list[int], minutes: int = CHART_MINUTES, now: Optional[datetime] = None) -> list[dict]:
    """Per-minute series, oldest first, every minute of the window present: per-node averages of
    CPU / memory / requests/s / connections from waf_node_metrics, then the mean over the nodes
    that reported in that minute; upstream p95 from the rollups' up_hist (all of the nodes)."""
    from apm.analytics import HIST_BOUNDS, hist_percentile
    from models.waf_gateway_model import WafNodeMetrics as M, WafTrafficRollups as T
    from sqlalchemy import Integer, cast
    now = now or now_utc()
    end = now.replace(second=0, microsecond=0)
    start = end - timedelta(minutes=minutes - 1)
    by_min: dict = {}
    roll: dict = {}
    if gateway_ids:
        q = select(M.ts, M.gateway_id, M.cpu_pct, M.mem_pct, M.rps, M.connections).where(
            M.gateway_id.in_(gateway_ids), M.ts >= start, M.ts < end + timedelta(minutes=1))
        for ts, gid, cpu, mem, rps, conn in (await db.execute(q)).all():
            k = ts.astimezone(timezone.utc).replace(second=0, microsecond=0)
            by_min.setdefault(k, {}).setdefault(gid, []).append((cpu, mem, rps, conn))
        nb = len(HIST_BOUNDS) + 1
        cols = [T.timestamp, func.sum(T.requests), func.sum(T.up_n), func.max(T.up_max)] + \
               [func.coalesce(func.sum(cast(T.up_hist[i].astext, Integer)), 0) for i in range(nb)]
        for r in (await db.execute(select(*cols).where(T.gateway_id.in_(gateway_ids), T.timestamp >= start,
                                                        T.timestamp < end + timedelta(minutes=1)).group_by(T.timestamp))).all():
            k = r[0].astimezone(timezone.utc).replace(second=0, microsecond=0)
            h = [float(x or 0) for x in r[4:4 + nb]]
            roll[k] = {"requests": int(r[1] or 0), "up_n": int(r[2] or 0),
                       "p95": hist_percentile(h, 0.95, r[3]) if int(r[2] or 0) > 0 else None}

    def mean(xs):
        xs = [float(x) for x in xs if x is not None]
        return sum(xs) / len(xs) if xs else None

    out = []
    t = start
    while t <= end:
        nodes = by_min.get(t, {})
        per = [tuple(mean([s[i] for s in rows]) for i in range(4)) for rows in nodes.values()]
        e = {"t": t.isoformat(), "nodes": len(nodes),
             "cpu_pct": mean([p[0] for p in per]), "mem_pct": mean([p[1] for p in per]),
             "rps_per_node": mean([p[2] for p in per]), "conn_per_node": mean([p[3] for p in per]),
             "upstream_p95_ms": None}
        r = roll.get(t)
        if r:
            if e["rps_per_node"] is None and r["requests"]:
                e["rps_per_node"] = r["requests"] / 60.0 / max(1, len(nodes) or len(gateway_ids))   # agents without load reports
            e["upstream_p95_ms"] = r["p95"]
        for k in METRICS:
            if e[k] is not None:
                e[k] = round(e[k], 2)
        out.append(e)
        t += timedelta(minutes=1)
    return out


async def group_nodes(db, grp) -> dict:
    """The group's gateways with their origin: "manual" (not created by RADIS), "guardlynx"
    (an Oracle Cloud VM an admin added automatically) or "autoscaler"; whether each is online /
    draining / being removed, its latest load; plus the counts the decision needs."""
    from api.v1.waf_gateway_api import ONLINE_SECONDS
    from models.cloud_model import WafCloudNodes
    from models.waf_model import WafGateways
    gws = (await db.execute(select(WafGateways).where(WafGateways.group_id == grp.id).order_by(WafGateways.id))).scalars().all()
    gws = [g for g in gws if (getattr(g, "role", None) or "waf") != "lb"]      # v9.5: LB pair nodes are not WAF nodes
    jobs = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == grp.id, WafCloudNodes.state != "removed")
                             .order_by(WafCloudNodes.id))).scalars().all()
    by_gw = {}
    for j in jobs:
        if j.gateway_id:
            by_gw[j.gateway_id] = j
    now = now_utc()
    rows = []
    for g in gws:
        j = by_gw.get(g.id)
        origin = "manual"
        if j is not None and j.mode == "automatic":
            origin = "autoscaler" if j.autoscale else "guardlynx"
        pool = (j.pool if j is not None else None) or ("standby" if g.standby else None)
        online = bool(g.last_seen and (now - g.last_seen).total_seconds() < ONLINE_SECONDS and g.status in ("online", "error"))
        load = g.load or {}
        fresh = False
        try:
            fresh = bool(load.get("ts")) and (now - datetime.fromisoformat(load["ts"])).total_seconds() < FRESH_LOAD_S
        except (TypeError, ValueError):
            fresh = False
        rows.append({"id": g.id, "name": g.name, "origin": origin, "job_id": j.id if j else None,
                     "job_state": j.state if j else None, "job_step": j.step if j else None,
                     "instance_ocid": j.instance_ocid if j else None, "private_ip": (j.private_ip if j else None),
                     "status": g.status, "online": online, "drain": bool(g.drain), "agent_version": g.agent_version,
                     "pool": pool,
                     "created_at": (j.created_at if j and j.created_at else g.created_at),
                     "load": {"cpu_pct": load.get("cpu_pct"), "mem_pct": load.get("mem_pct"), "rps": load.get("rps"),
                              "connections": int(float(load["connections"])) if load.get("connections") is not None else None,
                              "ts": load.get("ts"), "fresh": fresh}})
    # v9.5: warm-pool nodes (building / parking / standby / waking) are not serving nodes
    counted = [r for r in rows if r["job_state"] not in ("removing", "remove_failed") and not r["pool"]]
    pool = {k: sum(1 for r in rows if r["pool"] == k and r["job_state"] not in ("removing", "remove_failed", "failed"))
            for k in ("building", "parking", "standby", "waking")}
    return {"members": rows, "nodes": len(counted), "manual": sum(1 for r in counted if r["origin"] == "manual"),
            "guardlynx": sum(1 for r in counted if r["origin"] != "manual"),
            "online": sum(1 for r in counted if r["online"] and not r["drain"]), "pool": pool}


def removable(nodes: dict, policy: dict) -> list[dict]:
    """RADIS-created nodes (autoscaler-created only with scope "autoscaled") whose node job is
    done and whose private IP is known, in removal order (newest first, or least loaded first)."""
    ok = ("autoscaler",) if policy.get("scale_in_scope", "autoscaled") == "autoscaled" else ("autoscaler", "guardlynx")
    c = [r for r in nodes["members"] if r["origin"] in ok and r["job_state"] == "done" and r["private_ip"] and not r.get("pool")]
    if policy.get("scale_in_pick") == "least_loaded":
        def key(r):
            ld = r["load"] or {}
            return (0 if r["online"] else -1, float(ld.get("connections") or 0), float(ld.get("cpu_pct") or 0), -(r["job_id"] or 0))
        return sorted(c, key=key)
    return sorted(c, key=lambda r: -(r["job_id"] or 0))


async def oci_state(db, grp, policy: dict) -> dict:
    """Can RADIS add / remove OCI nodes for this group? {"is_oci", "ready", "reason",
    "account", "spec", "control_url", "lb"}. A group is an OCI group when it has a Network Load
    Balancer row (not deleted); new nodes copy the settings of its last automatic node (else the
    account's launch defaults)."""
    from models.cloud_model import CloudAccounts, WafCloudLbs, WafCloudNodes
    from cloud.provision import AUTO_FIELDS
    from cloud import multicloud as MC
    cloud = getattr(grp, "cloud", None) or {}
    if cloud.get("provider") in MC.PROVIDERS:               # aws | azure | gcp | linode (v9.6.6)
        return await cloud_state(db, grp, cloud)
    lb = (await db.execute(select(WafCloudLbs).where(WafCloudLbs.group_id == grp.id))).scalars().first()
    out = {"is_oci": False, "ready": False, "reason": None, "account": None, "spec": None, "control_url": None,
           "lb": lb, "lb_state": lb.state if lb else None, "provider": "oci", "provider_label": "Oracle Cloud"}
    if (lb is None or lb.state == "DELETED") and getattr(grp, "front_door", None) in ("dns", "lb_pair"):
        # v9.5: an Oracle Cloud group served through DNS or the RADIS LB pair: no NLB needed
        jobs = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == grp.id, WafCloudNodes.mode == "automatic",
                                                             or_(WafCloudNodes.provider.is_(None), WafCloudNodes.provider == "oci"))
                                 .order_by(WafCloudNodes.id.desc()))).scalars().all()
        tpl = next((j for j in jobs if j.state == "done"), None) or (jobs[0] if jobs else None)
        if tpl is not None:
            acct = await db.get(CloudAccounts, policy.get("account_id") or tpl.account_id)
            spec = {k: getattr(tpl, k) for k in AUTO_FIELDS}
            spec["ssh_key_ids"] = tpl.ssh_key_ids or []
            out.update(is_oci=True, account=acct, spec=spec, control_url=tpl.control_url, template=tpl.gateway_name, lb=None)
            out["ready"] = bool(acct)
            out["reason"] = None if acct else "the Oracle Cloud account of the template node was deleted"
            return out
    if lb is None or lb.state == "DELETED":
        out["reason"] = ("manual group: no OCI Network Load Balancer - RADIS recommends adding / removing nodes and "
                         "shows the install command; add a node automatically (WAF -> Admin -> Add node -> Automatic) to "
                         "let it act")
        return out
    out["is_oci"] = True
    acct = await db.get(CloudAccounts, policy.get("account_id") or lb.account_id)
    out["account"] = acct
    jobs = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == grp.id, WafCloudNodes.mode == "automatic")
                             .order_by(WafCloudNodes.id.desc()))).scalars().all()
    tpl = next((j for j in jobs if j.state == "done"), None) or (jobs[0] if jobs else None)
    dflt = (acct.defaults or {}) if acct else {}
    spec = {k: (getattr(tpl, k) if tpl and getattr(tpl, k) is not None else dflt.get(k)) for k in AUTO_FIELDS}
    spec["ssh_key_ids"] = (tpl.ssh_key_ids if tpl else None) or []
    out["spec"], out["control_url"] = spec, (tpl.control_url if tpl else None) or dflt.get("control_url")
    out["template"] = tpl.gateway_name if tpl else None
    if not acct:
        out["reason"] = "the Oracle Cloud account of the group's load balancer was deleted - add it again under Cloud & SSH keys"
    elif lb.state != "ACTIVE":
        out["reason"] = f"the group's Network Load Balancer is {lb.state} (it must be ACTIVE)"
    elif not all(spec.get(k) for k in ("shape", "availability_domain", "subnet_id", "image_id")) or not out["control_url"]:
        out["reason"] = "no node template: add one node automatically first (new nodes copy its shape, image, subnet and bootstrap)"
    else:
        out["ready"] = True
    return out


async def cloud_state(db, grp, cloud: dict) -> dict:
    """v9.5: the same answer as oci_state for an AWS / Azure / Google Cloud group (group.cloud =
    {"provider", "account_id", "template", "control_url"}). is_oci means "RADIS can add and remove
    this group's nodes" (the key name is kept for the 9.4 console)."""
    from cloud import multicloud as MC
    from models.cloudmon_model import CloudMonAccounts
    pv = cloud["provider"]
    out = {"is_oci": True, "ready": False, "reason": None, "account": None, "spec": None, "control_url": cloud.get("control_url"),
           "lb": None, "lb_state": None, "provider": pv, "provider_label": MC.LABEL[pv], "template": None}
    acct = await db.get(CloudMonAccounts, cloud.get("account_id")) if cloud.get("account_id") else None
    out["account"] = acct
    try:
        t = MC.validate_template(pv, cloud.get("template"))
        out["spec"] = t
        out["template"] = f"{MC.LABEL[pv]} template ({t.get('instance_type') or t.get('vm_size') or t.get('machine_type') or t.get('type')})"
    except MC.TemplateError as e:
        out["reason"] = f"the {MC.LABEL[pv]} node template is incomplete: {e}"
        return out
    if acct is None or acct.provider != pv:
        out["reason"] = f"pick a {MC.LABEL[pv]} account (Cloud monitoring -> Accounts) on the group's Front door tab"
    elif not out["control_url"]:
        out["reason"] = "set the RADIS address the new VMs reach (Front door tab)"
    else:
        out["ready"] = True
    return out


def changed_nodes(a) -> bool:
    """Whether an action added / removed (or is adding / removing) nodes — what the per-hour
    limit counts. A failed action counts when it got as far as creating VMs / starting the
    removal; a recommendation never counts."""
    if a.kind == "recommend":
        return False
    if a.state != "failed":
        return True
    return bool(a.job_ids) if a.direction == "out" else a.step == "remove"


async def group_activity(db, gid: int, now: datetime) -> dict:
    """In-flight work and recent actions of a group: {"in_flight", "last_change_at",
    "last_recommend_at", "changes_last_hour", "running"}."""
    from models.cloud_model import WafCloudNodes
    from models.waf_autoscale_model import WafScalingActions as A
    from cloud.provision import ACTIVE_STATES
    running = (await db.execute(select(A).where(A.group_id == gid, A.state == "running").order_by(A.id))).scalars().first()
    jobs = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == gid, WafCloudNodes.state.in_(ACTIVE_STATES))
                             .order_by(WafCloudNodes.id))).scalars().all()
    # v9.5: building / parking a warm-pool node never blocks a scale decision
    jobs = [j for j in jobs if (j.pool or None) not in ("building", "parking")]
    in_flight = None
    if running is not None:
        in_flight = f"scaling action #{running.id} (scale-{running.direction}) is in progress"
    elif jobs:
        in_flight = f"a node job is in progress ({jobs[0].gateway_name}: {jobs[0].state} {jobs[0].step})"
    rows = (await db.execute(select(A).where(A.group_id == gid, A.created_at >= now - timedelta(days=2))
                             .order_by(A.id.desc()).limit(200))).scalars().all()
    last_change = None
    last_rec: dict = {"out": None, "in": None}
    changes = 0
    for a in rows:
        if a.kind == "recommend":
            ts = a.created_at
            if ts and (last_rec[a.direction] is None or ts > last_rec[a.direction]):
                last_rec[a.direction] = ts
            continue
        ts = a.finished_at or a.created_at
        if ts and (last_change is None or ts > last_change):
            last_change = ts
        if a.created_at and a.created_at >= now - timedelta(hours=1) and changed_nodes(a):
            changes += int(a.count or 0)
    return {"in_flight": in_flight, "last_change_at": last_change, "last_recommend_at": last_rec,
            "changes_last_hour": changes, "running": running}


async def evaluate_group(db, grp, row, now: Optional[datetime] = None) -> dict:
    """Everything about a group's scaling at `now`: policy, nodes, series, evaluation, decision,
    OCI readiness, activity."""
    now = now or now_utc()
    policy = policy_dict(row)
    nodes = await group_nodes(db, grp)
    ids = [m["id"] for m in nodes["members"] if not m["drain"]]
    series = await group_series(db, ids, max(CHART_MINUTES, policy["out_window_min"], policy["in_window_min"]) + 1, now)
    cur_min = now.replace(second=0, microsecond=0).isoformat()
    ev = evaluate(policy, [e for e in series if e["t"] < cur_min])     # completed minutes only (the chart shows the live one)
    oci = await oci_state(db, grp, policy)
    act = await group_activity(db, grp.id, now)
    rem = removable(nodes, policy)
    st = {"nodes": nodes["nodes"], "manual": nodes["manual"], "removable": len(rem), "in_flight": act["in_flight"],
          "last_change_at": act["last_change_at"], "last_recommend_at": act["last_recommend_at"],
          "changes_last_hour": act["changes_last_hour"], "is_oci": oci["is_oci"],
          "oci_blocker": None if oci["ready"] else oci["reason"]}
    dec = decide(policy, ev, st, now)
    return {"policy": policy, "nodes": nodes, "series": series, "evaluation": ev, "decision": dec, "oci": oci,
            "activity": act, "removable": rem, "now": now}


async def sites_ready(db, g) -> tuple[bool, str]:
    """Does gateway `g` serve every site of its group yet (waf_engine/deployment.py states:
    live over HTTPS / HTTP, or deliberately not served)? Returns (ready, summary)."""
    from waf_engine import deployment as DP
    from models.waf_gateway_model import WafGatewayGroups
    from models.waf_model import WafSites
    grp = await db.get(WafGatewayGroups, g.group_id) if g.group_id else None
    q = select(WafSites).order_by(WafSites.id)
    if grp is not None and grp.site_ids is not None:
        q = q.where(WafSites.id.in_(list(grp.site_ids) or [-1]))
    sites = (await db.execute(q)).scalars().all()
    if not sites:
        return True, "the group serves no site yet"
    groups = {grp.id: grp} if grp is not None else {}
    now = now_utc()
    states = [DP.gateway_state(s, g, groups, now) for s in sites]
    rel = [x for x in states if x["state"] != "not_assigned"]
    ok = [x for x in rel if x["state"] in ("live_https", "live_http", "not_served")]
    if len(ok) == len(rel):
        return True, f"{len(ok)} site(s) deployed"
    bad = [x for x in rel if x not in ok][:3]
    return False, (f"{len(ok)}/{len(rel)} site(s) live; " + "; ".join(f"{x['label']}: {x['reason']}"[:200] for x in bad))


# ── manual-group advice ──────────────────────────────────────────────────────
def control_url_hint(oci: dict) -> str:
    from core.settings import settings
    return (settings.public_base_url or oci.get("control_url") or "http://<guardlynx-address>:8000").rstrip("/")


def manual_advice(grp, nodes: dict, direction: str, count: int, control_url: str) -> str:
    """Recommendation text for a group RADIS cannot change itself: the exact command for a
    new node (named, with the group's HA options) or the node that can be removed."""
    from waf_engine import scaling as SC
    names = {m["name"] for m in nodes["members"]}
    if direction == "out":
        i, nxt = 1, []
        while len(nxt) < count:
            nm = f"{grp.name}-{i:02d}".replace(" ", "-")
            if nm not in names:
                nxt.append(nm)
            i += 1
        peers = []
        cmd = SC.join_command(control_url, None, nxt[0], grp.mode, grp.virtual_ip, 100 if grp.mode == "active_passive" else None,
                              grp.ha_router_id or 51, peers, grp.ha_interface)
        return (f"Add {count} node(s) ({', '.join(nxt)}): WAF -> Admin -> HA groups -> {grp.name} -> Add node gives a one-line "
                f"installer with a token; or register the node and run on the new server (Linux - bash as root):\n{cmd}")
    pick = sorted([m for m in nodes["members"] if not m["drain"]],
                  key=lambda m: (float((m["load"] or {}).get("connections") or 0), float((m["load"] or {}).get("cpu_pct") or 0)))
    who = pick[0]["name"] if pick else "one node"
    return (f"A node can be removed: {who} carries the least load. Drain it under WAF -> Admin -> Nodes, wait until its "
            "connections reach 0, stop the gateway on that server (Linux - bash as root: sudo podman stop sentinel-waf, "
            "or docker on Docker hosts) and delete it under WAF -> Gateways.")


# ── actions ──────────────────────────────────────────────────────────────────
def note(a, step: str, message: str, ok: Optional[bool] = True) -> None:
    """Append to the action's timeline; a repeat of the last entry only refreshes its time."""
    tl = list(a.steps or [])
    ts = now_utc().isoformat()
    if tl and tl[-1].get("step") == step and tl[-1].get("message") == message and tl[-1].get("ok") == ok:
        tl[-1] = {**tl[-1], "ts": ts, "repeat": int(tl[-1].get("repeat") or 1) + 1}
    else:
        tl.append({"ts": ts, "step": step, "ok": ok, "message": message[:2000]})
    a.steps = tl[-300:]


def _advance(a, step: str, message: str, nxt: str) -> None:
    note(a, step, message, True)
    a.step, a.step_started_at, a.error = nxt, now_utc(), None


def _finish(a, message: str) -> None:
    note(a, "done", message, True)
    a.step, a.state, a.finished_at, a.error = "done", "succeeded", now_utc(), None


def _fail(a, step: str, message: str) -> None:
    note(a, step, message, False)
    a.state, a.step, a.error, a.finished_at = "failed", step, message[:4000], now_utc()


def _step_elapsed(a) -> float:
    return (now_utc() - (a.step_started_at or a.created_at or now_utc())).total_seconds()


async def new_action(db, grp, policy: dict, decision: dict, ev: dict, kind: str, who: str, nodes_before: int,
                     gateway_id: Optional[int] = None, advice: Optional[str] = None):
    """Store an action (kind automatic / manual → state running, the loop executes it; kind
    recommend → state recommended, nothing is executed)."""
    from models.waf_autoscale_model import WafScalingActions
    direction = decision["action"]
    count = int(decision["count"])
    target = nodes_before + count if direction == "out" else nodes_before - count
    a = WafScalingActions(group_id=grp.id, group_name=grp.name, direction=direction, kind=kind,
                          trigger=decision.get("trigger") or "console", count=count, nodes_before=nodes_before,
                          nodes_target=target, reasons=list(decision.get("reasons") or []),
                          metrics={k: v for k, v in (ev.get("current") or {}).items()}, job_ids=[], gateway_ids=[],
                          gateway_names=[], steps=[], created_by=who, advice=advice, step_started_at=now_utc())
    if kind == "recommend":
        a.state, a.step, a.finished_at = "recommended", "recommended", now_utc()
        note(a, "recommended", f"recommend scale-{direction} by {count}: " + "; ".join(a.reasons or []))
    else:
        a.state = "running"
        a.step = "launch" if direction == "out" else "select"
        if gateway_id:
            a.drain = {"gateway_id": gateway_id}
        note(a, a.step, f"scale-{direction} by {count} ({nodes_before} -> {target} node(s)) requested by {who}"
             + (": " + "; ".join(a.reasons) if a.reasons else ""))
    db.add(a)
    await db.flush()
    return a


def _mirror(a, jobs: list) -> None:
    """Copy new entries of the node jobs' timelines into the action's timeline."""
    seen = dict(a.mirrored or {})
    tl = list(a.steps or [])
    for j in jobs:
        if j is None:
            continue
        last = seen.get(str(j.id)) or ""
        for e in j.steps or []:
            ts = e.get("ts") or ""
            if ts <= last:
                continue
            tl.append({"ts": ts, "step": e.get("step"), "ok": e.get("ok"), "node": j.gateway_name,
                       "message": f"{j.gateway_name}: {e.get('message')}"[:2000], **({"repeat": e["repeat"]} if e.get("repeat") else {})})
            last = ts
        seen[str(j.id)] = last
    a.mirrored = seen
    a.steps = tl[-300:]


async def _policy_row(db, gid: int):
    from models.waf_autoscale_model import WafScalingPolicies
    return (await db.execute(select(WafScalingPolicies).where(WafScalingPolicies.group_id == gid))).scalars().first()


async def _out_launch(ctx, a) -> None:
    from cloud import provision as PV
    from models.waf_gateway_model import WafGatewayGroups
    db = ctx.db
    grp = await db.get(WafGatewayGroups, a.group_id)
    if grp is None:
        return _fail(a, "launch", "the gateway group was deleted")
    policy = policy_dict(await _policy_row(db, a.group_id))
    oci = await oci_state(db, grp, policy)
    if not oci["ready"]:
        return _fail(a, "launch", f"cannot create nodes: {oci['reason']}")
    nodes = await group_nodes(db, grp)
    if nodes["nodes"] + a.count > policy["max_nodes"]:
        return _fail(a, "launch", f"the group already has {nodes['nodes']} node(s); +{a.count} would exceed the maximum {policy['max_nodes']}")
    who = "system:autoscale" if a.kind == "automatic" else (a.created_by or "console")
    # v9.5 warm pool: start stopped standby nodes first (about a minute), create VMs only for the rest
    from models.cloud_model import WafCloudNodes
    standby = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == grp.id, WafCloudNodes.state == "standby",
                                                            WafCloudNodes.pool == "standby")
                                .order_by(WafCloudNodes.id).limit(int(a.count)))).scalars().all()
    woken = []
    if len(standby) < int(a.count):
        # a pool node still being built becomes a normal node of this scale-out (it is already on its way)
        building = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == grp.id, WafCloudNodes.pool == "building",
                                                                 WafCloudNodes.state.in_(("running", "waiting")))
                                     .order_by(WafCloudNodes.id).limit(int(a.count) - len(standby)))).scalars().all()
        for j in building:
            j.pool = None
            PV.note(j, j.step or "register", f"taken over by scaling action #{a.id} (scale-out): it serves instead of parking")
            woken.append(j)
    for j in standby:
        j.state, j.step, j.pool, j.pool_state, j.error = "running", "wake", "waking", {}, None
        j.step_started_at, j.finished_at = PV.now(), None
        PV.note(j, "wake", f"woken by scaling action #{a.id} (scale-out, {a.kind})")
        woken.append(j)
    jobs = []
    if int(a.count) - len(woken) > 0:
        if oci.get("provider", "oci") != "oci":
            jobs = await PV.create_cloud_jobs(db, grp, oci["provider"], oci["account"], oci["spec"], int(a.count) - len(woken),
                                              oci["control_url"], who, autoscale=True)
        else:
            jobs = await PV.create_automatic_jobs(db, grp, oci["account"], oci["spec"], int(a.count) - len(woken), oci["control_url"],
                                                  who, oci.get("lb") is not None, autoscale=True)
    for j in jobs:
        PV.note(j, "register", f"created by scaling action #{a.id} (scale-out, {a.kind})")
    jobs = woken + list(jobs)
    a.job_ids = [j.id for j in jobs]
    a.gateway_ids = [j.gateway_id for j in jobs]
    a.gateway_names = [j.gateway_name for j in jobs]
    a.mirrored = {str(j.id): (j.steps or [{}])[-1].get("ts", "") for j in jobs}
    sp = oci["spec"]
    if woken and len(woken) == len(jobs):
        return _advance(a, "launch", f"using {len(woken)} warm-pool node(s): "
                                     f"{', '.join(j.gateway_name for j in woken)}", "provision")
    if oci.get("provider", "oci") != "oci":
        return _advance(a, "launch", f"{oci['provider_label']} node job(s) started for {', '.join(j.gateway_name for j in jobs)} "
                                     f"({oci.get('template')}), account {oci['account'].name}", "provision")
    _advance(a, "launch", (f"{len(woken)} warm-pool node(s) used ({', '.join(j.gateway_name for j in woken)}); " if woken else "")
             + f"node job(s) started for {', '.join(j.gateway_name for j in jobs if j not in woken)}: {sp.get('shape')}"
             + (f" {sp.get('ocpus'):g} OCPU / {sp.get('memory_gb'):g} GB" if sp.get("ocpus") and sp.get("memory_gb") else "")
             + f" in {sp.get('availability_domain')}, account {oci['account'].name}"
             + (f", template {oci.get('template')}" if oci.get("template") else ", account launch defaults"), "provision")


async def _out_provision(ctx, a) -> None:
    from models.cloud_model import WafCloudNodes
    db = ctx.db
    jobs = [await db.get(WafCloudNodes, j) for j in (a.job_ids or [])]
    _mirror(a, jobs)
    bad = [j for j in jobs if j is None or j.state in ("failed", "remove_failed", "removing", "removed")]
    if bad:
        j = bad[0]
        if j is None:
            return _fail(a, "provision", "a node job of this action was deleted")
        what = (f"{j.gateway_name}: step '{j.step}' failed: {j.error}" if j.state in ("failed", "remove_failed")
                else f"{j.gateway_name} was removed before it finished ({j.state})")
        return _fail(a, "provision", what + ". The node job stays under WAF -> Admin -> Node jobs with Retry / Remove node "
                                            "(an Oracle Cloud VM that was created keeps running and is billed until removed).")
    if jobs and all(j.state == "done" for j in jobs):
        nodes = None
        from models.waf_gateway_model import WafGatewayGroups
        grp = await db.get(WafGatewayGroups, a.group_id)
        if grp is not None:
            nodes = await group_nodes(db, grp)
        return _finish(a, f"{', '.join(a.gateway_names or [])} serving behind the load balancer"
                          + (f"; the group has {nodes['nodes']} node(s)" if nodes else ""))
    if (now_utc() - (a.created_at or now_utc())).total_seconds() > OUT_TIMEOUT_S:
        return _fail(a, "provision", f"the new node(s) were not serving within {OUT_TIMEOUT_S // 60} min "
                                     f"({', '.join(f'{j.gateway_name}: {j.step}' for j in jobs)})")


async def _in_select(ctx, a) -> None:
    from models.cloud_model import WafCloudNodes
    from models.waf_gateway_model import WafGatewayGroups
    db = ctx.db
    grp = await db.get(WafGatewayGroups, a.group_id)
    if grp is None:
        return _fail(a, "select", "the gateway group was deleted")
    policy = policy_dict(await _policy_row(db, a.group_id))
    nodes = await group_nodes(db, grp)
    want = (a.drain or {}).get("gateway_id")
    if want:
        cand = [m for m in nodes["members"] if m["id"] == want and m["origin"] != "manual" and m["job_state"] == "done" and m["private_ip"]]
        if not cand:
            return _fail(a, "select", "the chosen node is not a finished RADIS-created Oracle Cloud node of this group any more")
    else:
        cand = removable(nodes, policy)
        if not cand:
            return _fail(a, "select", "no RADIS-created node can be removed (manual nodes are never removed)")
    sched, _ = scheduled_min(policy, now_utc())
    floor = max(policy["min_nodes"], sched or 0)
    if a.kind == "automatic" and policy.get("protect_manual", True):
        floor = max(floor, nodes["manual"])
    if nodes["nodes"] - 1 < floor:
        return _fail(a, "select", f"removing a node would leave {nodes['nodes'] - 1} node(s), below the floor of {floor}")
    m = cand[0]
    job = await db.get(WafCloudNodes, m["job_id"])
    a.drain = {"gateway_id": m["id"], "job_id": m["job_id"], "ip": job.private_ip, "name": m["name"],
               "sets": {"http": "pending", "https": "pending"}, "work_request_id": None}
    a.gateway_ids, a.gateway_names, a.job_ids = [m["id"]], [m["name"]], [m["job_id"]]
    a.mirrored = {str(job.id): (job.steps or [{}])[-1].get("ts", "")}
    ld = m["load"] or {}
    _advance(a, "select", f"{m['name']} ({job.private_ip}, {m['origin']}-created"
             + (f", {ld.get('connections')} connections" if ld.get("connections") is not None else "") + ") will be removed"
             + (" - newest" if policy.get("scale_in_pick") != "least_loaded" and not want else
                " - least loaded" if not want else " - chosen in the console"), "drain")


async def _set_gateway_drain(db, gateway_id: int, on: bool) -> None:
    from models.waf_model import WafGateways
    g = await db.get(WafGateways, gateway_id)
    if g is not None:
        g.drain = on


async def _in_drain(ctx, a) -> None:
    from cloud import oci
    from cloud.provision import _lb
    db = ctx.db
    d = dict(a.drain or {})
    sets = dict(d.get("sets") or {})
    await _set_gateway_drain(db, d["gateway_id"], True)        # leaves DNS plans / lowers VRRP priority
    lb = await _lb(ctx, a.group_id)
    if lb is None:
        # v9.5: no OCI NLB — DNS / LB pair front doors drop a draining node themselves; AWS / Azure / Google Cloud nodes
        # leave your load balancer here (AWS: deregistration = connection draining)
        from models.cloud_model import WafCloudNodes
        from cloud import multicloud as MC
        from cloud.provision import _mc, provider_of
        job = await db.get(WafCloudNodes, d.get("job_id")) if d.get("job_id") else None
        msg = "drain flag set: the DNS failover / LB pair stop sending it new connections"
        if job is not None and provider_of(job) != "oci" and job.lb_backend:
            notes = await MC.lb_set(await _mc(ctx, job), provider_of(job), job.provider_spec or {}, job.instance_ocid, job.private_ip,
                                    job.provider_state or {}, False)
            msg = "; ".join(notes) or msg
        d["sets"], d["drained_at"] = {"lb": "drained"}, now_utc().isoformat()
        a.drain = d
        return _advance(a, "drain", f"{d.get('name')}: {msg}", "wait_drain")
    if not lb.nlb_ocid or lb.state in ("DELETING", "DELETED", "FAILED"):
        return _fail(a, "drain", f"the group's Network Load Balancer is {lb.state} - cannot drain")
    c = await ctx.client(lb.account_id)
    if d.get("work_request_id"):
        wr = await c.get_work_request(d["work_request_id"])
        if wr.get("status") in ("ACCEPTED", "IN_PROGRESS"):
            note(a, "drain", f"load balancer work request {wr.get('status')} ({wr.get('percentComplete') or 0}%)")
            if _step_elapsed(a) > DRAIN_STEP_TIMEOUT_S:
                return _fail(a, "drain", f"the drain work request did not finish within {DRAIN_STEP_TIMEOUT_S // 60} min")
            return
        if wr.get("status") != "SUCCEEDED":
            return _fail(a, "drain", f"load balancer work request {wr.get('status')} while draining {d['ip']}")
        for s, v in sets.items():
            if v == "draining":
                sets[s] = "drained"
                note(a, "drain", f"{d['ip']}:{oci.LISTENER_PORTS[s]} drained in backend set {s} (no new connections)")
        d["work_request_id"] = None
    for s, port in oci.LISTENER_PORTS.items():
        if sets.get(s) in ("drained", "absent"):
            continue
        present = any(b.get("ip") == d["ip"] and b.get(s) == "added" for b in (lb.backends or []))
        if not present:
            sets[s] = "absent"
            note(a, "drain", f"{d['ip']} is not a backend of set {s} - nothing to drain there")
            continue
        nlb = await c.get_nlb(lb.nlb_ocid)
        if nlb.get("lifecycleState") != "ACTIVE":
            note(a, "drain", f"load balancer is {nlb.get('lifecycleState')} - waiting")
            a.drain = {**d, "sets": sets}
            return
        wr = await c.update_backend(lb.nlb_ocid, s, d["ip"], port, is_drain=True, retry_token=f"guardlynx-drain-{a.id}-{s}")
        sets[s] = "draining"
        d["work_request_id"] = wr
        note(a, "drain", f"UpdateBackend {d['ip']}:{port} isDrain=true in backend set {s}")
        if not wr:
            sets[s] = "drained"
            continue
        a.drain = {**d, "sets": sets}
        return
    d["sets"], d["drained_at"] = sets, now_utc().isoformat()
    a.drain = d
    _advance(a, "drain", f"{d.get('name')} drained: the load balancer sends it no new connections; existing ones continue", "wait_drain")


async def _in_wait(ctx, a) -> None:
    from models.waf_model import WafGateways
    db = ctx.db
    d = dict(a.drain or {})
    policy = policy_dict(await _policy_row(db, a.group_id))
    g = await db.get(WafGateways, d["gateway_id"])
    if g is None:
        return _advance(a, "wait_drain", "the gateway registration is gone - nothing left to wait for", "remove")
    load = g.load or {}
    conns, fresh = load.get("connections"), False
    conns = int(float(conns)) if conns is not None else None
    try:
        fresh = bool(load.get("ts")) and (now_utc() - datetime.fromisoformat(load["ts"])).total_seconds() < FRESH_LOAD_S
    except (TypeError, ValueError):
        fresh = False
    since = d.get("drained_at")
    waited = (now_utc() - datetime.fromisoformat(since)).total_seconds() if since else _step_elapsed(a)
    d["connections"] = conns if fresh else None
    a.drain = d
    if fresh and conns is not None and int(conns) <= int(policy["drain_connections"]):
        return _advance(a, "wait_drain", f"{conns} open connection(s) on {d.get('name')} after {int(waited)} s - drained", "remove")
    if waited >= int(policy["drain_timeout_s"]):
        left = f"{conns} connection(s) still open" if fresh and conns is not None else "no current load report from the node"
        return _advance(a, "wait_drain", f"drain timeout of {policy['drain_timeout_s']} s reached ({left}) - removing anyway; "
                                         "remaining connections are closed when the backend is removed", "remove")
    note(a, "wait_drain", (f"{conns} open connection(s) on {d.get('name')}" if fresh and conns is not None
                           else f"waiting for a load report from {d.get('name')}")
         + f" - waiting up to {int(policy['drain_timeout_s']) - int(waited)} s more")


async def _in_remove(ctx, a) -> None:
    from cloud import provision as PV
    from models.cloud_model import WafCloudNodes
    db = ctx.db
    d = dict(a.drain or {})
    job = await db.get(WafCloudNodes, d.get("job_id"))
    if job is None:
        return _fail(a, "remove", "the node job of the node to remove was deleted")
    if job.state in ("done", "failed") and job.pool is None and not (a.drain or {}).get("parking"):
        # v9.5 warm pool: an autoscaler node goes back to the pool (stopped) while the pool is short
        policy = policy_dict(await _policy_row(db, a.group_id))
        from models.waf_gateway_model import WafGatewayGroups
        grp = await db.get(WafGatewayGroups, a.group_id)
        pool = (await group_nodes(db, grp))["pool"] if grp is not None else {}
        have = sum(pool.get(k, 0) for k in ("building", "parking", "standby"))
        if job.autoscale and job.mode == "automatic" and job.instance_ocid and have < int(policy.get("warm_pool") or 0):
            job.state, job.step, job.step_started_at, job.error, job.work_request_id = "running", "park", now_utc(), None, None
            job.pool, job.pool_state = "parking", {}
            PV.note(job, "park", f"returned to the warm pool by scaling action #{a.id} (scale-in, {a.kind})")
            a.drain = {**(a.drain or {}), "parking": True}
            note(a, "remove", f"{job.gateway_name}: back to the warm pool ({have} of {policy['warm_pool']} standby) - "
                              "offline in the load balancer, then stopped (not terminated)")
            return
    if (a.drain or {}).get("parking"):
        _mirror(a, [job])
        if job.state == "standby":
            return _finish(a, f"{job.gateway_name} is a stopped standby node in the warm pool (VM {job.instance_ocid} kept)")
        if job.state == "failed":
            return _fail(a, "remove", f"{job.gateway_name}: parking step '{job.step}' failed: {job.error}. Use Retry or Remove node "
                                      "on the node job (WAF -> Admin -> Node jobs).")
        if _step_elapsed(a) > REMOVE_TIMEOUT_S:
            return _fail(a, "remove", f"parking {job.gateway_name} did not finish within {REMOVE_TIMEOUT_S // 60} min")
        return
    if job.state in ("done", "failed"):
        job.state, job.step, job.step_started_at, job.error, job.work_request_id = "removing", "lb_remove", now_utc(), None, None
        job.bootstrap_sha256, job.bootstrap_enc = None, None
        PV.note(job, "lb_remove", f"removal requested by scaling action #{a.id} (scale-in, {a.kind})")
        note(a, "remove", f"{job.gateway_name}: removal started (load balancer backends -> terminate the VM and its boot "
                          "volume -> unregister)")
        return
    _mirror(a, [job])
    if job.state == "removed":
        return _finish(a, f"{job.gateway_name} removed: backends deleted, VM {job.instance_ocid or ''} terminated "
                          "(boot volume deleted), gateway unregistered".replace("  ", " "))
    if job.state == "remove_failed":
        return _fail(a, "remove", f"{job.gateway_name}: removal step '{job.step}' failed: {job.error}. Use Retry on the node job "
                                  "(WAF -> Admin -> Node jobs).")
    if _step_elapsed(a) > REMOVE_TIMEOUT_S:
        return _fail(a, "remove", f"the removal of {job.gateway_name} did not finish within {REMOVE_TIMEOUT_S // 60} min "
                                  f"(step {job.step})")


async def _undrain(ctx, a) -> None:
    """After a failed scale-in before the removal started: put the node back in rotation."""
    from cloud import oci
    from cloud.provision import _lb
    d = dict(a.drain or {})
    if not d.get("gateway_id"):
        return
    try:
        await _set_gateway_drain(ctx.db, d["gateway_id"], False)
        lb = await _lb(ctx, a.group_id)
        sets = dict(d.get("sets") or {})
        if lb is None and sets.get("lb") == "drained" and d.get("job_id"):
            # v9.5: AWS / Azure / Google Cloud node — back into your load balancer
            from models.cloud_model import WafCloudNodes
            from cloud import multicloud as MC
            from cloud.provision import _mc, provider_of
            job = await ctx.db.get(WafCloudNodes, d["job_id"])
            if job is not None and provider_of(job) != "oci" and job.lb_backend:
                await MC.lb_set(await _mc(ctx, job), provider_of(job), job.provider_spec or {}, job.instance_ocid, job.private_ip,
                                job.provider_state or {}, True)
            sets["lb"] = "restored"
        if lb and lb.nlb_ocid and lb.state not in ("DELETING", "DELETED"):
            c = await ctx.client(lb.account_id)
            for s, port in oci.LISTENER_PORTS.items():
                if sets.get(s) in ("draining", "drained"):
                    await c.update_backend(lb.nlb_ocid, s, d["ip"], port, is_drain=False, retry_token=f"guardlynx-undrain-{a.id}-{s}")
                    sets[s] = "restored"
        d["sets"] = sets
        a.drain = d
        note(a, "rollback", f"{d.get('name')} put back in rotation (isDrain=false, gateway drain flag cleared)")
    except Exception as e:  # noqa: BLE001 — the rollback is best effort, the failure is already recorded
        note(a, "rollback", f"could not put {d.get('name')} back in rotation: {e}"[:600] + " - undrain it under WAF -> Admin", False)


HANDLERS = {("out", "launch"): _out_launch, ("out", "provision"): _out_provision, ("in", "select"): _in_select,
            ("in", "drain"): _in_drain, ("in", "wait_drain"): _in_wait, ("in", "remove"): _in_remove}


async def advance_action(ctx, a) -> None:
    """One step of one running action. OCI errors: transient ones are retried on the next tick
    (within 15 min of the step), the rest fail the action; a failure rolls a drain back."""
    from cloud import oci
    from cloud.provision import transient
    step = a.step
    try:
        h = HANDLERS.get((a.direction, a.step))
        if h is None:
            _fail(a, a.step or "?", f"unknown step {a.step}")
        else:
            await h(ctx, a)
    except oci.OciError as e:
        if transient(e) and _step_elapsed(a) < 15 * 60:
            note(a, a.step, f"retrying: {e}", None)
        else:
            _fail(a, a.step or step, str(e))
    except Exception as e:  # noqa: BLE001 — every failure ends visibly on the action
        _fail(a, a.step or step or "?", f"{e.__class__.__name__}: {e}"[:2000])
    if a.state == "failed" and a.direction == "in" and a.step in ("select", "drain", "wait_drain"):
        await _undrain(ctx, a)
    if a.state == "failed":
        await _on_failure(ctx.db, a)


# ── alerts ───────────────────────────────────────────────────────────────────
async def alert(db, rule_id: str, grp_name: str, detail: str) -> None:
    """WAF-AUTOSCALE-FAILED / WAF-AUTOSCALE-RECOMMEND into the SOC feed (agent waf-group:<name>);
    never fails the caller."""
    try:
        from detections.autoscale_checks import AUTOSCALE_RULES
        from detections.engine import load_rules, raise_alert
        base = next(r for r in AUTOSCALE_RULES if r["rule_id"] == rule_id)
        r = (await load_rules(db)).get(rule_id)
        if r is not None and not r.get("enabled", True):
            return
        rule = {"severity": (r or base)["severity"], "params": (r or {}).get("params") or base["params"],
                "technique": None, "name": base["name"]}
        await raise_alert(db, rule_id, rule, f"waf-group:{grp_name}", grp_name, detail[:3500], category="waf", phase="Capacity")
    except Exception as e:  # noqa: BLE001
        print(f"[autoscale] alert {rule_id} failed: {e!r}")


async def _on_failure(db, a) -> None:
    detail = (f"Scaling action #{a.id} (scale-{a.direction} by {a.count}, {a.kind}) of WAF gateway group {a.group_name} "
              f"failed at step '{a.step}': {a.error}. The group keeps serving with its other nodes.")
    if a.kind == "automatic":
        row = await _policy_row(db, a.group_id)
        if row is not None and not row.paused:
            row.paused, row.paused_by, row.paused_at = True, "system:autoscale", now_utc()
            row.paused_reason = f"paused after scaling action #{a.id} failed: {(a.error or '')[:500]}"
            detail += " Automatic scaling of this group is PAUSED until an admin resumes it (WAF -> Admin -> group -> Scaling)."
    await alert(db, "WAF-AUTOSCALE-FAILED", a.group_name or str(a.group_id), detail)


# ── evaluation pass ──────────────────────────────────────────────────────────
async def evaluate_all(db, now: Optional[datetime] = None, group_ids: Optional[list[int]] = None) -> list[dict]:
    """Evaluate every enabled policy: record last_eval_at / last_evaluation, start an automatic
    action or record a recommendation (+ WAF-AUTOSCALE-RECOMMEND). Returns one summary per group."""
    from models.waf_autoscale_model import WafScalingPolicies as P
    from models.waf_gateway_model import WafGatewayGroups
    now = now or now_utc()
    q = select(P).where(P.enabled.is_(True), P.mode != "off")
    if group_ids is not None:
        q = q.where(P.group_id.in_(group_ids or [-1]))
    out = []
    for row in (await db.execute(q.order_by(P.group_id))).scalars().all():
        grp = await db.get(WafGatewayGroups, row.group_id)
        if grp is None:
            continue
        g = await evaluate_group(db, grp, row, now)
        dec, ev = g["decision"], g["evaluation"]
        res = {"group": grp.name, "group_id": grp.id, "mode": dec["mode"], "action": dec["action"], "count": dec["count"],
               "blocked": dec["blocked"], "reasons": dec["reasons"], "started": None}
        if dec["action"] and not dec["blocked"]:
            if dec["mode"] == "automatic":
                a = await new_action(db, grp, g["policy"], dec, ev, "automatic", "system:autoscale", g["nodes"]["nodes"])
                res["started"] = a.id
            else:
                advice = (manual_advice(grp, g["nodes"], dec["action"], dec["count"], control_url_hint(g["oci"])) if not g["oci"]["is_oci"]
                          else f"RADIS would {'add' if dec['action'] == 'out' else 'remove'} {dec['count']} Oracle Cloud node(s). "
                               "Switch the policy to automatic, or use Scale out now / Scale in now on the Scaling tab.")
                a = await new_action(db, grp, g["policy"], dec, ev, "recommend", "system:autoscale", g["nodes"]["nodes"], advice=advice)
                res["started"] = a.id
                await alert(db, "WAF-AUTOSCALE-RECOMMEND", grp.name,
                            f"WAF gateway group {grp.name} ({g['nodes']['nodes']} node(s)): recommend scale-{dec['action']} by "
                            f"{dec['count']} - " + "; ".join(dec["reasons"]) + ". " + advice)
        if not res["started"]:
            res["pool"] = await maintain_pool(db, grp, g, row)
        summary = {"at": now.isoformat(), "action": dec["action"], "count": dec["count"], "blocked": dec["blocked"],
                   "reasons": dec["reasons"], "mode": dec["mode"], "note": dec["note"], "floor": dec["floor"],
                   "scheduled_min": dec["scheduled_min"], "nodes": dec["nodes"], "started": res["started"]}
        await db.execute(update(P).where(P.id == row.id).values(last_eval_at=now, last_evaluation=summary, updated_at=P.updated_at))
        out.append(res)
    return out


async def maintain_pool(db, grp, g: dict, row) -> Optional[str]:
    """v9.5 warm pool: while the policy is automatic, not paused and nothing runs, build one more
    standby node when the pool (building + parking + standby) is below `warm_pool`. The node is created
    from the group's template like a scale-out node, serves once, then parks (stopped). Returns what
    was done (or None)."""
    from cloud import provision as PV
    policy = g["policy"]
    want = int(policy.get("warm_pool") or 0)
    if want <= 0 or policy.get("mode") != "automatic" or row.paused or not g["oci"].get("ready"):
        return None
    if g["oci"].get("provider", "oci") != "oci" or g["oci"].get("lb") is None:
        return None                     # the warm pool parks nodes in the OCI Network Load Balancer
    act = await group_activity(db, grp.id, now_utc())
    if act.get("in_flight"):
        return None
    pool = g["nodes"].get("pool") or {}
    have = sum(pool.get(k, 0) for k in ("building", "parking", "standby"))
    if have >= want:
        return None
    oci = g["oci"]
    jobs = await PV.create_automatic_jobs(db, grp, oci["account"], oci["spec"], 1, oci["control_url"], "system:autoscale", True,
                                          autoscale=True)
    for j in jobs:
        j.pool = "building"
        PV.note(j, "register", f"warm pool of group {grp.name}: standby node {have + 1} of {want} (it serves once, then is "
                               "stopped and kept ready for the next scale-out)")
    return f"building standby node {', '.join(j.gateway_name for j in jobs)} ({have + 1}/{want})"


async def policy_active(db, group_id: int) -> bool:
    """True when the group has an enabled v9.4 policy (recommend / automatic): the v9.0
    scaling.auto_create path then stays out of the way."""
    row = await _policy_row(db, group_id)
    return bool(row and row.enabled and row.mode != "off")


# ── the loop ─────────────────────────────────────────────────────────────────
async def tick(transport=None, sleep=None, do_eval: Optional[bool] = None, lock: bool = True,
               action_ids: Optional[list[int]] = None, group_ids: Optional[list[int]] = None) -> dict:
    """One pass under the advisory lock: advance every running action (each in its own session
    and transaction), then — every EVAL_EVERY_S — evaluate the policies. Returns counts
    (skipped=True when another process holds the lock). action_ids / group_ids limit the pass
    (tests)."""
    from contextlib import nullcontext
    from cloud.provision import Ctx
    from db.db import get_async_session
    from db.locks import advisory_lock
    from models.waf_autoscale_model import WafScalingActions as A
    stats: dict = {"actions": 0, "skipped": False, "evaluated": None}
    cm = advisory_lock(LOCK_KEY) if lock else nullcontext(True)
    async with cm as got:
        if not got:
            stats["skipped"] = True
            return stats
        async with get_async_session() as db:
            q = select(A.id).where(A.state == "running").order_by(A.id)
            if action_ids is not None:
                q = q.where(A.id.in_(action_ids or [-1]))
            if group_ids is not None:
                q = q.where(A.group_id.in_(group_ids or [-1]))
            ids = [i for (i,) in (await db.execute(q)).all()]
        for aid in ids:
            async with get_async_session() as db:
                ctx = Ctx(db, transport, sleep)
                try:
                    a = await db.get(A, aid)
                    if a is None or a.state != "running":
                        continue
                    await advance_action(ctx, a)
                    await db.commit()
                    stats["actions"] += 1
                finally:
                    await ctx.close()
        due = do_eval if do_eval is not None else (
            _state["last_eval"] is None or (now_utc() - _state["last_eval"]).total_seconds() >= EVAL_EVERY_S)
        if due:
            _state["last_eval"] = now_utc()
            async with get_async_session() as db:
                stats["evaluated"] = await evaluate_all(db, group_ids=group_ids)
                await db.commit()
    return stats


async def run() -> None:
    """Started at API startup (WAF_AUTOSCALE=0 disables it): evaluates the policies every 30 s
    and advances scaling actions every 10 s."""
    await asyncio.sleep(15)
    while True:
        try:
            st = await tick()
            _state["ticks"] += 1
            _state["last_error"] = None
            started = [e for e in (st.get("evaluated") or []) if e.get("started")]
            if started:
                print("[autoscale] " + "; ".join(f"{e['group']}: {e['mode']} scale-{e['action']} by {e['count']} (#{e['started']})"
                                                 for e in started))
        except Exception as e:  # noqa: BLE001
            _state["last_error"] = f"{e.__class__.__name__}: {e}"
            print(f"[autoscale] loop: {e.__class__.__name__}: {e}")
            st = {}
        # v9.5: every 2 s while an action runs (a scale-out step is noticed at once), else every 10 s
        await asyncio.sleep(FAST_TICK_S if (st or {}).get("actions") else TICK_S)
