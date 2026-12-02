"""Load-based scaling of a WAF gateway group (v8.9, v9.0) — pure functions.

  * watch the group's load (requests/s, CPU %, memory %, open connections, latency p95,
    5xx rate — from the nodes' status reports and the traffic rollups);
  * when a threshold stays exceeded for `sustain_minutes`, raise the detection
    WAF-SCALE-UP and show the ready-made `setup-waf.sh` command / one-line installer for
    one more node (any server — manual path);
  * v9.0 automatic path: with `auto_create.enabled`, an Oracle Cloud account and an OCI
    Network Load Balancer on the group, RADIS creates the VM itself (cloud/provision.py),
    one node at a time, up to `max_nodes`, at most once per `cooldown_minutes`;
  * for an active-active group with an API-driven DNS provider, add / remove a node's
    public addresses to the hostnames' A/AAAA records (preview → apply → revertable).

`evaluate()` takes the per-minute group series (newest last) and says whether the
group is over a threshold for the whole sustain window.
"""
from __future__ import annotations

from typing import Optional

METRICS = {
    # key: (label, unit, higher-is-worse, max accepted)
    "rps": ("requests/s", "", True, 10_000_000),
    "cpu_pct": ("CPU", "%", True, 100),
    "mem_pct": ("memory", "%", True, 100),
    "connections": ("open connections", "", True, 100_000_000),
    "latency_p95_ms": ("latency p95", "ms", True, 600_000),
    "error_5xx_pct": ("5xx rate", "%", True, 100),
}
DEFAULTS = {"enabled": False, "rps": None, "cpu_pct": 80, "mem_pct": None, "connections": None,
            "latency_p95_ms": None, "error_5xx_pct": None, "sustain_minutes": 5}
# v9.0: create a node automatically in Oracle Cloud on a breach (off by default)
AUTO_DEFAULTS = {"enabled": False, "max_nodes": 4, "cooldown_minutes": 30, "account_id": None}


def validate_auto_create(d: Optional[dict]) -> dict:
    """auto_create {enabled, max_nodes 2–16, cooldown_minutes 5–1440, account_id (optional:
    default = the account of the group's load balancer)}. Raises ScalingError."""
    d = dict(d or {})
    out = dict(AUTO_DEFAULTS)
    out["enabled"] = bool(d.get("enabled", False))
    try:
        out["max_nodes"] = int(d.get("max_nodes", AUTO_DEFAULTS["max_nodes"]) or AUTO_DEFAULTS["max_nodes"])
        out["cooldown_minutes"] = int(d.get("cooldown_minutes", AUTO_DEFAULTS["cooldown_minutes"]) or AUTO_DEFAULTS["cooldown_minutes"])
        out["account_id"] = int(d["account_id"]) if d.get("account_id") not in (None, "", 0, "0") else None
    except (TypeError, ValueError):
        raise ScalingError("automatic node creation: max_nodes, cooldown_minutes and account_id must be numbers") from None
    if not 2 <= out["max_nodes"] <= 16:
        raise ScalingError("automatic node creation: max_nodes must be 2–16")
    if not 5 <= out["cooldown_minutes"] <= 1440:
        raise ScalingError("automatic node creation: cooldown_minutes must be 5–1440")
    return out


class ScalingError(ValueError):
    pass


def validate_scaling(d: Optional[dict]) -> dict:
    """Thresholds as stored on the group: every metric None (off) or a positive number,
    sustain_minutes 1–120. Raises ScalingError with the reason."""
    out = dict(DEFAULTS)
    d = dict(d or {})
    out["enabled"] = bool(d.get("enabled", False))
    for k, (label, unit, _, mx) in METRICS.items():
        v = d.get(k, DEFAULTS.get(k))
        if v in (None, "", 0, "0"):
            out[k] = None
            continue
        try:
            v = float(v)
        except (TypeError, ValueError):
            raise ScalingError(f"{label} threshold must be a number") from None
        if v <= 0 or v > mx:
            raise ScalingError(f"{label} threshold must be between 0 and {mx}{unit}")
        out[k] = int(v) if v == int(v) else round(v, 2)
    try:
        sm = int(d.get("sustain_minutes", DEFAULTS["sustain_minutes"]) or DEFAULTS["sustain_minutes"])
    except (TypeError, ValueError):
        raise ScalingError("sustain_minutes must be a number") from None
    if not 1 <= sm <= 120:
        raise ScalingError("sustain_minutes must be 1–120")
    out["sustain_minutes"] = sm
    if out["enabled"] and not any(out[k] is not None for k in METRICS):
        raise ScalingError("set at least one threshold to enable load-based scaling")
    out["auto_create"] = validate_auto_create(d.get("auto_create"))
    if out["auto_create"]["enabled"] and not out["enabled"]:
        raise ScalingError("automatic node creation needs load-based scaling enabled (it acts on the same thresholds)")
    return out


def _fmt(v: float, unit: str) -> str:
    if v is None:
        return "—"
    v = float(v)
    s = f"{v:.0f}" if v >= 100 or v == int(v) else f"{v:.1f}"
    return f"{s}{(' ' + unit) if unit and unit != '%' else unit}"


def evaluate(cfg: dict, series: list[dict]) -> dict:
    """series: per-minute group aggregates, oldest first, each {"t", "rps", "cpu_pct",
    "mem_pct", "connections", "latency_p95_ms", "error_5xx_pct", "nodes"} (None = no data
    for that minute). A threshold counts as breached when the last `sustain_minutes`
    minutes ALL have data for the metric and ALL exceed it; trailing minutes without any
    data (the minute in progress) are ignored. Returns
    {"enabled", "breached", "reasons", "current", "window_minutes", "samples",
     "thresholds", "per_metric": {k: {"threshold", "current", "breached", "exceeded_minutes"}}}."""
    cfg = {**DEFAULTS, **(cfg or {})}
    n = int(cfg.get("sustain_minutes") or 5)
    series = list(series or [])
    while series and all(series[-1].get(k) is None for k in METRICS):
        series.pop()                                   # the minute in progress (or an idle tail) has no data yet
    window = series[-n:] if series else []
    cur = window[-1] if window else {}
    per, reasons = {}, []
    for k, (label, unit, _, _) in METRICS.items():
        thr = cfg.get(k)
        vals = [m.get(k) for m in window]
        have = [v for v in vals if v is not None]
        exceeded = sum(1 for v in have if thr is not None and float(v) >= float(thr))
        breached = bool(thr is not None and len(window) >= n and len(have) == len(window) and exceeded == len(window) and n > 0)
        per[k] = {"threshold": thr, "current": cur.get(k), "breached": breached, "exceeded_minutes": exceeded,
                  "label": label, "unit": unit}
        if breached:
            reasons.append(f"{label} {_fmt(cur.get(k), unit)} ≥ {_fmt(thr, unit)} for {n} min")
    return {"enabled": bool(cfg.get("enabled")), "breached": bool(cfg.get("enabled")) and bool(reasons),
            "reasons": reasons, "current": {k: cur.get(k) for k in METRICS}, "nodes": cur.get("nodes"),
            "window_minutes": n, "samples": len(window), "thresholds": {k: cfg.get(k) for k in METRICS},
            "per_metric": per}


def aggregate_minute(node_rows: list[dict], rollup: Optional[dict]) -> dict:
    """One minute of a group: node metric samples (any node, any number of samples in the
    minute) + the group's traffic rollup for that minute → the series entry evaluate()
    expects. rps / connections are summed over nodes (per-node averages first), CPU and
    memory are averaged over nodes (adding a node lowers them), latency p95 and 5xx rate
    come from the rollups (all nodes of the group)."""
    by_node: dict = {}
    for r in node_rows:
        by_node.setdefault(r["gateway_id"], []).append(r)

    def avg(rows, k):
        xs = [float(r[k]) for r in rows if r.get(k) is not None]
        return sum(xs) / len(xs) if xs else None
    per_node = [{k: avg(rows, k) for k in ("cpu_pct", "mem_pct", "connections", "rps")} for rows in by_node.values()]

    def sum_or_none(k):
        xs = [p[k] for p in per_node if p[k] is not None]
        return round(sum(xs), 2) if xs else None

    def avg_or_none(k):
        xs = [p[k] for p in per_node if p[k] is not None]
        return round(sum(xs) / len(xs), 1) if xs else None
    out = {"nodes": len(by_node), "cpu_pct": avg_or_none("cpu_pct"), "mem_pct": avg_or_none("mem_pct"),
           "connections": sum_or_none("connections"), "rps": sum_or_none("rps"),
           "latency_p95_ms": None, "error_5xx_pct": None, "bandwidth_bps": None}
    if rollup:
        req = int(rollup.get("requests") or 0)
        if out["rps"] is None and req:
            out["rps"] = round(req / 60.0, 2)                       # 8.8 nodes: no load report, rollups only
        out["latency_p95_ms"] = rollup.get("rt_p95")
        out["error_5xx_pct"] = round(100.0 * int(rollup.get("s5xx") or 0) / req, 2) if req else None
        out["bandwidth_bps"] = round(8.0 * (int(rollup.get("bytes_in") or 0) + int(rollup.get("bytes_out") or 0)) / 60.0)
    return out


def join_args(mode: str, virtual_ip: Optional[str], priority: Optional[int], router_id: Optional[int],
              peers: list[str], interface: Optional[str] = None, trusted_proxies: Optional[str] = None,
              open_firewall: bool = True) -> list[str]:
    """The group options of setup-waf.sh for one node (everything except --url / --token /
    --node-name) — used by the printed command and by the one-line installer."""
    out: list[str] = []
    if mode == "active_passive" and virtual_ip:
        out += ["--ha-vip", virtual_ip, "--ha-priority", str(priority or 100), "--ha-router-id", str(router_id or 51)]
        if interface:
            out += ["--ha-interface", interface]
        for p in peers:
            out += ["--ha-peer", p]
    elif trusted_proxies:
        out += ["--trusted-proxies", trusted_proxies]
    if open_firewall:
        out.append("--open-firewall")
    return out


def join_command(control_url: str, token: Optional[str], node_name: str, mode: str, virtual_ip: Optional[str],
                 priority: Optional[int], router_id: Optional[int], peers: list[str], interface: Optional[str] = None,
                 trusted_proxies: Optional[str] = None, open_firewall: bool = True) -> str:
    """The exact `setup-waf.sh` invocation that adds a node to a group. The token is
    shown only right after registration / rotation (RADIS stores its hash); later
    the placeholder <token> stays."""
    tok = token or "<token from WAF → Gateways (shown once at registration; use Rotate token to get a new one)>"
    args = join_args(mode, virtual_ip, priority, router_id, peers, interface, trusted_proxies, open_firewall)
    lines = []
    if mode == "active_passive" and virtual_ip:
        lines.append("export WAF_HA_AUTH_PASS='<VRRP password, 1-8 characters, the SAME on every node of the group>'")
        cmd = [f"sudo -E bash setup-waf.sh --url {control_url} --token {tok}", f"--node-name {node_name}"]
    else:
        cmd = [f"sudo bash setup-waf.sh --url {control_url} --token {tok}", f"--node-name {node_name}"]
    i = 0
    while i < len(args):
        if args[i] == "--open-firewall":
            cmd.append(args[i]); i += 1
        else:
            cmd.append(f"{args[i]} {args[i + 1]}"); i += 2
    lines.append(" \\\n  ".join(cmd))
    return "\n".join(lines)
