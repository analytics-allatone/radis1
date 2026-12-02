"""WAF gateway health rules, evaluated by detections.engine.sweep():

    WAF-GATEWAY-DOWN   a registered gateway node stopped contacting RADIS (no sync for N minutes)
    WAF-GATEWAY-SYNC   a node cannot apply its configuration (nginx -t rejects it / reload fails /
                       bundle cannot be fetched) or still runs an older configuration N minutes after
                       a new one was served
    WAF-SCALE-UP       (v8.9) a gateway group stayed over one of its load thresholds (req/s, CPU,
                       memory, connections, latency p95, 5xx rate — WAF → Admin) for the sustain
                       window: add a node (the alert carries the command)
    WAF-SITE-NOT-LIVE  (v9.0) a protected site has not been live on any online assigned gateway (or is
                       served over HTTP only while TLS is on) for N minutes — the console showed it as
                       protected but no nginx served it (waf_engine/deployment.py says why)

Alerts land in the SOC feed with agent_name "waf-gateway:<name>". Parameters live in
detection_rules like every other rule.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

WAF_GATEWAY_RULES = [
    {"rule_id": "WAF-GATEWAY-DOWN", "name": "WAF gateway stopped syncing", "category": "waf",
     "severity": 4, "technique": None,
     "description": "A WAF gateway node has not contacted RADIS for the configured minutes: it is down, "
                    "cannot reach RADIS, or its agent stopped. In an HA group the other nodes keep serving.",
     "params": {"minutes": 3, "window_minutes": 60}},
    {"rule_id": "WAF-GATEWAY-SYNC", "name": "WAF gateway cannot apply its configuration", "category": "waf",
     "severity": 3, "technique": None,
     "description": "A WAF gateway rejects or cannot fetch its configuration (nginx -t output in WAF → Logs), "
                    "or still runs an older configuration several minutes after a new one was served.",
     "params": {"minutes": 5, "window_minutes": 60}},
    {"rule_id": "WAF-SCALE-UP", "name": "WAF gateway group over its capacity threshold", "category": "waf",
     "severity": 3, "technique": None,
     "description": "A WAF gateway group exceeded a load threshold set under WAF → Admin (requests/s, CPU, memory, "
                    "connections, latency p95 or 5xx rate) for the whole sustain window. Add a node from WAF → Admin: "
                    "Automatic in Oracle Cloud (or automatically when automatic node creation is on for the group) or the "
                    "one-line installer on any server.",
     "params": {"window_minutes": 60}},
    {"rule_id": "WAF-SITE-NOT-LIVE", "name": "Protected site not live on any WAF gateway", "category": "waf",
     "severity": 4, "technique": None,
     "description": "A protected site has not been served by any online WAF gateway it is assigned to — or only over "
                    "HTTP although TLS is on — for the configured minutes: visitors get an error or an unprotected "
                    "path although the console lists the site. The alert names the gateways and why (offline and "
                    "running an older configuration, configuration not applied, left out of the bundle, no "
                    "certificate). One alert per site per window.",
     "params": {"minutes": 10, "window_minutes": 60}},
]


async def check_sites_not_live(db, rules: dict, raise_alert) -> int:
    """WAF-SITE-NOT-LIVE: one alert per site that has been not_live / degraded for `minutes`."""
    rule = rules.get("WAF-SITE-NOT-LIVE")
    if not (rule and rule["enabled"]):
        return 0
    from waf_engine import deployment as DP
    now = datetime.now(timezone.utc)
    mins = float(rule["params"].get("minutes", 10))
    dep = await DP.compute(db)                      # also records bad_since per site
    raised = 0
    for d in dep["sites"].values():
        summ = d["summary"]
        bad = summ.get("not_live_since")
        if summ["status"] not in DP.BAD or not bad:
            continue
        age = (now - datetime.fromisoformat(bad)).total_seconds() / 60
        if age < mins:
            continue
        what = ("is served over HTTP only although TLS is on" if summ["status"] == "degraded"
                else "is not live on any online WAF gateway")
        gws = [x for x in d["gateways"] if x["state"] != "not_assigned"]
        detail = (f"Protected site {d['hostname']} ({d['name']}) {what} for {age:.0f} min — the console lists it as "
                  f"protected. " + " ".join(f"{x['gateway']}: {x['label']} — {x['reason']}"
                                             + (f" Fix: {x['fix']}" if x.get("fix") else "") for x in gws)[:3000]
                  if gws else f"Protected site {d['hostname']} {what}: {summ['reason']}")
        if await raise_alert(db, "WAF-SITE-NOT-LIVE", rule, f"waf-site:{d['hostname']}", d["hostname"], detail,
                             category="waf", phase="Availability"):
            raised += 1
    return raised


async def check_waf_scaling(db, rules: dict, raise_alert) -> int:
    """WAF-SCALE-UP for every group whose thresholds are exceeded for the sustain window."""
    rule = rules.get("WAF-SCALE-UP")
    if not (rule and rule["enabled"]):
        return 0
    from api.v1.waf_admin_api import evaluate_groups
    raised = 0
    for ev in await evaluate_groups(db):
        if not ev["breached"]:
            continue
        grp = ev["group"]
        cur = ev["current"]
        detail = (f"WAF gateway group {grp.name} ({len(ev['members'])} node(s)) is over its capacity threshold: "
                  + "; ".join(ev["reasons"]) + f". Now: {cur.get('rps') or 0} req/s, CPU {cur.get('cpu_pct') or 0}%, "
                  f"p95 {cur.get('latency_p95_ms') or 0} ms, 5xx {cur.get('error_5xx_pct') or 0}%. Add a node — WAF → Admin shows "
                  f"the command (next node {ev['suggested_node_name']}).")
        if await raise_alert(db, "WAF-SCALE-UP", rule, f"waf-group:{grp.name}", grp.name, detail,
                             category="waf", phase="Capacity"):
            raised += 1
    return raised


async def check_waf_gateways(db, rules: dict, raise_alert) -> int:
    from models.waf_model import WafGateways
    from models.waf_gateway_model import WafGatewayGroups
    down, sync = rules.get("WAF-GATEWAY-DOWN"), rules.get("WAF-GATEWAY-SYNC")
    scaled = 0
    try:
        scaled = await check_waf_scaling(db, rules, raise_alert)
    except Exception as e:                                                # noqa: BLE001 — never block the other rules
        print(f"[detections] WAF-SCALE-UP evaluation failed: {e}")
    try:
        scaled += await check_sites_not_live(db, rules, raise_alert)
    except Exception as e:                                                # noqa: BLE001 — never block the other rules
        print(f"[detections] WAF-SITE-NOT-LIVE evaluation failed: {e}")
    if not ((down and down["enabled"]) or (sync and sync["enabled"])):
        return scaled
    now = datetime.now(timezone.utc)
    gws = (await db.execute(select(WafGateways))).scalars().all()
    groups = {g.id: g.name for g in (await db.execute(select(WafGatewayGroups))).scalars().all()}
    raised = scaled
    for g in gws:
        if g.status == "pending" or not g.last_seen:
            continue                                    # never connected: shown as pending, not an outage
        if getattr(g, "standby", False):
            continue                                    # v9.5: a stopped warm-pool node is not an outage
        agent = f"waf-gateway:{g.name}"
        peers = [x for x in gws if x.id != g.id and g.group_id and x.group_id == g.group_id
                 and x.last_seen and (now - x.last_seen).total_seconds() < 90]
        ha = (f" Group {groups.get(g.group_id)}: still served by {', '.join(p.name for p in peers)}." if peers
              else f" Group {groups.get(g.group_id)}: NO other node is online." if g.group_id else "")
        if down and down["enabled"]:
            mins = float(down["params"].get("minutes", 3))
            idle = (now - g.last_seen).total_seconds() / 60
            if idle >= mins:
                if await raise_alert(db, "WAF-GATEWAY-DOWN", down, agent, g.name,
                                     f"WAF gateway {g.name} has not synced for {idle:.0f} min (last seen "
                                     f"{g.last_seen.isoformat(timespec='seconds')} from {g.remote_ip or 'unknown address'}).{ha}",
                                     category="waf", phase="Availability"):
                    raised += 1
                continue
        if sync and sync["enabled"]:
            mins = float(sync["params"].get("minutes", 5))
            failing = g.status == "error" and g.last_error_at and (g.sync_failures or 0) > 0 \
                and (g.sync_failures or 0) * 10 >= mins * 60
            behind = (g.served_version and g.applied_version != g.served_version and g.served_at
                      and (now - g.served_at) >= timedelta(minutes=mins))
            if failing or behind:
                why = ((g.last_error or "").strip().splitlines() or ["no error text"])[0][:300] if failing else \
                    f"runs {g.applied_version or 'nothing'}, was served {g.served_version} at {g.served_at.isoformat(timespec='seconds')}"
                if await raise_alert(db, "WAF-GATEWAY-SYNC", sync, agent, g.name,
                                     f"WAF gateway {g.name} cannot apply its configuration "
                                     f"({g.sync_failures or 0} failed attempts): {why}. It keeps serving its previous "
                                     f"configuration; see WAF → Logs.{ha}", category="waf", phase="Availability"):
                    raised += 1
    return raised
