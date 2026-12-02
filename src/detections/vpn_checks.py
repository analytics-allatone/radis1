"""VPN health rules, evaluated by detections.engine.sweep() (v9.1):

    VPN-DOWN       an auto-connect VPN connection has not been connected for N minutes although it
                   should be up (desired = up): the LAN behind it — databases inspected from the
                   server, SNMP devices, syslog targets, APM endpoints — is unreachable from RADIS.
    VPN-PEER-DOWN  (v9.1.x, off by default) an agent enrolled through the remote-access server is
                   online (seen recently) but its VPN peer stopped handshaking: it bypasses the tunnel.

Alerts land in the SOC feed with agent_name "vpn:<connection name>"; the detail carries the
sidecar's last error and the fix. Parameters live in detection_rules like every other rule.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

VPN_RULES = [
    {"rule_id": "VPN-DOWN", "name": "Site-to-site VPN connection down", "category": "vpn",
     "severity": 4, "technique": None,
     "description": "An auto-connect VPN connection (Administration → VPN connections) has been down for the configured "
                    "minutes: everything behind it (databases, devices, servers in the LAN) is unreachable from RADIS. "
                    "The alert names the connection, the sidecar's last error and what to change. One alert per connection per window.",
     "params": {"minutes": 5, "window_minutes": 60}},
    # v9.1.x remote-access server — OFF by default (enabled: False is honoured by engine.load_rules on first insert)
    {"rule_id": "VPN-PEER-DOWN", "name": "Agent VPN peer down while the agent is online", "category": "vpn",
     "severity": 3, "technique": None, "enabled": False,
     "description": "An agent enrolled through the remote-access VPN (Administration → VPN → Remote access) is online but its "
                    "tunnel peer has not handshaked for the configured minutes: the agent reaches RADIS outside the tunnel "
                    "(public ports) or the tunnel dropped and the agent fell back. One alert per agent per window.",
     "params": {"minutes": 10, "window_minutes": 60}},
]


async def check_vpn(db, rules: dict, raise_alert) -> int:
    rule = rules.get("VPN-DOWN")
    if not (rule and rule["enabled"]):
        return 0
    from models.vpn_model import VpnConnections
    from vpn.service import SIDECAR
    mins = float(rule["params"].get("minutes", 5))
    now = datetime.now(timezone.utc)
    rows = (await db.execute(select(VpnConnections).where(VpnConnections.enabled.is_(True), VpnConnections.auto_connect.is_(True),
                                                          VpnConnections.desired == "up", VpnConnections.state != "connected"))).scalars().all()
    raised = 0
    for c in rows:
        since = c.state_since
        if since is None:
            continue
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        if now - since < timedelta(minutes=mins):
            continue
        down_for = int((now - since).total_seconds() // 60)
        why = c.last_error or (SIDECAR.get("error") if SIDECAR.get("reachable") is False else None) or f"state {c.state}"
        detail = (f"VPN connection '{c.name}' ({c.kind}) has been {c.state} for {down_for} min — routes {', '.join(c.routes or [])} "
                  f"are unreachable from RADIS. Last error: {why}." + (f" Fix: {c.last_fix}" if c.last_fix else ""))
        if await raise_alert(db, "VPN-DOWN", rule, f"vpn:{c.name}", c.endpoint or c.name, detail, category="vpn", phase="Impact"):
            raised += 1
    return raised


async def check_vpn_peers(db, rules: dict, raise_alert) -> int:
    rule = rules.get("VPN-PEER-DOWN")
    if not (rule and rule["enabled"]):
        return 0
    from models.agent_model import Agents
    from models.vpn_model import VpnProfiles, VpnServer
    mins = float(rule["params"].get("minutes", 10))
    now = datetime.now(timezone.utc)
    srv = await db.get(VpnServer, 1)
    if srv is None or srv.state != "running":
        return 0
    rows = (await db.execute(select(VpnProfiles).where(VpnProfiles.kind == "agent", VpnProfiles.revoked_at.is_(None), VpnProfiles.agent_name.is_not(None),
                                                       VpnProfiles.connected.is_(False), VpnProfiles.downloaded_at.is_not(None)))).scalars().all()
    raised = 0
    for p in rows:
        ag = (await db.execute(select(Agents).where(Agents.agent_name == p.agent_name))).scalars().first()
        seen = getattr(ag, "last_seen_at", None) if ag else None
        if seen is not None and seen.tzinfo is None:
            seen = seen.replace(tzinfo=timezone.utc)
        online = bool(ag) and ((seen is not None and now - seen < timedelta(minutes=mins)) or (ag.status or "").lower() == "online")
        if not online:
            continue   # the agent is down too: AGENT-OFFLINE territory, not a tunnel bypass
        hs = p.last_handshake
        if hs is not None and hs.tzinfo is None:
            hs = hs.replace(tzinfo=timezone.utc)
        if hs is not None and now - hs < timedelta(minutes=mins):
            continue
        age = f"{int((now - hs).total_seconds() // 60)} min ago" if hs else "never"
        detail = (f"Agent '{p.agent_name}' is online but its VPN peer (profile {p.name}, tunnel address {p.assigned_ip}) last handshaked {age}: "
                  f"the agent reaches RADIS outside the tunnel or its VPN client stopped. On the agent: check "
                  f"`systemctl status wg-quick@guardlynx` / `openvpn-client@guardlynx` (Linux) or the WireGuard / OpenVPN service (Windows) "
                  f"and that SERVER_IP in its .env is {srv.server_ip}.")
        if await raise_alert(db, "VPN-PEER-DOWN", rule, f"vpn-peer:{p.agent_name}", p.endpoint or p.assigned_ip, detail, category="vpn", phase="Defense Evasion"):
            raised += 1
    return raised
