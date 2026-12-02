"""Administration → Integrations: the VPN section (v9.1) — one item per connection plus the sidecar."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession


async def vpn_section(db: AsyncSession) -> dict:
    from api.v1.integrations_api import _section, _iso
    from models.vpn_model import VpnConnections
    from vpn import service as S
    rows = (await db.execute(select(VpnConnections).order_by(VpnConnections.name))).scalars().all()
    if S.SIDECAR["checked_at"] is None:
        await S.probe()
    items = []
    for c in rows:
        if not c.enabled:
            state, detail = "off", "disabled"
        elif c.state == "connected":
            hs = (c.last_status or {}).get("handshake_age_s")
            detail = "connected" + (f", handshake {hs}s ago" if hs is not None else "") + (f", {c.assigned_ip}" if c.assigned_ip else "")
            state = "ok"
        elif c.desired == "up":
            state, detail = "error", f"{c.state}: {c.last_error or 'not connected'}"
        else:
            state, detail = "warn", "disconnected (by request)"
        items.append({"name": c.name, "kind": c.kind, "target": c.endpoint or (c.config_summary or {}).get("endpoint"), "state": state,
                      "detail": detail, "last_seen": _iso(c.last_connected_at), "routes": c.routes})
    if rows and S.SIDECAR["reachable"] is False:
        items.append({"name": "sentinel-vpn sidecar", "kind": "sidecar", "target": S.SIDECAR.get("url"), "state": "error",
                      "detail": S.SIDECAR.get("error")})
    return _section("vpn", "VPN connections", "/app/vpn", items,
                    empty_hint="No VPN connection. Administration → VPN connections → Add connection lets RADIS join your "
                               "WireGuard, OpenVPN or IPsec VPN to reach databases and devices inside the LAN "
                               "(start the sidecar first: vpn/setup-vpn.sh).",
                    extra={"sidecar": {"reachable": S.SIDECAR.get("reachable"), "error": S.SIDECAR.get("error")}})
