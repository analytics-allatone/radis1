"""v9.14.0 - the real client of a WebLogic request.

Behind Oracle HTTP Server (or any web server on the same machine) WebLogic's access log names the
web server as the client: 127.0.0.1, 0:0:0:0:0:0:0:1 or the machine's own address. The web server's
own access log has the visitor's address for the same request. For such a WebLogic line this module
finds that web-server line - same request id when both log one, else the same path on the same
machine within MATCH_S seconds - and gives its client address.

When no such line exists the address stays as logged and `client_note` says why and what to set
(WebLogic Plug-In Enabled, so that WebLogic logs the address the web server passes on).
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import select

from models.apm_model import ApmWebRequests as W

MATCH_S = 3.0
APP_SERVERS = ("weblogic",)
NOTE = ("This is the web server's own address: the request reached WebLogic through a web server on this machine, and no line of "
        "that web server's access log matches it. To make WebLogic log the visitor's address, tick 'WebLogic Plug-In Enabled' "
        "(Administration Console: the domain or the server, Configuration, General, Advanced) and restart the server.")


def is_local(ip: Optional[str], own: Optional[str] = None) -> bool:
    """Loopback (any spelling), unspecified, or the machine's own address."""
    if not ip:
        return False
    s = str(ip).strip()
    if own and s == str(own).strip():
        return True
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_loopback or a.is_unspecified


def _dt(v) -> Optional[datetime]:
    if isinstance(v, datetime):
        return v
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


async def resolve(db, rows: list[dict]) -> dict:
    """rows: [{"id", "agent", "agent_ip"?, "ts", "path", "client_ip", "request_id"?}] of app-server
    requests. Returns {id: {"client_ip", "via", "matched": "request id" | "time"}} for those whose
    logged client is the web server and whose web-server line was found."""
    need = []
    for r in rows:
        t = _dt(r.get("ts"))
        if t is not None and r.get("agent") and is_local(r.get("client_ip"), r.get("agent_ip")):
            need.append({**r, "ts": t})
    if not need:
        return {}
    need = need[:400]
    lo = min(r["ts"] for r in need) - timedelta(seconds=MATCH_S)
    hi = max(r["ts"] for r in need) + timedelta(seconds=MATCH_S)
    agents = sorted({r["agent"] for r in need})
    paths = sorted({r["path"] for r in need if r.get("path")})[:400]
    rids = sorted({r["request_id"] for r in need if r.get("request_id")})[:400]
    cond = [W.timestamp >= lo, W.timestamp <= hi, W.server.notin_(APP_SERVERS), W.client_ip.isnot(None)]
    front = []
    if paths:
        front += (await db.execute(select(W.id, W.agent_name, W.timestamp, W.path, W.client_ip, W.request_id, W.server)
                                   .where(*cond, W.agent_name.in_(agents), W.path.in_(paths)).limit(8000))).all()
    if rids:
        front += (await db.execute(select(W.id, W.agent_name, W.timestamp, W.path, W.client_ip, W.request_id, W.server)
                                   .where(*cond, W.request_id.in_(rids)).limit(2000))).all()
    by_rid, by_key = {}, {}
    for f in front:
        if is_local(f.client_ip):
            continue
        if f.request_id:
            by_rid.setdefault(f.request_id, f)
        by_key.setdefault((f.agent_name, f.path), []).append(f)
    out, used = {}, set()
    for r in sorted(need, key=lambda x: x["ts"]):
        f = by_rid.get(r.get("request_id")) if r.get("request_id") else None
        how = "request id"
        if f is None:
            best = None
            for c in by_key.get((r["agent"], r.get("path")), []):
                d = abs((c.timestamp - r["ts"]).total_seconds())
                if d <= MATCH_S and c.id not in used and (best is None or d < best[0]):
                    best = (d, c)
            f, how = (best[1] if best else None), "time"
        if f is not None:
            used.add(f.id)
            out[r["id"]] = {"client_ip": f.client_ip, "via": r["client_ip"], "matched": how, "web_server": f.server}
    return out


async def apply(db, items: list[dict], agent_ips: Optional[dict] = None) -> list[dict]:
    """For request-list items (apm.service._merge shape): put the visitor's address in `client_ip`,
    keep what WebLogic logged in `client_via`, or set `client_note` when it could not be found."""
    rows = []
    for it in items:
        w = it.get("web") or {}
        if w.get("server") in APP_SERVERS and w.get("id") is not None:
            rows.append({"id": w["id"], "agent": w.get("agent_name"), "agent_ip": (agent_ips or {}).get(w.get("agent_name")),
                         "ts": it.get("ts"), "path": it.get("path"), "client_ip": it.get("client_ip"), "request_id": it.get("request_id")})
    if not rows:
        return items
    found = await resolve(db, rows)
    local = {r["id"] for r in rows if is_local(r["client_ip"], r["agent_ip"])}
    for it in items:
        wid = (it.get("web") or {}).get("id")
        if wid in found:
            it["client_via"], it["client_ip"], it["client_matched"] = found[wid]["via"], found[wid]["client_ip"], found[wid]["matched"]
            it["country"] = None
        elif wid in local:
            it["client_note"] = NOTE
    return items


async def apply_samples(db, agent: str, samples: list[dict], ids: list) -> list[dict]:
    """The same for the WebLogic page's sample lists ({at, path, client_ip, request_id}); ids[i] is the row id of samples[i]."""
    rows = [{"id": i, "agent": agent, "ts": s.get("at"), "path": s.get("path"), "client_ip": s.get("client_ip"), "request_id": s.get("request_id")}
            for i, s in zip(ids, samples)]
    found = await resolve(db, rows)
    for i, s in zip(ids, samples):
        if i in found:
            s["client_via"], s["client_ip"], s["client_matched"] = found[i]["via"], found[i]["client_ip"], found[i]["matched"]
        elif is_local(s.get("client_ip")):
            s["client_note"] = NOTE
    return samples
