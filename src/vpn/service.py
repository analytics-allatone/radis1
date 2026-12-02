"""VPN sidecar client + connection manager (v9.1).

The sidecar (vpn/control.py in container sentinel-vpn) shares the API container's network
namespace; its control endpoint is 127.0.0.1:8470 (VPN_CONTROL_URL) and every call carries
VPN_CONTROL_TOKEN. This module:

  * talks to it (`Sidecar`): health / status / connect / disconnect / test — the connection's
    decrypted material is sent once at connect time and never logged;
  * runs the manager loop (`run`): every VPN_POLL_SECONDS refresh live status into
    vpn_connections (state, handshake age, bytes, assigned IP), write transitions to vpn_events,
    bring auto-connect connections up (also after the sidecar or the API restarted) with back-off;
  * answers other features: `snapshot()` for GET /vpn/status, `tunnel_for(host)` /
    `hint_for_host(host)` for diagnostics that mention the tunnel when a target address is inside
    a tunnel route (DB health page banner, network device poll errors, Integrations).

TRANSPORT["t"] lets tests inject an httpx transport (a fake sidecar); TRANSPORT["sleep"] a no-op sleep.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import time
from datetime import datetime, timezone
from typing import Optional

import httpx
from sqlalchemy import select

from core.settings import settings
from db.db import get_async_session
from models.vpn_model import VpnConnections, VpnEvents
from utils.crypto import decrypt
from vpn import parsers as P

TRANSPORT: dict = {}
# what the sidecar last told us (for the page / status endpoint); refreshed by the loop and on demand
SIDECAR: dict = {"reachable": None, "error": None, "health": None, "checked_at": None, "url": None}
# route map for tunnel_for(): refreshed by the loop and after every CRUD change
_ROUTES: dict = {"at": 0.0, "rows": []}     # [(network, conn_id, name, state, last_error, last_fix, auto)]
_BACKOFF: dict[int, float] = {}             # conn_id → monotonic time before which no auto-connect retry

PUBLIC_FIELDS = ("id", "name", "kind", "routes", "dns", "auto_connect", "enabled", "desired", "state", "state_since", "last_error",
                 "last_fix", "last_status", "assigned_ip", "endpoint", "last_connected_at", "last_test_at", "last_test",
                 "config_summary", "created_by", "updated_by", "created_at", "updated_at")


def _now():
    return datetime.now(timezone.utc)


def _iso(d):
    return d.isoformat() if d else None


def public(c: VpnConnections) -> dict:
    """The connection without any secret: config_enc never leaves the server."""
    out = {}
    for k in PUBLIC_FIELDS:
        v = getattr(c, k, None)
        out[k] = _iso(v) if isinstance(v, datetime) else v
    out["kind_label"] = P.KIND_LABELS.get(c.kind, c.kind)
    return out


class SidecarError(RuntimeError):
    pass


class Sidecar:
    """Thin client of vpn/control.py."""

    def __init__(self, base: Optional[str] = None, token: Optional[str] = None, transport=None, timeout: float = 20.0):
        self.base = (base or settings.vpn_control_url).rstrip("/")
        self.token = token if token is not None else (settings.vpn_control_token or "")
        self.transport = transport or TRANSPORT.get("t")
        self.timeout = timeout

    def _client(self, timeout: Optional[float] = None) -> httpx.AsyncClient:
        kw = {"base_url": self.base, "timeout": timeout or self.timeout, "headers": {"X-Control-Token": self.token}}
        if self.transport is not None:
            kw["transport"] = self.transport
        return httpx.AsyncClient(**kw)

    async def _call(self, method: str, path: str, body: Optional[dict] = None, timeout: Optional[float] = None) -> dict:
        try:
            async with self._client(timeout) as c:
                r = await c.request(method, path, json=body)
        except httpx.HTTPError as e:
            raise SidecarError(f"sidecar unreachable at {self.base} ({type(e).__name__}) — is the sentinel-vpn container running? "
                               "On the RADIS server: `bash update.sh --enable-vpn`") from None
        try:
            data = r.json()
        except ValueError:
            data = {"error": r.text[:200]}
        if r.status_code == 401:
            raise SidecarError("the sidecar refused the control token — VPN_CONTROL_TOKEN differs between .env (API) and the sentinel-vpn container; "
                               "restart both after changing it")
        if r.status_code == 503:
            raise SidecarError(data.get("error") or "the sidecar has no control token")
        if r.status_code >= 400:
            raise SidecarError(data.get("error") or f"sidecar answered {r.status_code}")
        return data

    async def health(self) -> dict:
        return await self._call("GET", "/health", timeout=5)

    async def status(self) -> dict:
        return (await self._call("GET", "/status", timeout=10)).get("connections") or {}

    async def connect(self, payload: dict) -> dict:
        return await self._call("POST", "/connect", payload, timeout=90)

    async def disconnect(self, conn_id: int) -> dict:
        return await self._call("POST", "/disconnect", {"id": int(conn_id)}, timeout=45)

    async def test(self, host: str, port: Optional[int], traceroute: bool = True) -> dict:
        return await self._call("POST", "/test", {"host": host, "port": port, "traceroute": traceroute}, timeout=75)


def sidecar() -> Sidecar:
    return Sidecar()


async def probe() -> dict:
    """Refresh SIDECAR (reachability + /health) and return it."""
    s = sidecar()
    SIDECAR["url"] = s.base
    SIDECAR["checked_at"] = _iso(_now())
    try:
        h = await s.health()
        SIDECAR.update(reachable=True, error=None, health=h)
        if not h.get("token_set"):
            SIDECAR.update(error="the sidecar has no VPN_CONTROL_TOKEN — on the RADIS server run `bash update.sh --enable-vpn`")
        elif not settings.vpn_control_token:
            SIDECAR.update(error="VPN_CONTROL_TOKEN is not set for the API — add it to .env and restart sentinel-api")
    except SidecarError as e:
        SIDECAR.update(reachable=False, error=str(e), health=None)
    return dict(SIDECAR)


# ── events + state ─────────────────────────────────────────────────────────

async def add_event(db, conn_id: int, event: str, detail: Optional[str] = None, level: str = "info", actor: str = "system") -> None:
    db.add(VpnEvents(connection_id=conn_id, event=event, detail=(detail or "")[:2000] or None, level=level, actor=actor))


def _set_state(c: VpnConnections, state: str, error: Optional[str] = None) -> bool:
    """Returns True when the state changed."""
    changed = c.state != state
    if changed:
        c.state = state
        c.state_since = _now()
    if error is not None or state in ("connected", "disconnected"):
        c.last_error = error
        c.last_fix = P.fix_for(error) if error else None
    return changed


def _apply_status(c: VpnConnections, st: dict) -> None:
    keep = {k: st.get(k) for k in ("handshake_age_s", "last_handshake", "rx_bytes", "tx_bytes", "up_for_s", "since", "updated",
                                   "since_text", "iface") if st.get(k) is not None}
    c.last_status = keep or None
    if st.get("assigned_ip"):
        c.assigned_ip = st["assigned_ip"]
    if st.get("endpoint"):
        c.endpoint = st["endpoint"]


# ── connect / disconnect (used by the API and the loop) ────────────────────

async def connect(db, c: VpnConnections, actor: str = "system") -> tuple[bool, Optional[str]]:
    """Sends the decrypted configuration to the sidecar and records the result. Never raises."""
    try:
        secret = json.loads(decrypt(c.config_enc) or "{}")
    except RuntimeError as e:
        err = f"the stored configuration cannot be decrypted: {e}"
        _set_state(c, "error", err)
        await add_event(db, c.id, "error", err, "error", actor)
        return False, err
    payload = P.payload(c.kind, secret, list(c.routes or []), list(c.dns or []), c.id, c.name)
    c.desired = "up"
    _set_state(c, "connecting")
    await add_event(db, c.id, "connect", f"{P.KIND_LABELS[c.kind]} → {payload.get('endpoint')}; routes {', '.join(c.routes or [])}", "info", actor)
    try:
        r = await sidecar().connect(payload)
    except SidecarError as e:
        _set_state(c, "error", str(e))
        await add_event(db, c.id, "error", str(e), "error", actor)
        _BACKOFF[c.id] = time.monotonic() + 60
        _update_cached(c)
        return False, str(e)
    finally:
        payload = secret = None   # noqa: F841  — drop the key material from this frame
    if not r.get("ok"):
        err = r.get("error") or "the sidecar could not bring the tunnel up"
        _set_state(c, "error", err)
        await add_event(db, c.id, "error", err, "error", actor)
        _BACKOFF[c.id] = time.monotonic() + 120
        _update_cached(c)
        return False, err
    st = r.get("status") or {}
    _apply_status(c, st)
    state = st.get("state") or r.get("state") or "connecting"
    _set_state(c, state, st.get("error") if state == "error" else None)
    if state == "connected":
        c.last_connected_at = _now()
        await add_event(db, c.id, "connected", f"up; endpoint {c.endpoint or '?'}, tunnel address {c.assigned_ip or '?'}", "info", actor)
    _BACKOFF.pop(c.id, None)
    _update_cached(c)
    return True, None


async def disconnect(db, c: VpnConnections, actor: str = "system", keep_desired: bool = False) -> tuple[bool, Optional[str]]:
    if not keep_desired:
        c.desired = "down"
    try:
        await sidecar().disconnect(c.id)
    except SidecarError as e:
        # the sidecar is gone: the tunnel is gone with it
        _set_state(c, "disconnected", None)
        await add_event(db, c.id, "disconnect", f"{e} — marked disconnected", "warn", actor)
        _update_cached(c)
        return True, str(e)
    _set_state(c, "disconnected", None)
    c.last_status = None
    c.assigned_ip = None
    await add_event(db, c.id, "disconnect", "by request" if actor != "system" else "by the manager", "info", actor)
    _update_cached(c)
    return True, None


# ── refresh from the sidecar ───────────────────────────────────────────────

async def refresh(db) -> int:
    """Pull /status once and reconcile every row. Returns the number of rows whose state changed."""
    rows = (await db.execute(select(VpnConnections).order_by(VpnConnections.id))).scalars().all()
    await probe()
    changed = 0
    if not SIDECAR["reachable"]:
        for c in rows:
            if c.state in ("connected", "connecting"):
                if _set_state(c, "error", SIDECAR["error"]):
                    await add_event(db, c.id, "sidecar", SIDECAR["error"], "error")
                    changed += 1
        _rebuild_routes(rows)
        return changed
    try:
        live = await sidecar().status()
    except SidecarError as e:
        SIDECAR.update(error=str(e))
        _rebuild_routes(rows)
        return 0
    for c in rows:
        st = live.get(str(c.id))
        if st is None:
            # the sidecar does not know it: it (or the API container) restarted, or someone stopped it
            if c.state in ("connected", "connecting"):
                reason = "the tunnel is no longer present in the sidecar (container restarted?)"
                if _set_state(c, "error" if c.desired == "up" else "disconnected", reason if c.desired == "up" else None):
                    await add_event(db, c.id, "handshake_lost" if c.desired == "up" else "disconnect", reason, "warn")
                    changed += 1
            continue
        _apply_status(c, st)
        new = st.get("state") or "unknown"
        err = st.get("error") if new == "error" else None
        was = c.state
        if _set_state(c, new, err):
            changed += 1
            if new == "connected":
                c.last_connected_at = _now()
                await add_event(db, c.id, "connected", f"up; endpoint {c.endpoint or '?'}, tunnel address {c.assigned_ip or '?'}")
            elif new == "error":
                await add_event(db, c.id, "handshake_lost" if was == "connected" else "error", err, "error")
        elif new == "error" and err and err != c.last_error:
            c.last_error, c.last_fix = err, P.fix_for(err)
    _rebuild_routes(rows)
    return changed


async def reconcile(db) -> int:
    """Bring auto-connect connections up that should be up and are not. Returns connects attempted."""
    if not SIDECAR["reachable"]:
        return 0
    rows = (await db.execute(select(VpnConnections).where(VpnConnections.enabled.is_(True), VpnConnections.auto_connect.is_(True)))).scalars().all()
    n = 0
    for c in rows:
        if c.desired != "up" and c.state == "disconnected" and c.last_connected_at is None and c.last_error is None:
            # never tried: auto-connect means the admin wants it up
            c.desired = "up"
        if c.desired != "up" or c.state in ("connected", "connecting"):
            continue
        if time.monotonic() < _BACKOFF.get(c.id, 0):
            continue
        n += 1
        await connect(db, c, "system")
    return n


def _update_cached(c: VpnConnections) -> None:
    """Refresh one connection's entries in the route map (after connect / disconnect)."""
    rows = [r for r in _ROUTES["rows"] if r[1] != c.id]
    if c.enabled:
        for r in c.routes or []:
            try:
                rows.append((ipaddress.ip_network(r, strict=False), c.id, c.name, c.state, c.last_error, c.last_fix, bool(c.auto_connect)))
            except ValueError:
                continue
    _ROUTES["rows"] = rows


def _rebuild_routes(rows) -> None:
    out = []
    for c in rows:
        if not c.enabled:
            continue
        for r in c.routes or []:
            try:
                out.append((ipaddress.ip_network(r, strict=False), c.id, c.name, c.state, c.last_error, c.last_fix, bool(c.auto_connect)))
            except ValueError:
                continue
    _ROUTES["rows"] = out
    _ROUTES["at"] = time.monotonic()


def invalidate() -> None:
    """Forget the route map; the next refresh / snapshot / rebuild() fills it again."""
    _ROUTES["at"] = 0.0
    _ROUTES["rows"] = []


async def rebuild(db) -> None:
    """Rebuild the route map from the database now (after a CRUD change)."""
    rows = (await db.execute(select(VpnConnections))).scalars().all()
    _rebuild_routes(rows)


async def _ensure_routes(db=None) -> None:
    if time.monotonic() - _ROUTES["at"] < max(settings.vpn_poll_seconds, 5) and _ROUTES["rows"] is not None and _ROUTES["at"]:
        return
    try:
        if db is not None:
            rows = (await db.execute(select(VpnConnections))).scalars().all()
            _rebuild_routes(rows)
        else:
            async with get_async_session() as s:
                rows = (await s.execute(select(VpnConnections))).scalars().all()
                _rebuild_routes(rows)
    except Exception:  # noqa: BLE001  (table missing on first start)
        _ROUTES["rows"] = []
        _ROUTES["at"] = time.monotonic()


# ── for other features ──────────────────────────────────────────────────────

def tunnel_for_sync(host: Optional[str]) -> Optional[dict]:
    """The tunnel whose routes contain `host` (IP literal only), from the cached route map."""
    try:
        ip = ipaddress.ip_address((host or "").strip().strip("[]"))
    except ValueError:
        return None
    best = None
    for net, cid, name, state, err, fix, auto in _ROUTES["rows"]:
        if net.version == ip.version and ip in net and (best is None or net.prefixlen > best[0].prefixlen):
            best = (net, cid, name, state, err, fix, auto)
    if not best:
        return None
    net, cid, name, state, err, fix, auto = best
    return {"connection_id": cid, "name": name, "route": str(net), "state": state, "down": state != "connected",
            "last_error": err, "last_fix": fix, "auto_connect": auto}


async def tunnel_for(host: Optional[str], db=None) -> Optional[dict]:
    await _ensure_routes(db)
    return tunnel_for_sync(host)


def hint_for_host(host: Optional[str]) -> Optional[str]:
    """One sentence for a connection error message when the target sits inside a tunnel route."""
    t = tunnel_for_sync(host)
    if not t:
        return None
    if t["down"]:
        why = f": {t['last_error']}" if t.get("last_error") else ""
        return (f"{host} is inside the VPN route {t['route']} of connection '{t['name']}', which is {t['state']}{why} — "
                "Administration → VPN connections → Connect" + (f" ({t['last_fix']})" if t.get("last_fix") else ""))
    return f"{host} is reached through VPN connection '{t['name']}' (connected)"


async def snapshot(db, host: Optional[str] = None) -> dict:
    """GET /vpn/status: sidecar + every connection (no secrets) + the tunnel of `host` when asked."""
    rows = (await db.execute(select(VpnConnections).order_by(VpnConnections.name))).scalars().all()
    _rebuild_routes(rows)
    if SIDECAR["checked_at"] is None:
        await probe()
    conns = [public(c) for c in rows]
    out = {"sidecar": dict(SIDECAR), "connections": conns,
           "summary": {"total": len(conns), "connected": sum(1 for c in conns if c["state"] == "connected"),
                       "down": sum(1 for c in conns if c["enabled"] and c["desired"] == "up" and c["state"] != "connected")},
           "generated_at": _iso(_now())}
    if host:
        out["host"] = {"host": host, "tunnel": tunnel_for_sync(host)}
    return out


# ── the loop ────────────────────────────────────────────────────────────────

async def tick() -> None:
    async with get_async_session() as db:
        await refresh(db)
        await reconcile(db)
        await db.commit()
    # v9.1.x remote-access server: live peers → profiles, restart when wanted up (own transaction)
    from vpn import server as RS
    async with get_async_session() as db:
        try:
            await RS.refresh(db)
            await db.commit()
        except Exception as e:  # noqa: BLE001
            await db.rollback()
            print(f"[vpn] remote-access refresh skipped: {type(e).__name__}: {e}")


async def run() -> None:
    if not settings.vpn_enabled:
        print("[vpn] manager disabled (VPN_ENABLED=false)")
        return
    sleep = TRANSPORT.get("sleep") or asyncio.sleep
    print(f"[vpn] manager started: sidecar {settings.vpn_control_url}, poll every {settings.vpn_poll_seconds}s"
          + ("" if settings.vpn_control_token else " — VPN_CONTROL_TOKEN not set: connections will not work until it is"))
    await sleep(3)
    last_reach = None
    while True:
        try:
            await tick()
            if SIDECAR["reachable"] != last_reach:
                print(f"[vpn] sidecar {'reachable' if SIDECAR['reachable'] else 'not reachable: ' + str(SIDECAR['error'])}")
                last_reach = SIDECAR["reachable"]
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            print(f"[vpn] tick skipped: {type(e).__name__}: {e}")
        await sleep(settings.vpn_poll_seconds)
