"""APM database queries — everything the API and the detection rules read.

All functions take an AsyncSession and return plain dicts/lists. They never
raise on "no data": an empty window yields zeros / empty lists.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from sqlalchemy import select, func, and_, or_, cast, Integer, BigInteger, false
from sqlalchemy.orm import aliased
from sqlalchemy.ext.asyncio import AsyncSession

from apm.analytics import HIST_BOUNDS
from models.agent_model import Agents
from models.apm_model import (ApmWebRequests, ApmWebRollups, ApmGatewayRequests, ApmDbStatements,
                              ApmDbLive, ApmSources)

NB = len(HIST_BOUNDS) + 1
R = ApmWebRollups
S = ApmDbStatements
G = ApmGatewayRequests
W = ApmWebRequests
L = ApmDbLive


def isum(col):
    """SUM of a BIGINT column comes back as NUMERIC (Decimal); keep it an int."""
    return cast(func.sum(col), BigInteger)


def now() -> datetime:
    return datetime.now(timezone.utc)


def step_seconds(hours: float) -> int:
    """Width of one point of a chart. v9.14: one minute for every window up to 24 hours (a point
    of the chart is a minute, and a click on it filters the requests of that minute)."""
    if hours <= 24:
        return 60
    if hours <= 168:
        return 900
    return 3600


def bucket(col, step: int):
    return func.to_timestamp(func.floor(func.extract("epoch", col) / step) * step)


def hist_cols(prefix: str = "h"):
    return [func.coalesce(func.sum(cast(R.hist[i].astext, Integer)), 0).label(f"{prefix}{i}") for i in range(NB)]


def hist_of(row, prefix: str = "h") -> list[float]:
    return [float(getattr(row, f"{prefix}{i}") or 0) for i in range(NB)]


def _iso(d: Optional[datetime]) -> Optional[str]:
    return d.isoformat() if d else None


# ── agent directory: IP / host name → agent ─────────────────────────────────
class Directory:
    def __init__(self):
        self.by_ip: dict[str, str] = {}
        self.by_host: dict[str, str] = {}

    def resolve(self, addr: Optional[str], local_agent: Optional[str] = None) -> Optional[str]:
        if not addr:
            return None
        a = str(addr).strip()
        if a.startswith("[") and "]" in a:
            a = a[1:a.index("]")]
        elif a.count(":") == 1:
            a = a.split(":")[0]
        if a.startswith("127.") or a in ("localhost", "::1", "") or a.startswith("unix:"):
            return local_agent
        low = a.lower()
        return self.by_ip.get(a) or self.by_host.get(low) or self.by_host.get(low.split(".")[0])

    def ips_of(self, agent: str) -> list[str]:
        return [ip for ip, a in self.by_ip.items() if a == agent]


async def directory(db: AsyncSession) -> Directory:
    d = Directory()
    try:
        for name, ip, ips, host in (await db.execute(
                select(Agents.agent_name, Agents.main_ip, Agents.all_ips, Agents.host_name))).all():
            for x in [ip] + list(ips or []):
                if x and not str(x).startswith("127.") and x != "::1":
                    d.by_ip.setdefault(str(x), name)
            if host:
                d.by_host.setdefault(host.lower(), name)
                d.by_host.setdefault(host.lower().split(".")[0], name)
    except Exception:                                            # noqa: BLE001
        await db.rollback()
    for name, ip in (await db.execute(
            select(W.agent_name, W.agent_ip).where(W.timestamp >= now() - timedelta(days=7),
                                                   W.agent_ip.isnot(None)).distinct())).all():
        if ip and not ip.startswith("127."):
            d.by_ip.setdefault(ip, name)
    return d


async def db_links(db: AsyncSession, since: datetime, d: Directory) -> set[tuple]:
    """{(client_agent, db_agent, engine, service)} — who talks to which database,
    from the client addresses of observed running statements, plus same-host."""
    links = set()
    rows = (await db.execute(select(L.agent_name, L.engine, L.service_name, L.client_addr)
                             .where(L.timestamp >= since).distinct())).all()
    for a, eng, svc, addr in rows:
        ca = d.resolve(addr, local_agent=a)
        if ca:
            links.add((ca, a, eng, svc))
    for a, eng, svc in (await db.execute(select(S.agent_name, S.engine, S.service_name)
                                         .where(S.timestamp >= since).distinct())).all():
        links.add((a, a, eng, svc))                     # a DB on the same host as the web/app tier
    return links


def services_for(links: Iterable[tuple], agent: Optional[str]) -> Optional[set[tuple]]:
    """DB services (db_agent, service) whose time belongs to `agent`'s requests. None = all."""
    if not agent:
        return None
    return {(da, svc) for ca, da, _e, svc in links if ca == agent}


def svc_filter(services: Optional[set[tuple]]):
    if services is None:
        return []
    if not services:
        return [false()]
    return [or_(*[and_(S.agent_name == a, S.service_name == s) for a, s in services])]


# ── web rollups ──────────────────────────────────────────────────────────────
def web_tier(since):
    """v9.7.0: WebLogic's own access logs are stored with server = 'weblogic' next to the web tier's. Where a
    web server in front (nginx, Apache, Oracle HTTP Server) logs the same requests on the same agent, the
    totals count the web tier only; where WebLogic is the only source of an agent, its requests are the
    totals. The WebLogic dashboard (apm/weblogic.py) always reads the weblogic rows."""
    R2 = aliased(ApmWebRollups)
    front = select(R2.id).where(R2.agent_name == R.agent_name, R2.timestamp >= since,
                                or_(R2.server.is_(None), R2.server != "weblogic")).limit(1).exists()
    return or_(R.server.is_(None), R.server != "weblogic", ~front)


def roll_filter(since, until, agent=None, site=None):
    c = [R.timestamp >= since, web_tier(since)]
    if until is not None:
        c.append(R.timestamp < until)
    if agent:
        c.append(R.agent_name == agent)
    if site:
        c.append(R.site == site)
    return c


async def web_totals(db, since, until=None, agent=None, site=None) -> dict:
    row = (await db.execute(select(
        func.coalesce(func.sum(R.count), 0).label("count"),
        func.coalesce(func.sum(R.errors_5xx), 0).label("e5"),
        func.coalesce(func.sum(R.errors_4xx), 0).label("e4"),
        func.coalesce(func.sum(R.rt_n), 0).label("rt_n"),
        func.coalesce(func.sum(R.rt_sum), 0).label("rt_sum"),
        func.coalesce(func.sum(R.up_n), 0).label("up_n"),
        func.coalesce(func.sum(R.up_sum), 0).label("up_sum"),
        func.coalesce(func.sum(R.uct_n), 0).label("uct_n"),
        func.coalesce(func.sum(R.uct_sum), 0).label("uct_sum"),
        func.max(R.rt_max).label("rt_max"),
        func.min(R.timestamp).label("first"), func.max(R.timestamp).label("last"),
        *hist_cols()).where(*roll_filter(since, until, agent, site)))).one()
    return {"count": int(row.count), "e5": int(row.e5), "e4": int(row.e4), "rt_n": int(row.rt_n),
            "rt_sum": float(row.rt_sum), "up_n": int(row.up_n), "up_sum": float(row.up_sum),
            "uct_n": int(row.uct_n), "uct_sum": float(row.uct_sum), "rt_max": row.rt_max,
            "first": row.first, "last": row.last, "hist": hist_of(row)}


async def web_series(db, since, step, agent=None, site=None, group_by=()) -> list:
    b = bucket(R.timestamp, step).label("b")
    cols = [getattr(R, g) for g in group_by]
    q = (select(b, *cols,
                func.sum(R.count).label("count"), func.sum(R.errors_5xx).label("e5"),
                func.sum(R.rt_n).label("rt_n"), func.sum(R.rt_sum).label("rt_sum"),
                func.sum(R.up_n).label("up_n"), func.sum(R.up_sum).label("up_sum"),
                (func.sum(R.up_p95 * R.up_n) / func.nullif(func.sum(func.coalesce(R.up_n, 0) *
                 case_notnull(R.up_p95)), 0)).label("up_p95"),
                func.max(R.rt_max).label("rt_max"), *hist_cols())
         .where(*roll_filter(since, None, agent, site)).group_by(b, *cols).order_by(b))
    return (await db.execute(q)).all()


def case_notnull(col):
    from sqlalchemy import case
    return case((col.isnot(None), 1), else_=0)


# ── gateway ─────────────────────────────────────────────────────────────────
def gw_filter(since, until=None, site=None, upstream_ips: Optional[list] = None):
    c = [G.timestamp >= since]
    if until is not None:
        c.append(G.timestamp < until)
    if site:
        c.append(G.host == site)
    if upstream_ips is not None:
        if not upstream_ips:
            c.append(false())
        else:
            c.append(or_(*[G.upstream_addr.like(f"{ip}:%") for ip in upstream_ips],
                         G.upstream_addr.in_(upstream_ips)))
    return c


async def gw_totals(db, since, until=None, site=None, upstream_ips=None) -> dict:
    edge = G.rt_ms - G.urt_ms
    row = (await db.execute(select(
        func.count().label("n"),
        func.coalesce(func.sum(edge), 0).label("edge_sum"),
        func.count(edge).label("edge_n"),
        func.coalesce(func.sum(G.uct_ms), 0).label("uct_sum"),
        func.count(G.uct_ms).label("uct_n"),
        func.coalesce(func.sum(case_eq(G.waf_verdict, "block")), 0).label("blocked"),
        func.percentile_cont(0.95).within_group(G.rt_ms).label("rt_p95"),
        func.avg(G.rt_ms).label("rt_avg"),
    ).where(*gw_filter(since, until, site, upstream_ips)))).one()
    return {"count": int(row.n), "edge_avg": (float(row.edge_sum) / row.edge_n) if row.edge_n else None,
            "uct_avg": (float(row.uct_sum) / row.uct_n) if row.uct_n else None,
            "blocked": int(row.blocked), "rt_p95": row.rt_p95, "rt_avg": row.rt_avg}


def case_gt(col, threshold, weight):
    """weight when col > threshold, else 0 (e.g. calls of intervals slower than an SLO)."""
    from sqlalchemy import case
    return case((col > threshold, weight), else_=0)


def case_eq(col, val):
    from sqlalchemy import case
    return case((col == val, 1), else_=0)


# ── database statements ─────────────────────────────────────────────────────
async def db_total(db, since, until=None, services=None) -> dict:
    c = [S.timestamp >= since] + svc_filter(services)
    if until is not None:
        c.append(S.timestamp < until)
    row = (await db.execute(select(func.coalesce(func.sum(S.total_ms), 0).label("ms"),
                                   func.coalesce(isum(S.calls), 0).label("calls")).where(*c))).one()
    return {"ms": float(row.ms), "calls": int(row.calls)}


async def db_series(db, since, step, services=None, group=False) -> list:
    b = bucket(S.timestamp, step).label("b")
    cols = [S.agent_name, S.engine, S.service_name] if group else []
    q = (select(b, *cols, func.sum(S.total_ms).label("ms"), isum(S.calls).label("calls"))
         .where(S.timestamp >= since, *svc_filter(services)).group_by(b, *cols).order_by(b))
    return (await db.execute(q)).all()


async def sources(db, agent=None) -> list[dict]:
    q = select(ApmSources).order_by(ApmSources.kind, ApmSources.agent_name, ApmSources.name)
    if agent:
        q = q.where(ApmSources.agent_name == agent)
    out = []
    for s in (await db.execute(q)).scalars().all():
        out.append({"agent_name": s.agent_name, "kind": s.kind, "engine": s.engine, "name": s.name,
                    "site": s.site, "status": s.status, "hint": s.hint, "detail": s.detail or {},
                    "updated_at": _iso(s.updated_at)})
    return out


async def latest_live(db, max_age_s: float = 30.0, agent=None, service=None) -> list:
    """Rows of the most recent snapshot per service, if that snapshot is fresh."""
    since = now() - timedelta(seconds=max_age_s)
    sub = (select(L.agent_name, L.service_name, func.max(L.timestamp).label("t"))
           .where(L.timestamp >= since).group_by(L.agent_name, L.service_name)).subquery()
    q = (select(L).join(sub, and_(L.agent_name == sub.c.agent_name, L.service_name == sub.c.service_name,
                                  L.timestamp == sub.c.t)))
    if agent:
        q = q.where(L.agent_name == agent)
    if service:
        q = q.where(L.service_name == service)
    return (await db.execute(q.order_by(L.elapsed_ms.desc().nullslast()))).scalars().all()


def live_dict(r: ApmDbLive) -> dict:
    return {"id": r.id, "ts": _iso(r.timestamp), "agent_name": r.agent_name, "engine": r.engine,
            "service_name": r.service_name, "session_id": r.session_id, "user_name": r.user_name,
            "client_addr": r.client_addr, "program": r.program, "state": r.state, "wait_class": r.wait_class,
            "wait_event": r.wait_event, "elapsed_ms": r.elapsed_ms, "digest": r.digest,
            "statement": r.statement, "blocked_by": r.blocked_by, "db_name": r.db_name}


async def top_statements(db, since, services=None, agent=None, service=None, engine=None,
                         limit_per_service: int = 15, until=None) -> list[dict]:
    c = [S.timestamp >= since] + svc_filter(services) + ([S.timestamp < until] if until is not None else [])
    if agent:
        c.append(S.agent_name == agent)
    if service:
        c.append(S.service_name == service)
    if engine:
        c.append(S.engine == engine)
    q = (select(S.agent_name, S.engine, S.service_name, S.digest,
                func.max(S.statement).label("statement"), func.max(S.db_name).label("db_name"),
                isum(S.calls).label("calls"), func.sum(S.total_ms).label("total"),
                func.max(S.max_ms).label("max_ms"), isum(S.rows).label("rows"),
                func.percentile_cont(0.95).within_group(S.mean_ms).label("p95"),
                func.max(S.timestamp).label("last"))
         .where(*c).group_by(S.agent_name, S.engine, S.service_name, S.digest)
         .order_by(func.sum(S.total_ms).desc()).limit(1000))
    rows = (await db.execute(q)).all()
    per: dict[tuple, list] = {}
    for r in rows:
        k = (r.agent_name, r.engine, r.service_name)
        if len(per.setdefault(k, [])) < limit_per_service:
            per[k].append(r)
    digests = [r.digest for lst in per.values() for r in lst if r.digest]
    latest: dict[tuple, tuple] = {}
    if digests:
        q2 = (select(S.agent_name, S.service_name, S.digest, S.findings, S.extra)
              .where(S.timestamp >= since, S.digest.in_(digests))
              .distinct(S.agent_name, S.service_name, S.digest)
              .order_by(S.agent_name, S.service_name, S.digest, S.timestamp.desc()))
        for a, svc, dg, fnd, ex in (await db.execute(q2)).all():
            latest[(a, svc, dg)] = (fnd, ex)
    out = []
    for (a, eng, svc), lst in per.items():
        svc_total = sum(float(r.total or 0) for r in lst) or 1.0
        for r in lst:
            fnd, ex = latest.get((a, svc, r.digest), (None, None))
            calls = int(r.calls or 0)
            out.append({"agent_name": a, "engine": eng, "service_name": svc, "digest": r.digest,
                        "statement": r.statement, "db_name": r.db_name, "calls": calls,
                        "total_ms": round(float(r.total or 0), 1),
                        "mean_ms": round(float(r.total or 0) / calls, 2) if calls else None,
                        "max_ms": r.max_ms, "p95_ms": round(float(r.p95), 2) if r.p95 is not None else None,
                        "rows": int(r.rows or 0), "share_pct": round(100.0 * float(r.total or 0) / svc_total, 1),
                        "findings": fnd or [], "extra": ex or {}, "last_seen": _iso(r.last)})
    return out
