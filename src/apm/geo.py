"""Client geography for the APM region filter: IP → country → region group.

Resolution order per IP (cached in apm_ip_geo, and in xdr.geo's memory cache):
  1. private / internal / CGNAT / loopback addresses → "Internal"
  2. the country the WAF gateway recorded for that client (apm_gateway_requests.country)
  3. apm_ip_geo (30 days for a country, 1 day for a failed lookup)
  4. xdr.geo — MaxMind (GEOIP_DB_PATH) or the online lookup, capped per call and bounded in
     time (APM_GEO_LOOKUP_SECONDS, default 3 s); the rest resolve on later calls and are
     reported as "Unknown" meanwhile. APM_GEO_ONLINE=false disables the online lookup.

Region groups are disjoint so they can be compared side by side: India, Asia (excl. India),
Europe, North America (incl. Central America and the Caribbean), South America, Africa,
Oceania, Antarctica, Internal, Unknown.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
from datetime import timedelta
from typing import Iterable, Optional

_CONT = {
    "AF": "DZ AO BJ BW BF BI CV CM CF TD KM CG CD CI DJ EG GQ ER SZ ET GA GM GH GN GW KE LS LR LY MG MW ML MR MU YT MA "
          "MZ NA NE NG RE RW SH ST SN SC SL SO ZA SS SD TZ TG TN UG EH ZM ZW",
    "AS": "AF AM AZ BH BD BT BN KH CN CY GE HK IN ID IR IQ IL JP JO KZ KW KG LA LB MO MY MV MN MM NP KP OM PK PS PH QA "
          "SA SG KR LK SY TW TJ TH TL TR TM AE UZ VN YE IO",
    "EU": "AL AD AT BY BE BA BG HR CZ DK EE FO FI FR DE GI GR GG HU IS IE IM IT JE XK LV LI LT LU MT MD MC ME NL MK NO "
          "PL PT RO RU SM RS SK SI ES SJ SE CH UA GB VA AX",
    "NA": "AI AG AW BS BB BZ BM BQ VG CA KY CR CU CW DM DO SV GL GD GP GT HT HN JM MQ MX MS NI PA PR BL KN LC MF PM VC "
          "SX TT TC US VI UM",
    "SA": "AR BO BR CL CO EC FK GF GY PY PE SR UY VE",
    "OC": "AS AU CK FJ PF GU KI MH FM NR NC NZ NU NF MP PW PG PN WS SB TK TO TV VU WF",
    "AN": "AQ BV GS HM TF",
}
CONTINENT = {cc: cont for cont, ccs in _CONT.items() for cc in ccs.split()}
GROUPS = [("india", "India"), ("asia", "Asia (excl. India)"), ("europe", "Europe"), ("north_america", "North America"),
          ("south_america", "South America"), ("africa", "Africa"), ("oceania", "Oceania"), ("antarctica", "Antarctica"),
          ("internal", "Internal"), ("unknown", "Unknown")]
GROUP_LABEL = dict(GROUPS)
_CONT_GROUP = {"AS": "asia", "EU": "europe", "NA": "north_america", "SA": "south_america", "AF": "africa",
               "OC": "oceania", "AN": "antarctica"}
INTERNAL = "internal"


def is_internal(ip: Optional[str]) -> bool:
    """Private, loopback, link-local, CGNAT, reserved… — anything not globally routable."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except (ValueError, TypeError):
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return not a.is_global or a.is_multicast


def group_of(country: Optional[str]) -> str:
    """ISO country (or "internal" / None) → region group key."""
    if country == INTERNAL:
        return "internal"
    cc = (country or "").upper()
    if not cc:
        return "unknown"
    if cc == "IN":
        return "india"
    return _CONT_GROUP.get(CONTINENT.get(cc, ""), "unknown")


def matches(region: Optional[str], country: Optional[str]) -> bool:
    """region filter value: "g:<group>" (e.g. g:europe) or "c:<ISO>" (e.g. c:IN)."""
    if not region:
        return True
    kind, _, val = region.partition(":")
    if kind == "c":
        return (country or "").upper() == val.upper()
    if kind == "g":
        return group_of(country) == val
    return False


def label(region: Optional[str]) -> Optional[str]:
    if not region:
        return None
    kind, _, val = region.partition(":")
    return GROUP_LABEL.get(val, val) if kind == "g" else val.upper()


def _settings():
    online = (os.getenv("APM_GEO_ONLINE", "true").lower() not in ("0", "false", "no", "off"))
    try:
        budget = float(os.getenv("APM_GEO_LOOKUP_SECONDS", "3"))
    except ValueError:
        budget = 3.0
    return online, budget


async def resolve(db, ips: Iterable[str]) -> dict[str, Optional[str]]:
    """ip → ISO country, "internal", or None (not resolved yet / not resolvable)."""
    from sqlalchemy import select, func
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from apm.queries import G, now
    from models.apm_model import ApmIpGeo

    out: dict[str, Optional[str]] = {}
    public = []
    for ip in dict.fromkeys(i for i in ips if i):
        if is_internal(ip):
            out[ip] = INTERNAL
        else:
            public.append(ip)
    if not public:
        return out
    t = now()
    rows = []
    for i in range(0, len(public), 1000):
        chunk = public[i:i + 1000]
        try:
            for ip, cc in (await db.execute(select(G.client_ip, func.max(G.country)).where(
                    G.client_ip.in_(chunk), G.country.isnot(None), G.country != "", G.timestamp >= t - timedelta(days=30))
                    .group_by(G.client_ip))).all():
                out[ip] = cc.upper()[:2]
            for g in (await db.execute(select(ApmIpGeo).where(ApmIpGeo.ip.in_([x for x in chunk if x not in out]))))\
                    .scalars().all():
                fresh = g.resolved_at >= t - (timedelta(days=30) if g.country else timedelta(days=1))
                if fresh:
                    out[g.ip] = g.country
        except Exception:                                        # noqa: BLE001
            await db.rollback()
    pending = [ip for ip in public if ip not in out]
    online, budget = _settings()
    if pending:
        found: dict[str, Optional[dict]] = {}
        looked: set = set()
        src = "lookup"
        try:
            from xdr import geo as XG
            reader = XG._db_reader() is not None
            src = "maxmind" if reader else "lookup"
            if online or reader:
                batch = pending[:500]
                # locate_many answers None for addresses beyond its per-call cap without looking them
                # up: only the ones it really resolved may be cached as "not resolvable"
                looked = set(batch if reader else
                             [ip for ip in batch if XG._get_cached(ip)[0]] + batch[:XG.MAX_LOOKUPS_PER_CALL])
                found = await asyncio.wait_for(XG.locate_many(batch), timeout=budget)
        except (asyncio.TimeoutError, Exception):                # noqa: BLE001
            found = {}
        for ip in pending:
            if ip not in found or (found[ip] is None and ip not in looked):
                out[ip] = None                                   # not looked up yet: next call
                continue
            v = found[ip]
            cc = ((v or {}).get("country") or "").upper()[:2] or None
            if cc and not cc.isalpha():
                cc = None
            out[ip] = cc
            rows.append({"ip": ip, "country": cc, "city": ((v or {}).get("city") or None), "source": src, "resolved_at": t})
    if rows:
        try:
            for r in rows:
                await db.execute(pg_insert(ApmIpGeo).values(**r).on_conflict_do_update(
                    index_elements=["ip"], set_={k: r[k] for k in ("country", "city", "source", "resolved_at")}))
            await db.commit()
        except Exception:                                        # noqa: BLE001
            await db.rollback()
    return out
