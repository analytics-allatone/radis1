"""
waf_engine/containment.py — one source of truth for blocking and releasing
addresses and countries.

An address can be denied in two places:
  * the global blocklist (`blocked_ips`), rendered into every gateway as
    `geo $sentinel_blocklisted`;
  * a site's IP deny list (`ip_acl` rule config["deny"]).

Blocking from a WAF drill-down writes both. Before v8.7 the blocklist's
"Unblock" only cleared the first, so the sites kept denying the address and
the unblock looked like it did nothing. Every unblock path now goes through
`release_ip`, which clears both, and `ip_block_state` reports both so the UI
never shows "not blocked" while a site still denies the address.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Iterable, Optional

from sqlalchemy import select

from models.response_model import BlockedIps
from models.waf_model import WafRules, WafSites

# ISO 3166-1 alpha-2, plus XK (Kosovo) which GeoLite2 uses
ISO_COUNTRIES = frozenset("""
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS
BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE
EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM
HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC
LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA
NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW
SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO
TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW
""".split())

_SPLIT = re.compile(r"[\s,;]+")
# "10.0.0.1 - 10.0.0.50" (spaces around the dash, as Excel exports it) → one range token
_RANGE_SPACES = re.compile(r"(?<=[0-9A-Fa-f.:])[ \t]+-[ \t]+(?=[0-9A-Fa-f.:])")
_RANGE_SHORT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3})$")        # 10.0.0.1-50 = 10.0.0.1-10.0.0.50
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)(\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
_COMMENT = re.compile(r"(^|\s)#.*$")

# v9.1: lists are edited as text now (10 000 entries pasted at once are normal); this is the
# hard ceiling for one list — big enough for any real deny list, small enough to keep a
# gateway bundle and the endpoint pushes fast.
MAX_LIST_ENTRIES = 50_000


def split_values(raw) -> list[str]:
    """Accept a list, or text with commas / spaces / newlines / semicolons. Lines may carry
    `# comments` (dropped); `a.b.c.d - e.f.g.h` is kept together as one range token."""
    if raw is None:
        return []
    items = raw if isinstance(raw, (list, tuple, set)) else [raw]
    out: list[str] = []
    for it in items:
        for line in str(it).splitlines() or [""]:
            line = _COMMENT.sub("", line)
            line = _RANGE_SPACES.sub("-", line)
            out += [p for p in _SPLIT.split(line.strip()) if p]
    return out


def norm_addr(value: str) -> str:
    """Canonical IP or CIDR (IPv4/IPv6). A single host is returned without /32 or /128.
    Raises ValueError for anything else."""
    v = str(value).strip()
    if not v:
        raise ValueError("empty address")
    net = ipaddress.ip_network(v, strict=False)
    if net.num_addresses == 1:
        return str(net.network_address)
    return str(net)


def expand_range(value: str) -> list[str]:
    """`10.0.0.1-10.0.0.50` (or `10.0.0.1-50`) → the smallest set of CIDRs covering exactly
    that range (v9.1). Anything that is not `<ip>-<ip>` raises ValueError."""
    v = str(value).strip()
    m = _RANGE_SHORT.match(v)
    if m:
        v = f"{m.group(1)}-{m.group(1).rsplit('.', 1)[0]}.{m.group(2)}"
    if "-" not in v:
        raise ValueError("not a range")
    lo_s, hi_s = v.split("-", 1)
    try:
        lo, hi = ipaddress.ip_address(lo_s.strip()), ipaddress.ip_address(hi_s.strip())
    except ValueError:
        raise ValueError(f"'{value}' is not a valid IP range (e.g. 10.0.0.1-10.0.0.50)") from None
    if lo.version != hi.version:
        raise ValueError(f"'{value}': both ends of a range must be IPv4 or both IPv6")
    if hi < lo:
        raise ValueError(f"'{value}': the range ends before it starts")
    return [norm_addr(str(n)) for n in ipaddress.summarize_address_range(lo, hi)]


def norm_addrs(value: str) -> list[str]:
    """One token → one or more canonical IPs / CIDRs: a plain address, a CIDR, or a range."""
    v = str(value).strip()
    if "-" in v:
        return expand_range(v)
    return [norm_addr(v)]


def norm_country(value: str) -> str:
    cc = str(value).strip().upper()
    if cc not in ISO_COUNTRIES:
        raise ValueError(f"'{value}' is not an ISO country code (e.g. IN, US, RU)")
    return cc


def norm_domain(value: str) -> str:
    """Host name (optionally `*.example.com`), lower-cased."""
    v = str(value).strip().lower().rstrip(".")
    if not _DOMAIN.match(v):
        raise ValueError(f"'{value}' is not a domain name (e.g. example.com or *.example.com)")
    return v


def norm_sha256(value: str) -> str:
    v = str(value).strip().lower()
    if not _SHA256.match(v):
        raise ValueError(f"'{value}' is not a SHA-256 (64 hex characters)")
    return v


def norm_path(value: str) -> str:
    v = str(value).strip()
    if not v.startswith("/"):
        raise ValueError(f"'{value}': paths must start with /")
    return v


_KIND_ERROR = {"ip": "is not a valid IP address, CIDR range or IP range (e.g. 203.0.113.7, 10.0.0.0/8, 10.0.0.1-10.0.0.50)"}


def _normaliser(kind: str):
    return {"ip": norm_addrs, "country": norm_country, "domain": norm_domain, "sha256": norm_sha256,
            "path": norm_path}.get(kind, lambda s: str(s).strip())


def norm_entries(values: Iterable, kind: str) -> list[dict]:
    """Validate a list entry by entry (v9.1). One dict per input token, in input order:
    {"entry": raw, "values": [canonical…], "error": None | "why", "duplicate": bool}.
    A range contributes several CIDRs under one entry; duplicates (the same canonical value
    seen earlier) are flagged, not errors. Linear in the list size (fine for 10 000+)."""
    fn = _normaliser(kind)
    seen: set[str] = set()
    out: list[dict] = []
    for raw in split_values(values if isinstance(values, str) else list(values or [])):
        try:
            got = fn(raw)
        except ValueError as e:
            why = f"'{raw}' {_KIND_ERROR[kind]}" if kind in _KIND_ERROR else str(e)
            out.append({"entry": raw, "values": [], "error": why, "duplicate": False})
            continue
        vals = [v for v in (got if isinstance(got, list) else [got]) if v]
        new = [v for v in vals if v not in seen]
        seen.update(new)
        out.append({"entry": raw, "values": new, "error": None, "duplicate": bool(vals) and not new})
    return out


def norm_list(values: Iterable, kind: str) -> tuple[list[str], list[str]]:
    """Validate a whole list. Returns (clean unique values in input order, errors — one
    string per bad entry). v9.1: IP lists accept ranges (`10.0.0.1-10.0.0.50` → CIDRs); a
    list over MAX_LIST_ENTRIES is refused with one error."""
    clean, errors = [], []
    entries = norm_entries(values, kind)
    for e in entries:
        if e["error"]:
            errors.append(e["error"])
        else:
            clean.extend(e["values"])
    if len(clean) > MAX_LIST_ENTRIES:
        errors.append(f"the list has {len(clean)} entries — the maximum is {MAX_LIST_ENTRIES}")
    return clean, errors


def overlaps(cidrs: Iterable[str]) -> list[tuple[str, str]]:
    """Entries already covered by a wider entry of the same list: [(narrow, wider), …]
    (`10.1.2.0/24` inside `10.0.0.0/8`). Sorted sweep — O(n log n), fine for 10 000 entries."""
    nets = []
    for c in cidrs:
        try:
            nets.append((ipaddress.ip_network(c, strict=False), c))
        except ValueError:
            continue
    out: list[tuple[str, str]] = []
    for version in (4, 6):
        group = sorted(((n, c) for n, c in nets if n.version == version),
                       key=lambda t: (int(t[0].network_address), t[0].prefixlen))
        stack: list[tuple] = []
        for n, c in group:
            while stack and not n.subnet_of(stack[-1][0]):
                stack.pop()
            if stack and n != stack[-1][0]:
                out.append((c, stack[-1][1]))
            stack.append((n, c))
    return out


def collapse(cidrs: Iterable[str]) -> list[str]:
    """The same address set with covered / adjacent entries merged (for rendering: nginx `geo`
    warns about duplicate networks). Non-address entries are dropped."""
    nets = []
    for c in cidrs:
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            continue
    out = []
    for version in (4, 6):
        out += [norm_addr(str(n)) for n in ipaddress.collapse_addresses([n for n in nets if n.version == version])]
    return out


def _covers(entry: str, ip: str) -> bool:
    """True when the deny-list entry (address or CIDR) covers `ip` (address or CIDR)."""
    try:
        e = ipaddress.ip_network(entry, strict=False)
        t = ipaddress.ip_network(ip, strict=False)
        return e.version == t.version and t.subnet_of(e)
    except ValueError:
        return entry == ip


async def _sites(db, site_id: Optional[int]) -> list[WafSites]:
    stmt = select(WafSites)
    if site_id is not None:
        stmt = stmt.where(WafSites.id == site_id)
    return (await db.execute(stmt)).scalars().all()


async def _acl(db, site_id: int) -> Optional[WafRules]:
    return (await db.execute(select(WafRules).where(
        WafRules.site_id == site_id, WafRules.kind == "ip_acl"))).scalars().first()


async def ip_block_state(db, ip: str) -> dict:
    """Where is this address denied? Blocklist row (exact or covering range) and
    every site whose deny list covers it."""
    try:
        target = norm_addr(ip)
    except ValueError:
        return {"blocked": False, "blocklist": None, "sites": []}
    rows = (await db.execute(select(BlockedIps).where(BlockedIps.active.is_(True)))).scalars().all()
    hit = next((r for r in rows if _covers(r.ip, target)), None)
    deny_sites = []
    for s in await _sites(db, None):
        acl = await _acl(db, s.id)
        if acl and acl.enabled and any(_covers(d, target) for d in (acl.config or {}).get("deny", [])):
            deny_sites.append({"site_id": s.id, "hostname": s.hostname,
                               "entries": [d for d in acl.config["deny"] if _covers(d, target)]})
    return {"blocked": bool(hit or deny_sites),
            "blocklist": ({"ip": hit.ip, "source": hit.source, "reason": hit.reason,
                           "created_by": hit.created_by} if hit else None),
            "sites": deny_sites}


async def block_ip(db, value: str, who: str, reason: Optional[str], site_id: Optional[int] = None,
                   source: str = "manual", deny_on_sites: bool = True, direction: Optional[str] = None,
                   scope: Optional[str] = None, scope_groups: Optional[list] = None,
                   scope_agents: Optional[list] = None, expires_at: Optional[datetime] = None) -> dict:
    """Block an address/range on the blocklist (and, with deny_on_sites, on the
    sites' IP deny lists). v8.8: `direction` (inbound/outbound/both) and `scope`
    (all/groups/agents/none + targets) decide what the endpoint agents enforce;
    left out, a new row gets both/all and an existing active row keeps its own.
    v9.1: `expires_at` (None = until unblocked) — re-blocking an active row with an
    expiry sets it, re-blocking without one leaves the row's own expiry alone.
    Returns the agents' scopes before and after so the caller can push the
    changed lists (`prev_scope` is None when the row was not active)."""
    from response import endpoint_block as eb
    ip = norm_addr(value)
    d_in = None if direction in (None, "") else eb.norm_direction(direction)
    sc_in = None if scope in (None, "") else eb.norm_scope(scope, scope_groups, scope_agents)
    row = (await db.execute(select(BlockedIps).where(BlockedIps.ip == ip))).scalars().first()
    now = datetime.now(timezone.utc)
    prev = None
    if row:
        was_active = bool(row.active)
        if was_active:
            prev = (eb.row_scope(row), list(row.scope_groups or []), list(row.scope_agents or []))
        row.active = True; row.reason = reason or row.reason; row.created_by = who
        row.released_at = None; row.released_by = None
        if not was_active:
            row.blocked_at = now
            row.direction = d_in or "both"
            row.scope, row.scope_groups, row.scope_agents = sc_in or ("all", [], [])
            row.expires_at = expires_at
        else:
            if expires_at is not None:
                row.expires_at = expires_at
            if d_in:
                row.direction = d_in
            if sc_in:
                row.scope, row.scope_groups, row.scope_agents = sc_in
            if not row.blocked_at:
                row.blocked_at = row.created_at or now
    else:
        sc = sc_in or ("all", [], [])
        row = BlockedIps(ip=ip, reason=reason or "blocked from the console", source=source, created_by=who,
                         direction=d_in or "both", scope=sc[0], scope_groups=sc[1], scope_agents=sc[2],
                         blocked_at=now, created_at=now, expires_at=expires_at)
        db.add(row)
    changed = []
    if deny_on_sites:
        for s in await _sites(db, site_id):
            acl = await _acl(db, s.id)
            if not acl:
                acl = WafRules(site_id=s.id, kind="ip_acl", name="IP allow / deny", action="block",
                               enabled=True, config={"allow": [], "deny": []}, position=950)
                db.add(acl)
            cfg = dict(acl.config or {}); deny = list(cfg.get("deny", []))
            if ip not in deny:
                deny.append(ip)
            acl.config = {**cfg, "deny": deny}; acl.enabled = True; acl.action = "block"
            changed.append(s.hostname)
    return {"ip": ip, "sites": changed, "direction": row.direction, "prev_scope": prev,
            "scope": (row.scope, list(row.scope_groups or []), list(row.scope_agents or []))}


async def release_ip(db, value: str, who: str, site_id: Optional[int] = None) -> dict:
    """Unblock everywhere it is denied: the blocklist row (only when releasing on
    every site) and every site's deny list entry for exactly this address/range."""
    ip = norm_addr(value)
    released_blocklist = False
    prev = None
    if site_id is None:
        row = (await db.execute(select(BlockedIps).where(BlockedIps.ip == ip))).scalars().first()
        if row and row.active:
            prev = (row.scope or "all", list(row.scope_groups or []), list(row.scope_agents or []))
            row.active = False; row.released_at = datetime.now(timezone.utc); row.released_by = who
            released_blocklist = True
    changed = []
    for s in await _sites(db, site_id):
        acl = await _acl(db, s.id)
        deny = list((acl.config or {}).get("deny", [])) if acl else []
        keep = []
        for d in deny:
            try:
                same = norm_addr(d) == ip
            except ValueError:
                same = d == value
            if not same:
                keep.append(d)
        if acl and len(keep) != len(deny):
            acl.config = {**acl.config, "deny": keep}
            changed.append(s.hostname)
    return {"ip": ip, "blocklist_released": released_blocklist, "sites": changed, "prev_scope": prev}


async def push_scopes(db, scopes) -> int:
    """After a commit: send the new endpoint lists to every agent in any of these
    (scope, groups, agents) tuples (None entries are ignored). Returns how many
    agents were targeted; the push itself runs in the background."""
    from response import endpoint_block as eb
    scopes = [s for s in scopes if s]
    if not scopes:
        return 0
    agents = await eb.agent_index(db)
    names: set[str] = set()
    for sc, groups, names_ in scopes:
        names |= eb.agents_for_scope(sc, groups, names_, agents)
    eb.schedule_push(names)
    return len(names)


async def expire_sweep() -> int:
    """v9.1: blocklist rows past their expiry are released everywhere (blocklist row and
    the sites' deny lists, like Unblock) and the agents that enforced them get their new
    lists. Called by the response engine loop. Returns how many rows were released."""
    from db.db import get_async_session
    now = datetime.now(timezone.utc)
    async with get_async_session() as db:
        rows = (await db.execute(select(BlockedIps).where(BlockedIps.active.is_(True),
                                                          BlockedIps.expires_at.isnot(None),
                                                          BlockedIps.expires_at <= now))).scalars().all()
        if not rows:
            return 0
        scopes = []
        for r in rows:
            res = await release_ip(db, r.ip, "expiry")
            scopes.append(res["prev_scope"])
        await db.commit()
        await push_scopes(db, scopes)
    return len(rows)
