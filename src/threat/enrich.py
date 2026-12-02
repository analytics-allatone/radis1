"""Enrichment (v9.1): every new event's remote IP / domain / URL and every process
or file hash is checked against the local threat database; unknown public
observables go to a bounded lookup queue that the engine drains within the GTI /
Safe Browsing quota.

  enrich_batch(agent, events)        ingest hook (mqtt_consumer flush) — agent events
  enrich_rows(event_type, rows)      engine poll — WAF / firewall / email rows read from the DB
  observables(event_type, event)     [(type, value, field)] worth checking
  QUEUE                              the lookup queue (dedup, bounded)

A match records a threat_hits row (one per indicator × agent × event type per
HIT_DEDUP_MINUTES), raises THREAT-INTEL-MATCH (or THREAT-INTEL-BLOCK when the
auto-block policy acted) and applies the policy.
"""
from __future__ import annotations

import ipaddress
import time
from collections import OrderedDict, deque
from datetime import datetime, timezone
from typing import Iterable, Optional

from threat import feeds as F
from threat import store, autoblock

HIT_DEDUP_MINUTES = 10
QUEUE_MAX = 2000
EVENT_TYPES = ("network", "process", "file", "auth", "waf", "firewall", "email", "dns")
STATS = {"events": 0, "matched": 0, "queued": 0, "lookups": 0, "blocked": 0, "errors": 0, "last_match": None}


def _now():
    return datetime.now(timezone.utc)


# Not `ipaddress.is_private`: that also covers the documentation ranges (192.0.2/24,
# 198.51.100/24, 203.0.113/24) that tests and runbooks use for "an attacker".
_NON_ROUTABLE = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]


def is_public_ip(v: Optional[str]) -> Optional[str]:
    """The address when it is routable on the internet, else None."""
    ip = F.norm_ip(v or "")
    if not ip:
        return None
    a = ipaddress.ip_address(ip)
    if any(a in n for n in _NON_ROUTABLE if n.version == a.version):
        return None
    return ip


# ── what to check in one event ───────────────────────────────────────────
def observables(event_type: str, ev: dict) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(t: str, v: Optional[str], field: str):
        if v and (t, v) not in seen:
            seen.add((t, v))
            out.append((t, v, field))

    cat = event_type
    if cat in ("network", "dns"):
        add("ip", is_public_ip(ev.get("network_dst_ip")), "network_dst_ip")
        if str(ev.get("network_direction") or "").lower() in ("inbound", "in", "incoming"):
            add("ip", is_public_ip(ev.get("network_src_ip")), "network_src_ip")
        q = F.norm_domain(str(ev.get("network_dns_query") or ""))
        add("domain", q, "network_dns_query")
        for r in ev.get("network_dns_response") or []:
            if isinstance(r, str):
                add("ip", is_public_ip(r), "network_dns_response")
    elif cat == "process":
        t, h = F.norm_hash(str(ev.get("process_sha256") or ""))
        add(t or "sha256", h, "process_sha256")
    elif cat == "file":
        t, h = F.norm_hash(str(ev.get("file_sha256") or ""))
        add(t or "sha256", h, "file_sha256")
        t, h = F.norm_hash(str(ev.get("file_md5") or ""))
        add(t or "md5", h, "file_md5")
    elif cat in ("authentication", "auth"):
        add("ip", is_public_ip(ev.get("auth_source_ip")), "auth_source_ip")
    elif cat == "waf":
        add("ip", is_public_ip(ev.get("src_ip")), "src_ip")
    elif cat == "firewall":
        add("ip", is_public_ip(ev.get("src_ip")), "src_ip")
        add("ip", is_public_ip(ev.get("dst_ip")), "dst_ip")
    elif cat == "email":
        add("ip", is_public_ip(ev.get("client_ip")), "client_ip")
        add("domain", F.norm_domain(str(ev.get("sender_domain") or "")), "sender_domain")
        for u in (ev.get("urls") or [])[:20]:
            url = u.get("url") if isinstance(u, dict) else u
            nu = F.norm_url(str(url or ""))
            add("url", nu, "urls")
            if nu:
                add("domain", F.norm_domain(F.host_of_url(nu) or ""), "urls")
        for a in (ev.get("attachments") or [])[:20]:
            if isinstance(a, dict):
                t, h = F.norm_hash(str(a.get("sha256") or a.get("hash") or ""))
                add(t or "sha256", h, "attachments")
    return out


# ── the lookup queue ─────────────────────────────────────────────────────
class LookupQueue:
    """Bounded FIFO of (type, value) with de-duplication and a short memory of what was
    already queued, so a chatty host does not re-queue the same unknown every second."""

    def __init__(self, maxlen: int = QUEUE_MAX):
        self._q: deque = deque()
        self._in: set = set()
        self._recent: OrderedDict = OrderedDict()
        self.maxlen = maxlen
        self.dropped = 0
        self.context: dict[tuple, dict] = {}

    def __len__(self):
        return len(self._q)

    def push(self, type_: str, value: str, context: Optional[dict] = None) -> bool:
        key = (type_, value)
        now = time.monotonic()
        last = self._recent.get(key)
        if key in self._in or (last is not None and now - last < 3600):
            return False
        if len(self._q) >= self.maxlen:
            self.dropped += 1
            return False
        self._q.append(key)
        self._in.add(key)
        self._recent[key] = now
        if context:
            self.context[key] = context
        while len(self._recent) > 20000:
            self._recent.popitem(last=False)
        return True

    def pop(self) -> Optional[tuple[str, str]]:
        if not self._q:
            return None
        key = self._q.popleft()
        self._in.discard(key)
        return key

    def take_context(self, key) -> dict:
        return self.context.pop(key, {})

    def snapshot(self) -> dict:
        return {"pending": len(self._q), "dropped": self.dropped, "max": self.maxlen}


QUEUE = LookupQueue()
_HIT_SEEN: dict[tuple, float] = {}


def _dedup(key: tuple) -> bool:
    now = time.monotonic()
    last = _HIT_SEEN.get(key)
    if last is not None and now - last < HIT_DEDUP_MINUTES * 60:
        return False
    _HIT_SEEN[key] = now
    if len(_HIT_SEEN) > 50000:
        for k in list(_HIT_SEEN)[:10000]:
            _HIT_SEEN.pop(k, None)
    return True


def reset_dedup():
    _HIT_SEEN.clear()


async def _alert(db, rule_id: str, agent: str, entity: str, detail: str, count: int = 1):
    """THREAT-INTEL-MATCH / THREAT-INTEL-BLOCK through the detections engine (de-duplicated
    per rule + agent + entity within the rule's window; delivered by detections/notify)."""
    from detections.engine import load_rules, raise_alert
    rules = await load_rules(db)
    r = rules.get(rule_id)
    if not r or not r.get("enabled"):
        return False
    return await raise_alert(db, rule_id, r, agent, entity, detail, count=count, category="threat", phase="Command and Control")


async def handle_match(db, policy, event_type: str, ev: dict, t: str, v: str, field: str, info: dict,
                       agent: Optional[str], site: Optional[str], event_ref: Optional[str] = None) -> dict:
    """One indicator matched one event: hit row, alert, auto-block. Returns the hit summary."""
    STATS["matched"] += 1
    STATS["last_match"] = _now().isoformat()
    who = agent or site or "server"
    key = (t, v, who, event_type)
    if not _dedup(key):
        return {"deduped": True}
    res = await autoblock.apply(db, policy, t, v, info) if policy is not None else {"blocked": [], "dry_run": True, "skipped": "no policy", "scopes": [], "reason": autoblock.reason_text(info)}
    if res["blocked"]:
        action, detail = "blocked", f"blocked on {', '.join(res['blocked'])} — {res['reason']}"
        STATS["blocked"] += 1
    elif res.get("would_block"):
        action, detail = "dry_run", f"dry run: would block on {', '.join(res['would_block'])} — {res['reason']}"
    else:
        action, detail = "seen", f"{res['reason']}" + (f" — not blocked: {res['skipped']}" if res.get("skipped") else "")
    entity = f"{field}={v}" if field else v
    await autoblock.record_hit(db, indicator_type=t, indicator_value=info.get("matched") or v, source=info.get("source"),
                               verdict=info.get("verdict"), score=info.get("score"), event_type=event_type, event_ref=event_ref,
                               agent_name=agent, site=site, entity=entity, action=action, action_detail=detail, event=ev)
    if policy is None or policy.raise_alerts:
        rule = "THREAT-INTEL-BLOCK" if action == "blocked" else "THREAT-INTEL-MATCH"
        what = {"network": "connected to", "dns": "resolved", "process": "ran a program with hash", "file": "wrote a file with hash",
                "auth": "login attempt from", "waf": "request from", "firewall": "firewall traffic with", "email": "mail involving"}.get(event_type, "saw")
        await _alert(db, rule, who, v, f"{who} {what} {v} ({field}) — {detail}")
    return {"action": action, "scopes": res.get("scopes") or [], "detail": detail}


async def _apply_scopes(db, scopes: list):
    if not scopes:
        return
    from waf_engine import containment
    try:
        await containment.push_scopes(db, scopes)
    except Exception as e:                                        # noqa: BLE001
        print(f"[threat] endpoint push skipped: {e}")


async def enrich_events(db, event_type: str, events: Iterable[dict], agent: Optional[str] = None,
                        site_of=None, ref_of=None, queue: bool = True) -> dict:
    """Check a list of events of one type. Returns {"checked", "matched", "queued", "scopes"}."""
    idx = await store.index(db)
    policy = await autoblock.get_policy(db)
    out = {"checked": 0, "matched": 0, "queued": 0, "scopes": []}
    for ev in events:
        STATS["events"] += 1
        for t, v, field in observables(event_type, ev):
            out["checked"] += 1
            if idx.allow.covers(t, v):
                continue
            hit = idx.match(t, v)
            if hit:
                r = await handle_match(db, policy, event_type, ev, t, v, field, hit, agent or ev.get("agent_name"),
                                       site_of(ev) if site_of else None, ref_of(ev) if ref_of else None)
                if not r.get("deduped"):
                    out["matched"] += 1
                    out["scopes"] += r.get("scopes") or []
            elif queue and t in ("ip", "domain", "url", "sha256", "md5"):
                ctx = {"event_type": event_type, "agent": agent or ev.get("agent_name"), "field": field,
                       "site": site_of(ev) if site_of else None, "event": autoblock.trim_event(ev)}
                if QUEUE.push(t, v, ctx):
                    out["queued"] += 1
                    STATS["queued"] += 1
    return out


async def enrich_batch(agent: str, events: list[dict]) -> int:
    """Ingest hook for one agent batch (mqtt_consumer). Never raises."""
    from db.db import get_async_session
    try:
        by_type: dict[str, list[dict]] = {}
        for ev in events:
            cat = ev.get("category")
            et = {"network": "network", "process": "process", "file": "file", "authentication": "auth"}.get(cat)
            if et:
                by_type.setdefault(et, []).append(ev)
        if not by_type:
            return 0
        scopes: list = []
        n = 0
        async with get_async_session() as db:
            for et, evs in by_type.items():
                r = await enrich_events(db, et, evs, agent=agent)
                n += r["matched"]
                scopes += r["scopes"]
            await db.commit()
            await _apply_scopes(db, scopes)
        return n
    except Exception as e:                                        # noqa: BLE001
        STATS["errors"] += 1
        print(f"[threat] enrichment skipped for {agent}: {e}")
        return 0


# ── draining the queue (engine) ──────────────────────────────────────────
async def lookup_one(db, sources: dict, t: str, v: str, wait: bool = False) -> dict:
    """Ask GTI (ip/domain/url/sha256/md5) and/or Safe Browsing (url/domain), cache, return the
    merged view {verdict, score, source, categories, malware_family, errors}."""
    from threat.engine import gti_client, gsb_client
    views, errors = [], []
    cached = {}
    for sid in ("gti", "gsb"):
        c = await store.cache_get(db, sid, t, v)
        if c and not c.error:
            cached[sid] = c
            views.append(store._row_view(c))
    g = sources.get("gti")
    if g and g.enabled and "gti" not in cached and t in ("ip", "domain", "url", "sha256", "md5"):
        cl = await gti_client(g)
        if cl:
            try:
                res = await cl.lookup(t, v, wait=wait)
                STATS["lookups"] += 1
                await store.cache_put(db, "gti", t, v, res)
                views.append({**res, "source": "gti"})
            except Exception as e:                                # noqa: BLE001
                err = str(e)
                errors.append(f"gti: {err}")
                if not getattr(e, "quota", False):
                    await store.cache_put(db, "gti", t, v, {"verdict": "unknown", "error": err})
                else:
                    QUEUE.push(t, v)                               # try again after the backoff
    s = sources.get("gsb")
    if s and s.enabled and "gsb" not in cached and t in ("url", "domain"):
        cl = await gsb_client(s)
        if cl:
            from threat.safe_browsing import as_url
            u = as_url(t, v)
            try:
                found = await cl.find([u])
                STATS["lookups"] += 1
                hit = found.get(u) or found.get(u.rstrip("/")) or next((x for k, x in found.items() if k.rstrip("/") == u.rstrip("/")), None)
                res = hit or {"verdict": "clean", "score": 0, "categories": [], "raw": {}}
                await store.cache_put(db, "gsb", t, v, res)
                views.append({**res, "source": "gsb", "malware_family": None})
            except Exception as e:                                # noqa: BLE001
                err = str(e)
                errors.append(f"gsb: {err}")
                if not getattr(e, "quota", False):
                    await store.cache_put(db, "gsb", t, v, {"verdict": "unknown", "error": err})
    m = store.merge([{"source": x.get("source"), "verdict": x.get("verdict") or "unknown", "score": int(x.get("score") or 0),
                      "categories": list(x.get("categories") or []), "malware_family": x.get("malware_family"), "error": x.get("error")}
                     for x in views])
    m["errors"] = errors
    return m


async def drain(db, sources: dict, budget: int = 20) -> dict:
    """Look up to `budget` queued observables; a bad answer becomes a hit (+ alert / auto-block)."""
    done, bad, scopes = 0, 0, []
    policy = await autoblock.get_policy(db)
    for _ in range(budget):
        key = QUEUE.pop()
        if not key:
            break
        t, v = key
        ctx = QUEUE.take_context(key)
        try:
            m = await lookup_one(db, sources, t, v)
        except Exception as e:                                    # noqa: BLE001
            STATS["errors"] += 1
            print(f"[threat] lookup {t} {v} failed: {e}")
            continue
        done += 1
        if m["verdict"] in ("malicious", "suspicious"):
            bad += 1
            info = {**m, "matched": v}
            r = await handle_match(db, policy, ctx.get("event_type") or "lookup", ctx.get("event") or {}, t, v,
                                   ctx.get("field") or "lookup", info, ctx.get("agent"), ctx.get("site"))
            scopes += r.get("scopes") or []
        if any("quota" in e for e in m.get("errors", [])):
            break
    store.index_invalidate()
    return {"looked_up": done, "bad": bad, "scopes": scopes, "pending": len(QUEUE)}
