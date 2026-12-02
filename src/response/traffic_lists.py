"""v9.28.0 - URL lists and address lists: one list, enforced where each place can.

A list is a name, an action (deny | allow) and its entries, one per line:

  kind url      URL patterns WITHOUT the protocol - "www.example.com", "*.example.com", "example.com/downloads/^".
                Wildcards * and ^ as in an Oracle Cloud Network Firewall policy.
  kind address  either IP (IPv4 / IPv6 addresses and CIDR blocks) or FQDN - never mixed in one list.

Limits and name rules are Oracle's for a firewall policy, so that every list can also live there:
  URL lists      1,000 lists, 1,000 URLs per list, 25,000 URLs in total
  address lists  1,000 addresses per list; 20,000 IP addresses and 2,000 FQDNs in total
  names          2 - 28 characters, start with a letter; letters, digits, spaces, - and _; a - is followed by a
                 letter or digit

WHERE A LIST IS ENFORCED
  RADIS agents (scope all | groups | agents; none = not on agents), through the blocklist every agent already
  enforces in its host firewall (response/endpoint_block.py):
    * an IP address / CIDR block                  -> dropped in the list's direction;
    * an FQDN, or a URL that is a bare host name  -> the agent resolves the name and drops the addresses it gets,
      again every 10 minutes (agent/collectors/ip_block.py). Other sites on the same address are dropped too;
    * a URL with a wildcard in the host or with a path -> NOT on agents: a host firewall sees addresses, not the
      URL inside HTTPS. agent_plan() says so per entry and the console shows it.
    * action allow -> an exemption: its entries are taken out of what the deny lists (and the IP blocklist) would
      drop on the agents in its scope. It does not turn the agents into "everything else is denied".
  Oracle Cloud Network Firewall (cloud_push): the list is created or updated in the firewall policy you choose,
  under the same name. RADIS writes lists only - never security rules, never clones or re-associates a policy.
  Oracle refuses changes to a policy that is associated with a firewall; that answer is passed on as it is.
  export() gives the same lists as the JSON file Oracle's "Import firewall policy components" accepts.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from sqlalchemy import select

from models.response_model import TrafficLists

KINDS = ("url", "address")
ACTIONS = ("deny", "allow")
ADDRESS_TYPES = ("IP", "FQDN")
MAX_URL_LISTS, MAX_URLS_PER_LIST, MAX_URLS_TOTAL = 1000, 1000, 25000
MAX_ADDRESSES_PER_LIST, MAX_IPS_TOTAL, MAX_FQDNS_TOTAL = 1000, 20000, 2000
MAX_ENTRY_LEN = 2048
CLOUD_HISTORY = 20

_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9 _-]{1,27}$")
_LABEL = r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
_FQDN = re.compile(rf"^(?:{_LABEL}\.)+(?:{_LABEL})\.?$")
_URL_CHARS = re.compile(r"^[A-Za-z0-9.\-_~/*^%?=&:+@,;!()'\[\]$#]+$")
_PLAIN_HOST = re.compile(rf"^(?:{_LABEL}\.)+{_LABEL}$")


class ListError(ValueError):
    """What is wrong with a list, in words for the person typing it. `line` is the 1-based entry line."""

    def __init__(self, message: str, line: Optional[int] = None):
        super().__init__(message)
        self.line = line


# ── validation ───────────────────────────────────────────────────────────────
def check_name(name: Any) -> str:
    n = str(name or "").strip()
    if not _NAME.match(n) or re.search(r"-(?![A-Za-z0-9])", n) or n != n.strip():
        raise ListError("The name must be 2 - 28 characters, start with a letter and use only letters, digits, spaces, "
                        "hyphens and underscores; a hyphen must be followed by a letter or digit.")
    return n


def split_lines(text: Any) -> list[str]:
    """One entry per line; blank lines are dropped (their numbering is kept by check_entries)."""
    if isinstance(text, list):
        return [str(x) for x in text]
    return str(text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")


def check_url(raw: str) -> str:
    u = raw.strip()
    if "://" in u or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:(//)?", u) and not re.match(r"^[^/]*:\d", u):
        raise ListError("leave out the protocol (http://, https://): write www.example.com/path")
    if any(ch.isspace() for ch in u):
        raise ListError("a URL has no blanks - one URL per line")
    if len(u) > MAX_ENTRY_LEN:
        raise ListError(f"longer than {MAX_ENTRY_LEN} characters")
    if not _URL_CHARS.match(u):
        bad = sorted({ch for ch in u if not _URL_CHARS.match(ch)})
        raise ListError(f"character{'s' if len(bad) > 1 else ''} not allowed in a URL pattern: {' '.join(bad)}")
    host = u.split("/", 1)[0]
    if not host or host in ("*", "^") or not re.search(r"[A-Za-z0-9]", host):
        raise ListError("a URL starts with a host name, for example www.example.com or *.example.com")
    return u


def check_ip(raw: str) -> str:
    a = raw.strip()
    try:
        if "/" in a:
            net = ipaddress.ip_network(a, strict=False)
            if str(net.network_address) != a.split("/", 1)[0].lower() and net.version == 4:
                raise ListError(f"host bits are set: did you mean {net}?")
            return str(net)
        return str(ipaddress.ip_address(a))
    except ListError:
        raise
    except ValueError:
        raise ListError("not an IPv4 / IPv6 address or CIDR block (examples: 203.0.113.7, 203.0.113.0/24, 2001:db8::/32)") from None


def check_fqdn(raw: str) -> str:
    d = raw.strip().rstrip(".").lower()
    if "*" in d or "^" in d:
        raise ListError("an FQDN has no wildcard: write the full host name (wildcards belong in a URL list)")
    if "/" in d or ":" in d:
        raise ListError("an FQDN is a host name only - no path, port or protocol")
    try:
        ipaddress.ip_address(d)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip or re.fullmatch(r"[0-9.]+", d):
        raise ListError("this is an IP address: it belongs in an IP address list")
    if len(d) > 253 or not _FQDN.match(d):
        raise ListError("not a fully qualified domain name (example: updates.example.com)")
    return d


def check_entries(kind: str, address_type: Optional[str], text: Any) -> list[str]:
    """Validated, de-duplicated entries in the order given. Raises ListError with the line number."""
    if kind not in KINDS:
        raise ListError("kind must be url or address")
    if kind == "address" and address_type not in ADDRESS_TYPES:
        raise ListError("an address list is either IP (addresses and CIDR blocks) or FQDN (host names) - choose one")
    check = check_url if kind == "url" else check_ip if address_type == "IP" else check_fqdn
    out, seen = [], set()
    for i, raw in enumerate(split_lines(text), 1):
        if not raw.strip():
            continue
        try:
            v = check(raw)
        except ListError as e:
            hint = ""
            if kind == "address":
                other = check_fqdn if address_type == "IP" else check_ip
                try:
                    other(raw)
                    hint = (" - a list holds IP addresses OR host names, never both: put it in "
                            + ("an FQDN" if address_type == "IP" else "an IP") + " address list")
                except ListError:
                    pass
            raise ListError(f"Line {i} ({raw.strip()[:80]}): {e}{hint}", line=i) from None
        if v in seen:
            continue
        seen.add(v)
        out.append(v)
    limit = MAX_URLS_PER_LIST if kind == "url" else MAX_ADDRESSES_PER_LIST
    if len(out) > limit:
        raise ListError(f"A list holds at most {limit:,} {'URLs' if kind == 'url' else 'addresses'}; this one has {len(out):,}.")
    if not out:
        raise ListError("The list is empty: enter at least one " + ("URL." if kind == "url" else "address."))
    return out


def check_totals(rows: Iterable, kind: str, address_type: Optional[str], count: int, skip_id: Optional[int] = None) -> None:
    """The policy-wide limits, over every list in RADIS plus the one being saved."""
    rows = [r for r in rows if r.id != skip_id]
    if kind == "url":
        urls = [r for r in rows if r.kind == "url"]
        if len(urls) + 1 > MAX_URL_LISTS:
            raise ListError(f"There are already {MAX_URL_LISTS:,} URL lists - the most a firewall policy holds.")
        total = sum(len(r.entries or []) for r in urls) + count
        if total > MAX_URLS_TOTAL:
            raise ListError(f"All URL lists together may hold {MAX_URLS_TOTAL:,} URLs; with this list there would be {total:,}.")
        return
    same = [r for r in rows if r.kind == "address" and r.address_type == address_type]
    total = sum(len(r.entries or []) for r in same) + count
    cap = MAX_IPS_TOTAL if address_type == "IP" else MAX_FQDNS_TOTAL
    if total > cap:
        raise ListError(f"All {address_type} address lists together may hold {cap:,} entries; with this list there would be {total:,}.")


# ── what an agent can enforce ────────────────────────────────────────────────
def url_host(pattern: str) -> Optional[str]:
    """The host name of a URL pattern when the pattern is exactly one host (no wildcard, no path), else None."""
    host, _, path = pattern.partition("/")
    if path.strip("/^*") or "*" in host or "^" in host:
        return None
    host = host.split(":", 1)[0].rstrip(".").lower()
    return host if _PLAIN_HOST.match(host) else None


def url_parts(pattern: str) -> tuple[str, bool, bool]:
    """(host without port, lower case; has a wildcard in the host; names a path below the host)."""
    host, _, path = pattern.partition("/")
    host = host.split(":", 1)[0].rstrip(".").lower()
    return host, ("*" in host or "^" in host), bool(path.strip("/^*"))


def agent_plan(row) -> list[dict]:
    """Per entry what the agents do: {"entry", "agent": "ip" | "domain" | "pattern" | None, "value", "why", "note"}.

      ip       an address / block, dropped
      domain   a host name the agent resolves and drops
      pattern  (v9.29.0) a wildcard host: the agent drops the matching names this machine looks up (DNS cache)
      None     not on agents - `why` says so
    v9.29.0: a URL with a path. A host firewall cannot see the path inside HTTPS, so with the list's
    `agent_paths` (the default) the agents drop the WHOLE host and `note` says that; without it the entry is left
    to the cloud firewall."""
    whole = getattr(row, "agent_paths", True) is not False
    out = []
    for e in row.entries or []:
        if row.kind == "address":
            out.append({"entry": e, "agent": "ip" if row.address_type == "IP" else "domain", "value": e, "why": None, "note": None})
            continue
        host, wild, path = url_parts(e)
        note = None
        if path:
            if not whole:
                out.append({"entry": e, "agent": None, "value": None, "note": None,
                            "why": "matches a path: a host firewall sees addresses, not the URL inside HTTPS (switch on 'block the whole host on agents' to drop the host)"})
                continue
            note = f"agents drop the whole host {host}, not only this path"
        if wild:
            out.append({"entry": e, "agent": "pattern", "value": host, "why": None,
                        "note": (note + "; " if note else "") + "enforced for the names a machine looks up (needs a readable DNS cache)"})
        elif _PLAIN_HOST.match(host):
            out.append({"entry": e, "agent": "domain", "value": host, "why": None, "note": note})
        else:
            out.append({"entry": e, "agent": None, "value": None, "note": None, "why": "not a full host name an agent can resolve"})
    return out


def plan_counts(row) -> dict:
    plan = agent_plan(row)
    return {"entries": len(plan), "on_agents": sum(1 for p in plan if p["agent"]), "cloud_only": sum(1 for p in plan if not p["agent"]),
            "whole_host": sum(1 for p in plan if p["note"] and "whole host" in p["note"]), "wildcards": sum(1 for p in plan if p["agent"] == "pattern")}


def _applies(row, agent_name: str, group: Optional[str]) -> bool:
    if not row.enabled or row.scope == "none":
        return False
    if row.scope == "all":
        return True
    if row.scope == "groups":
        return bool(group) and group in (row.scope_groups or [])
    return agent_name in (row.scope_agents or [])


def _dir(row) -> str:
    return row.direction if row.direction in ("inbound", "outbound", "both") else "outbound"


def _merge(a: str, b: str) -> str:
    return a if a == b else "both"


def compile_for_agent(rows: Iterable, agent_name: str, group: Optional[str], base_entries: Optional[list[dict]] = None) -> dict:
    """What the lists add to (and take out of) one agent's blocklist.

    Returns {"entries": [{"ip", "direction"}], "domains": [{"domain", "direction"}], "allowed": [...],
    "conflicts": [{"allow", "inside"}]} where entries already include `base_entries` (the IP blocklist rows) minus
    what an allow list exempts. A conflict is an allowed address that lies inside a wider denied block: the agents'
    rules can only drop, so it stays dropped - said, not hidden."""
    rows = [r for r in rows if _applies(r, agent_name, group)]
    ips: dict[str, str] = {e["ip"]: e["direction"] for e in (base_entries or [])}
    doms: dict[str, str] = {}
    pats: dict[str, str] = {}
    for r in rows:
        if r.action != "deny":
            continue
        for p in agent_plan(r):
            if p["agent"] == "ip":
                ips[p["value"]] = _merge(ips[p["value"]], _dir(r)) if p["value"] in ips else _dir(r)
            elif p["agent"] == "domain":
                doms[p["value"]] = _merge(doms[p["value"]], _dir(r)) if p["value"] in doms else _dir(r)
            elif p["agent"] == "pattern":
                pats[p["value"]] = _merge(pats[p["value"]], _dir(r)) if p["value"] in pats else _dir(r)
    allowed_nets, allowed_doms, conflicts = [], set(), []
    for r in rows:
        if r.action != "allow":
            continue
        for p in agent_plan(r):
            if p["agent"] == "ip":
                allowed_nets.append(ipaddress.ip_network(p["value"], strict=False))
            elif p["agent"] in ("domain", "pattern"):
                allowed_doms.add(p["value"])
    if allowed_nets:
        keep = {}
        for ip, d in ips.items():
            try:
                net = ipaddress.ip_network(ip, strict=False)
            except ValueError:
                keep[ip] = d
                continue
            if any(a.version == net.version and net.subnet_of(a) for a in allowed_nets):
                continue                                   # exempted
            for a in allowed_nets:
                if a.version == net.version and a.subnet_of(net) and a != net:
                    conflicts.append({"allow": str(a), "inside": ip})
            keep[ip] = d
        ips = keep
    for d in allowed_doms:
        doms.pop(d, None)
        pats.pop(d, None)
    return {"entries": sorted(({"ip": k, "direction": v} for k, v in ips.items()), key=lambda e: e["ip"]),
            "domains": sorted(({"domain": k, "direction": v} for k, v in doms.items()), key=lambda e: e["domain"]),
            "patterns": sorted(({"pattern": k, "direction": v} for k, v in pats.items()), key=lambda e: e["pattern"]),
            "allowed": sorted([str(a) for a in allowed_nets] + sorted(allowed_doms)), "conflicts": conflicts}


async def live_rows(db) -> list:
    return (await db.execute(select(TrafficLists).where(TrafficLists.enabled.is_(True)).order_by(TrafficLists.id))).scalars().all()


async def all_rows(db) -> list:
    return (await db.execute(select(TrafficLists).order_by(TrafficLists.name))).scalars().all()


# ── API shape ────────────────────────────────────────────────────────────────
def scope_label(row) -> str:
    if row.scope == "none":
        return "Not on agents (cloud only)"
    if row.scope == "all":
        return "All agents"
    if row.scope == "groups":
        g = row.scope_groups or []
        return "Groups: " + ", ".join(g) if g else "No group chosen"
    a = row.scope_agents or []
    return (f"{len(a)} agents" if len(a) > 3 else "Agents: " + ", ".join(a)) if a else "No agent chosen"


def to_json(row, full: bool = False) -> dict:
    out = {"id": row.id, "name": row.name, "kind": row.kind, "address_type": row.address_type, "action": row.action,
           "description": row.description, "enabled": bool(row.enabled), "direction": _dir(row), "scope": row.scope,
           "scope_groups": list(row.scope_groups or []), "scope_agents": list(row.scope_agents or []), "scope_label": scope_label(row),
           "count": len(row.entries or []), **{k: v for k, v in plan_counts(row).items() if k != "entries"},
           "agent_paths": getattr(row, "agent_paths", True) is not False,
           "cloud": list(row.cloud or [])[-CLOUD_HISTORY:],
           "created_by": row.created_by, "updated_by": row.updated_by,
           "created_at": row.created_at.isoformat() if row.created_at else None,
           "updated_at": row.updated_at.isoformat() if row.updated_at else None}
    if full:
        out["entries"] = list(row.entries or [])
        plan = agent_plan(row)
        out["plan"] = [p for p in plan if not p["agent"]]                   # what agents cannot enforce
        out["notes"] = [{"entry": p["entry"], "note": p["note"]} for p in plan if p["agent"] and p["note"]]
    return out


def limits(rows: Iterable) -> dict:
    rows = list(rows)
    urls = [r for r in rows if r.kind == "url"]
    ip = [r for r in rows if r.kind == "address" and r.address_type == "IP"]
    fq = [r for r in rows if r.kind == "address" and r.address_type == "FQDN"]
    return {"url_lists": {"used": len(urls), "max": MAX_URL_LISTS}, "urls": {"used": sum(len(r.entries or []) for r in urls), "max": MAX_URLS_TOTAL},
            "per_url_list": MAX_URLS_PER_LIST, "per_address_list": MAX_ADDRESSES_PER_LIST,
            "ip_addresses": {"used": sum(len(r.entries or []) for r in ip), "max": MAX_IPS_TOTAL},
            "fqdns": {"used": sum(len(r.entries or []) for r in fq), "max": MAX_FQDNS_TOTAL}}


# ── Oracle Cloud Network Firewall ────────────────────────────────────────────
def oci_body(row) -> dict:
    """The component as Oracle's API and its import file take it."""
    if row.kind == "url":
        return {"name": row.name, "urls": [{"type": "SIMPLE", "pattern": e} for e in row.entries or []]}
    return {"name": row.name, "type": row.address_type, "addresses": list(row.entries or [])}


def export(rows: Iterable, kind: str, address_type: Optional[str] = None) -> list[dict]:
    """The JSON file for Oracle's "Import firewall policy components": one file per component type."""
    rows = [r for r in rows if r.kind == kind and (kind == "url" or address_type in (None, r.address_type))]
    return [oci_body(r) for r in sorted(rows, key=lambda r: r.name)]


def _path(row, policy_id: str, name: Optional[str] = None) -> str:
    from urllib.parse import quote
    base = f"/networkFirewallPolicies/{quote(policy_id, safe='')}/" + ("urlLists" if row.kind == "url" else "addressLists")
    return base + (f"/{quote(name, safe='')}" if name else "")


async def cloud_push(client, row, policy_id: str) -> dict:
    """Creates the list in the policy, or replaces its entries when a list of that name is there.
    Returns {"ok", "action": "created" | "updated" | None, "error", "status", "entries"}; Oracle's own
    message is passed on unchanged. Nothing else in the policy is read or written."""
    from cloudmon.base import CloudError
    body = oci_body(row)
    desc = (row.description or "").strip()[:1000]
    kind = "URL list" if row.kind == "url" else "address list"
    out = {"ok": False, "action": None, "error": None, "status": None, "entries": len(row.entries or [])}
    try:
        exists = True
        try:
            await client.call("network_firewall", "GET", _path(row, policy_id, row.name), op=f"get {kind} {row.name}")
        except CloudError as e:
            if e.status != 404:
                raise
            exists = False
        if exists:
            upd = {k: v for k, v in body.items() if k in ("urls", "addresses")}
            if desc:
                upd["description"] = desc
            await client.call("network_firewall", "PUT", _path(row, policy_id, row.name), body=upd, op=f"update {kind} {row.name}")
            out.update(ok=True, action="updated")
        else:
            if desc:
                body["description"] = desc
            await client.call("network_firewall", "POST", _path(row, policy_id), body=body, op=f"create {kind} {row.name}")
            out.update(ok=True, action="created")
    except CloudError as e:
        msg = str(e)
        if e.status == 409 or "IncorrectState" in msg or "associated" in msg.lower() or "in use" in msg.lower():
            msg += (" - Oracle does not let a policy be changed while a firewall uses it. Push to a policy that no firewall uses "
                    "(clone the one in use in the Oracle console), then associate the firewall with it.")
        out.update(error=msg[:900], status=e.status)
    return out


def rule_name(row) -> str:
    """The security rule RADIS keeps for a list: "radis-" + the list's name, in Oracle's rule-name alphabet."""
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", row.name.strip()).strip("-")
    return ("radis-" + slug)[:63].rstrip("-")


def rule_body(row) -> dict:
    """The rule that makes the list take effect: DROP (deny) or ALLOW (allow) for traffic that matches the list.
    A URL list matches the URL; an address list matches the destination (outbound), the source (inbound), or -
    direction both - is written as the destination: one rule has one meaning, the inbound half needs a second
    rule and is reported by cloud_push as not written."""
    cond = {"sourceAddress": [], "destinationAddress": [], "application": [], "service": [], "url": []}
    if row.kind == "url":
        cond["url"] = [row.name]
    elif _dir(row) == "inbound":
        cond["sourceAddress"] = [row.name]
    else:
        cond["destinationAddress"] = [row.name]
    return {"condition": cond, "action": "DROP" if row.action == "deny" else "ALLOW",
            "description": f"RADIS traffic list '{row.name}' ({'denied' if row.action == 'deny' else 'allowed'})"}


async def cloud_rule(client, row, policy_id: str) -> dict:
    """Creates or updates the security rule for a list that is already in the policy. A new rule is placed
    FIRST (before the policy's current first rule), so that an earlier allow rule cannot let the traffic through.
    Returns {"ok", "action": "created" | "updated" | None, "name", "error", "status", "note"}."""
    from urllib.parse import quote
    from cloudmon.base import CloudError
    name = rule_name(row)
    base = f"/networkFirewallPolicies/{quote(policy_id, safe='')}/securityRules"
    out = {"ok": False, "action": None, "name": name, "error": None, "status": None,
           "note": ("direction 'both': the rule matches the list as destination; add a second rule with the list as source in Oracle for the inbound half"
                    if row.kind == "address" and _dir(row) == "both" else None)}
    try:
        exists = True
        try:
            await client.call("network_firewall", "GET", f"{base}/{quote(name, safe='')}", op=f"get security rule {name}")
        except CloudError as e:
            if e.status != 404:
                raise
            exists = False
        body = rule_body(row)
        if exists:
            await client.call("network_firewall", "PUT", f"{base}/{quote(name, safe='')}", body=body, op=f"update security rule {name}")
            out.update(ok=True, action="updated")
        else:
            rules = await client.list_all("network_firewall", base, {"limit": 100}, "list security rules")
            first = sorted((r for r in rules if r.get("name")), key=lambda r: (r.get("priorityOrder") is None, r.get("priorityOrder") or 0))
            if first:
                body["position"] = {"beforeRule": first[0]["name"]}
            await client.call("network_firewall", "POST", base, body={"name": name, **body}, op=f"create security rule {name}")
            out.update(ok=True, action="created")
    except CloudError as e:
        out.update(error=str(e)[:900], status=e.status)
    return out


async def cloud_policies(client, compartment_id: str) -> list[dict]:
    """[{id, name, state, in_use_by: [firewall names]}] of one compartment - read only."""
    pols = await client.list_all("network_firewall", "/networkFirewallPolicies", {"compartmentId": compartment_id, "limit": 100}, "list firewall policies")
    fws = await client.list_all("network_firewall", "/networkFirewalls", {"compartmentId": compartment_id, "limit": 100}, "list firewalls")
    used: dict[str, list[str]] = {}
    for f in fws:
        if f.get("networkFirewallPolicyId") and (f.get("lifecycleState") or "").upper() not in ("DELETED", "DELETING"):
            used.setdefault(f["networkFirewallPolicyId"], []).append(f.get("displayName") or f.get("id") or "")
    return [{"id": p.get("id"), "name": p.get("displayName") or p.get("id"), "state": p.get("lifecycleState"),
             "in_use_by": used.get(p.get("id"), [])} for p in pols if (p.get("lifecycleState") or "").upper() not in ("DELETED", "DELETING")]


def remember_push(row, entry: dict) -> None:
    hist = [h for h in (row.cloud or []) if not (h.get("account_id") == entry.get("account_id") and h.get("policy_id") == entry.get("policy_id"))]
    hist.append(entry)
    row.cloud = hist[-CLOUD_HISTORY:]


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def dumps(obj) -> str:
    return json.dumps(obj, indent=2)
