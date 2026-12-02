"""Allow / block list helpers — pure.

    classify("Alice@Corp.com")      -> ("address", "alice@corp.com")
    classify("@corp.com")           -> ("domain", "corp.com")
    classify("10.0.0.0/8")          -> ("ip", "10.0.0.0/8")
    parse_bulk("a@x.com, y.org\\n1.2.3.4 bad") -> ([("address","a@x.com"),...], ["bad"])
    match(entries, sender, client_ip) -> the winning entry or None

Most specific wins (address > domain > IP); on a tie the block list wins.
Domains match their subdomains too.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Iterable, Optional

_DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z][a-z0-9-]{1,62}$")
_LOCAL = re.compile(r"^[a-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}$")


def classify(value: str) -> Optional[tuple[str, str]]:
    v = (value or "").strip().strip("<>\"' ").lower().rstrip(".")
    if not v:
        return None
    try:
        if "/" in v:
            return "ip", str(ipaddress.ip_network(v, strict=False))
        return "ip", str(ipaddress.ip_address(v))
    except ValueError:
        pass
    if "@" in v and not v.startswith("@"):
        local, _, dom = v.rpartition("@")
        if _LOCAL.match(local) and _DOMAIN.match(dom):
            return "address", f"{local}@{dom}"
        return None
    v = v.lstrip("@")
    if v.startswith("*."):
        v = v[2:]
    if _DOMAIN.match(v):
        return "domain", v
    return None


def parse_bulk(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Split pasted text on commas, semicolons, whitespace and new lines."""
    ok: list[tuple[str, str]] = []
    bad: list[str] = []
    seen = set()
    for tok in re.split(r"[\s,;]+", text or ""):
        if not tok.strip():
            continue
        c = classify(tok)
        if c is None:
            bad.append(tok.strip()[:200])
        elif c not in seen:
            seen.add(c)
            ok.append(c)
    return ok, bad


_RANK = {"address": 3, "domain": 2, "ip": 1}


def _active(e: dict, now: datetime) -> bool:
    exp = e.get("expires_at")
    if not exp:
        return True
    if isinstance(exp, str):
        try:
            exp = datetime.fromisoformat(exp.replace("Z", "+00:00"))
        except ValueError:
            return True
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return exp > now


def match(entries: Iterable[dict], sender: Optional[str], client_ip: Optional[str] = None,
          now: Optional[datetime] = None) -> Optional[dict]:
    """entries: [{"id", "list_type", "kind", "value", "expires_at"}]."""
    now = now or datetime.now(timezone.utc)
    sender = (sender or "").strip().lower()
    dom = sender.rsplit("@", 1)[1] if "@" in sender else ""
    try:
        ip = ipaddress.ip_address((client_ip or "").strip("[]")) if client_ip else None
    except ValueError:
        ip = None
    best = None
    for e in entries:
        if not _active(e, now):
            continue
        k, v = e.get("kind"), (e.get("value") or "").lower()
        hit = False
        if k == "address":
            hit = bool(sender) and sender == v
        elif k == "domain":
            hit = bool(dom) and (dom == v or dom.endswith("." + v))
        elif k == "ip" and ip is not None:
            try:
                hit = ip in ipaddress.ip_network(v, strict=False)
            except ValueError:
                hit = False
        if not hit:
            continue
        cand = (_RANK.get(k, 0), 1 if e.get("list_type") == "block" else 0)
        if best is None or cand > best[0]:
            best = (cand, e)
    if not best:
        return None
    e = best[1]
    return {"id": e.get("id"), "list": e.get("list_type"), "kind": e.get("kind"), "value": e.get("value")}
