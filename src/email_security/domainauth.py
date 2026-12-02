"""v9.25.0 - E-mail authentication of a sending domain: SPF, DKIM and DMARC read from public DNS, judged, and
turned into the next steps to take.

Everything here reads public DNS only. `check_domain(domain, selectors, dns)` returns one JSON-able dict:

    {domain, checked_at, mx, spf, dkim, dmarc, score, grade, stage, protected, issues, steps}

`dns` is anything with `async txt(name) -> (list[str], state)` and `async mx(name) -> list[str]`, where state is
"ok" | "none" (no TXT there) | "nxdomain" (no such name) | "error: ..." (the lookup itself failed, so nothing can be
concluded).
The real one is `Dns()`; tests pass a dictionary-backed fake.
"""
from __future__ import annotations

import base64
import re
from datetime import datetime, timezone
from typing import Optional

SPF_LIMIT = 10                      # RFC 7208 4.6.4: more DNS-querying terms than this is a permanent error
MAX_FETCH = 40                      # hard stop on SPF records fetched for one domain (loops, hostile records)
COMMON_SELECTORS = ["default", "selector1", "selector2", "google", "k1", "k2", "k3", "s1", "s2", "dkim", "mail",
                    "smtp", "mandrill", "mxvault", "zoho", "zmail", "pm", "krs", "mailjet", "smtpapi", "sig1",
                    "key1", "fm1", "fm2", "fm3", "protonmail", "protonmail2", "protonmail3", "cm", "mte1", "scph0123"]
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_SELECTOR = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$")
# second-level public suffixes common enough to matter when finding the organisational domain
_TWO_LEVEL = {"co.in", "net.in", "org.in", "gov.in", "ac.in", "nic.in", "res.in", "firm.in", "gen.in", "ind.in",
              "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.za", "com.sg",
              "com.my", "com.br", "com.mx", "co.jp", "com.cn", "com.hk", "co.id", "com.tr", "com.sa", "co.ke"}


def clean_domain(value: str) -> Optional[str]:
    """A bare lower-case domain from what a person typed ("https://Example.com/", "user@example.com"), or None."""
    d = (value or "").strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].split("@")[-1].strip(".")
    return d if _DOMAIN.match(d) else None


def clean_selectors(values) -> list[str]:
    out = []
    for v in values or []:
        s = str(v).strip().lower()
        s = s.split("._domainkey")[0]
        if _SELECTOR.match(s) and s not in out:
            out.append(s)
    return out[:20]


def org_domain(domain: str) -> str:
    """The organisational domain (where DMARC falls back to): the registrable part of `domain`."""
    parts = domain.split(".")
    if len(parts) <= 2:
        return domain
    return ".".join(parts[-3:]) if ".".join(parts[-2:]) in _TWO_LEVEL else ".".join(parts[-2:])


# ─────────────────────────────── DNS ─────────────────────────────────────────
class Dns:
    """Public DNS through dnspython. Never raises: a failed lookup is reported as a state."""

    def __init__(self, lifetime: float = 6.0):
        import dns.asyncresolver
        self._r = dns.asyncresolver.Resolver()
        self._r.lifetime = lifetime

    async def txt(self, name: str):
        import dns.exception
        import dns.resolver
        try:
            ans = await self._r.resolve(name, "TXT")
        except dns.resolver.NXDOMAIN:
            return [], "nxdomain"
        except dns.resolver.NoAnswer:
            return [], "none"
        except dns.exception.DNSException as e:
            return [], f"error: {type(e).__name__}"
        return ["".join(p.decode(errors="replace") for p in r.strings) for r in ans], "ok"

    async def mx(self, name: str):
        import dns.exception
        try:
            ans = await self._r.resolve(name, "MX")
        except dns.exception.DNSException:
            return []
        return [str(r.exchange).rstrip(".").lower() for r in sorted(ans, key=lambda r: r.preference) if str(r.exchange) != "."]

    async def ptr(self, ip: str) -> Optional[str]:
        import dns.exception
        import dns.reversename
        try:
            ans = await self._r.resolve(dns.reversename.from_address(ip), "PTR")
            return str(ans[0].target).rstrip(".").lower()
        except (dns.exception.DNSException, ValueError):
            return None


def _issue(level: str, area: str, title: str, detail: str) -> dict:
    return {"level": level, "area": area, "title": title, "detail": detail}


# ─────────────────────────────── SPF ─────────────────────────────────────────
def _spf_records(txts) -> list[str]:
    return [t.strip() for t in txts if t.strip().lower() == "v=spf1" or t.strip().lower().startswith("v=spf1 ")]


def parse_spf(record: str) -> list[dict]:
    """The terms of an SPF record: {q, mech, value, lookup}. Modifiers (redirect=, exp=) have q ''."""
    out = []
    for raw in record.split()[1:]:
        t = raw.strip()
        if not t:
            continue
        if "=" in t and not re.match(r"^[+\-~?]?(ip4|ip6|a|mx|include|exists|ptr|all)\b", t, re.I):
            k, v = t.split("=", 1)
            out.append({"q": "", "mech": k.lower(), "value": v, "lookup": k.lower() == "redirect", "raw": t})
            continue
        q = t[0] if t[0] in "+-~?" else "+"
        body = t[1:] if t[0] in "+-~?" else t
        m = re.match(r"^([a-z0-9]+)(?:[:/](.*))?$", body, re.I)
        mech = (m.group(1) if m else body).lower()
        value = (m.group(2) or "") if m else ""
        out.append({"q": q, "mech": mech, "value": value, "lookup": mech in ("include", "a", "mx", "exists", "ptr"), "raw": t})
    return out


async def _spf_tree(dns, domain: str, seen: set, budget: list) -> dict:
    """One domain's SPF record with the records it pulls in (include / redirect), counting DNS-querying terms."""
    node = {"domain": domain, "record": None, "terms": [], "lookups": 0, "children": [], "ips": [], "error": None}
    if domain in seen:
        node["error"] = "loop: this domain is already included above"
        return node
    if budget[0] <= 0:
        node["error"] = "stopped: too many records to follow"
        return node
    seen = seen | {domain}
    budget[0] -= 1
    txts, state = await dns.txt(domain)
    recs = _spf_records(txts)
    if state.startswith("error"):
        node["error"] = f"DNS lookup failed ({state[7:]})"
        return node
    if not recs:
        node["error"] = "no SPF record"
        return node
    if len(recs) > 1:
        node["error"] = f"{len(recs)} SPF records (only one is allowed)"
    node["record"] = recs[0]
    node["terms"] = parse_spf(recs[0])
    for t in node["terms"]:
        if t["lookup"]:
            node["lookups"] += 1
        if t["mech"] in ("ip4", "ip6") and t["value"]:
            node["ips"].append(f"{t['mech']}:{t['value']}")
        if t["mech"] in ("include", "redirect") and t["value"] and "%" not in t["value"]:
            child = await _spf_tree(dns, t["value"].lower().rstrip("."), seen, budget)
            node["children"].append(child)
            node["lookups"] += child["lookups"]
            node["ips"] += child["ips"]
    return node


def _flatten(tree: dict, all_term: str) -> Optional[str]:
    """An SPF record that lists the addresses of every include directly, when that removes all lookups.
    Returned only if the record uses nothing but include / ip4 / ip6 (a, mx, exists and macros cannot be
    flattened safely) and fits one 450-character record."""
    def only_static(n):
        for t in n["terms"]:
            if t["mech"] in ("a", "mx", "exists", "ptr") or "%" in t["value"] or t["mech"] == "redirect":
                return False
        return not n["error"] and all(only_static(c) for c in n["children"])
    if not only_static(tree):
        return None
    ips = list(dict.fromkeys(tree["ips"]))
    rec = "v=spf1 " + " ".join(ips + [all_term])
    return rec if ips and len(rec) <= 450 else None


async def check_spf(dns, domain: str) -> dict:
    txts, state = await dns.txt(domain)
    out = {"status": "missing", "record": None, "records": [], "all": None, "lookups": 0, "limit": SPF_LIMIT,
           "tree": None, "flattened": None, "issues": [], "lookup_failed": state.startswith("error")}
    if out["lookup_failed"]:
        out["status"] = "unknown"
        out["issues"].append(_issue("warn", "spf", "SPF could not be read", f"The DNS lookup for {domain} failed ({state[7:]}). Check again in a few minutes."))
        return out
    recs = _spf_records(txts)
    out["records"] = recs
    if not recs:
        out["issues"].append(_issue("critical", "spf", "No SPF record",
                                    f"{domain} does not say which servers may send its mail, so receivers cannot tell your mail from a forgery by SPF."))
        return out
    out["record"] = recs[0]
    tree = await _spf_tree(dns, domain, set(), [MAX_FETCH])
    out["tree"], out["lookups"] = tree, tree["lookups"]
    terms = tree["terms"]
    alls = [t for t in terms if t["mech"] == "all"]
    redirect = any(t["mech"] == "redirect" for t in terms)
    out["all"] = (alls[0]["q"] + "all") if alls else None
    bad = False
    if len(recs) > 1:
        bad = True
        out["issues"].append(_issue("critical", "spf", f"{len(recs)} SPF records published",
                                    "A domain may have only one record starting with v=spf1. With more than one, receivers treat SPF as broken (permerror). Merge them into one."))
    if tree["lookups"] > SPF_LIMIT:
        bad = True
        out["issues"].append(_issue("critical", "spf", f"SPF needs {tree['lookups']} DNS lookups (the limit is {SPF_LIMIT})",
                                    "Receivers stop at 10 lookups and treat the record as broken, so SPF fails for all your mail. Remove includes you no longer use, or replace includes with their addresses."))
        out["flattened"] = _flatten(tree, out["all"] or "~all")
    def walk(n):
        for c in n["children"]:
            if c["error"]:
                yield c
            yield from walk(c)
    for c in walk(tree):
        out["issues"].append(_issue("warn", "spf", f"include {c['domain']}: {c['error']}",
                                    "An include that does not resolve to an SPF record makes the whole check fail for some receivers. Remove it or correct the name."))
    if out["all"] == "+all":
        bad = True
        out["issues"].append(_issue("critical", "spf", "SPF ends in +all", "+all lets every server on the internet send as your domain. End the record with -all (or ~all while you are still finding your senders)."))
    elif out["all"] == "?all":
        out["issues"].append(_issue("warn", "spf", "SPF ends in ?all", "?all is neutral: it tells receivers nothing about other servers. Use ~all, then -all once all your senders are listed."))
    elif out["all"] is None and not redirect:
        out["issues"].append(_issue("warn", "spf", "SPF has no all term", "Without a final -all or ~all the record does not say what to do with other servers. Add ~all or -all at the end."))
    if any(t["mech"] == "ptr" for t in terms):
        out["issues"].append(_issue("warn", "spf", "SPF uses ptr", "The ptr mechanism is slow, unreliable and deprecated; some receivers ignore it. Replace it with ip4/ip6 or an include."))
    if any(len(r) > 450 for r in recs):
        out["issues"].append(_issue("info", "spf", "Long SPF record", "The record is over 450 characters. Very long answers can be truncated by some DNS servers."))
    out["status"] = "error" if bad else "weak" if out["all"] in ("?all", None) and not redirect else "ok"
    return out


# ─────────────────────────────── DKIM ────────────────────────────────────────
def parse_tags(record: str) -> dict:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags.setdefault(k.strip().lower(), v.strip())
    return tags


def key_bits(tags: dict) -> Optional[int]:
    """The size in bits of the public key in a DKIM record, or None when it cannot be decoded."""
    try:
        raw = base64.b64decode(re.sub(r"\s+", "", tags.get("p", "")), validate=False)
    except ValueError:
        return None
    if (tags.get("k") or "rsa").lower() == "ed25519":
        return 256 if len(raw) == 32 else None
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        return load_der_public_key(raw).key_size
    except Exception:
        return None


async def check_dkim(dns, domain: str, selectors: list[str], try_common: bool = True) -> dict:
    out = {"status": "unknown", "selectors": [], "tried": 0, "issues": []}
    named = clean_selectors(selectors)
    names = named + [s for s in (COMMON_SELECTORS if try_common else []) if s not in named]
    out["tried"] = len(names)
    for sel in names:
        host = f"{sel}._domainkey.{domain}"
        txts, state = await dns.txt(host)
        recs = [t for t in txts if "p=" in t.replace(" ", "") and ("v=dkim1" in t.lower() or "k=" in t.lower() or len(txts) == 1)]
        if not recs:
            if sel in named:
                out["selectors"].append({"selector": sel, "host": host, "found": False, "named": True,
                                         "problem": "DNS lookup failed" if state.startswith("error") else "no key published at this name"})
            continue
        tags = parse_tags(recs[0])
        row = {"selector": sel, "host": host, "found": True, "named": sel in named, "key_type": (tags.get("k") or "rsa").lower(),
               "bits": None, "testing": "y" in (tags.get("t") or "").lower().split(":"), "revoked": tags.get("p", "") == "", "problem": None}
        if row["revoked"]:
            row["problem"] = "revoked (empty key)"
        else:
            row["bits"] = key_bits(tags)
            if row["bits"] is None:
                row["problem"] = "the key could not be decoded"
            elif row["key_type"] == "rsa" and row["bits"] < 1024:
                row["problem"] = f"{row['bits']}-bit key: too short, receivers ignore it"
        out["selectors"].append(row)
    good = [s for s in out["selectors"] if s["found"] and not s["problem"]]
    for s in out["selectors"]:
        if s["found"] and s["problem"] and not s["revoked"]:
            out["issues"].append(_issue("critical" if s in out["selectors"] and not good else "warn", "dkim", f"DKIM key {s['selector']}: {s['problem']}",
                                        f"Publish a new 2048-bit key at {s['host']} and switch the sending system to it."))
        if s["found"] and not s["problem"] and s["key_type"] == "rsa" and s["bits"] == 1024:
            out["issues"].append(_issue("info", "dkim", f"DKIM key {s['selector']} is 1024 bits", "1024-bit keys still verify, but 2048 bits is the current recommendation. Rotate to a 2048-bit key when you can."))
        if s["found"] and s["testing"]:
            out["issues"].append(_issue("warn", "dkim", f"DKIM key {s['selector']} is in test mode (t=y)", "In test mode receivers may ignore a failing signature result. Remove t=y once signing works."))
        if not s["found"] and s["named"]:
            out["issues"].append(_issue("warn", "dkim", f"No DKIM key at selector {s['selector']}", f"{s['host']}: {s['problem']}. Check the selector name in your mail system, or publish the key it gives you."))
    if good:
        out["status"] = "ok"
    elif any(s["found"] for s in out["selectors"]):
        out["status"] = "error"
    else:
        out["status"] = "unknown"
        out["issues"].append(_issue("warn", "dkim", "No DKIM key found",
                                    "DNS cannot list selectors, so RADIS tried the names you gave and the usual ones and found no key. If your mail is signed, add its selector here "
                                    "(it is the s= value in the DKIM-Signature header of a mail you sent). If it is not signed, switch DKIM signing on in your mail system."))
    return out


# ─────────────────────────────── DMARC ───────────────────────────────────────
def _mailtos(value: str) -> list[str]:
    out = []
    for part in (value or "").split(","):
        p = part.strip()
        if p.lower().startswith("mailto:"):
            out.append(p[7:].split("!")[0].strip().lower())
    return out


async def check_dmarc(dns, domain: str) -> dict:
    out = {"status": "missing", "record": None, "host": f"_dmarc.{domain}", "inherited_from": None, "policy": None,
           "subdomain_policy": None, "pct": 100, "rua": [], "ruf": [], "adkim": "r", "aspf": "r", "tags": {},
           "issues": [], "lookup_failed": False}
    txts, state = await dns.txt(f"_dmarc.{domain}")
    recs = [t.strip() for t in txts if t.strip().lower().startswith("v=dmarc1")]
    od = org_domain(domain)
    if not recs and not state.startswith("error") and od != domain:
        txts, state = await dns.txt(f"_dmarc.{od}")
        recs = [t.strip() for t in txts if t.strip().lower().startswith("v=dmarc1")]
        if recs:
            out["inherited_from"], out["host"] = od, f"_dmarc.{od}"
    if state.startswith("error") and not recs:
        out["status"], out["lookup_failed"] = "unknown", True
        out["issues"].append(_issue("warn", "dmarc", "DMARC could not be read", f"The DNS lookup failed ({state[7:]}). Check again in a few minutes."))
        return out
    if not recs:
        out["issues"].append(_issue("critical", "dmarc", "No DMARC record",
                                    f"Without DMARC, anyone can send mail that shows {domain} in the From line and receivers have no instruction to stop it. You also get no reports about who is sending as you."))
        return out
    if len(recs) > 1:
        out["issues"].append(_issue("critical", "dmarc", f"{len(recs)} DMARC records published", "Only one record starting with v=DMARC1 is allowed. With more than one, receivers ignore DMARC completely."))
    tags = parse_tags(recs[0])
    out["record"], out["tags"] = recs[0], tags
    p = (tags.get("p") or "").lower()
    sp = (tags.get("sp") or "").lower()
    if out["inherited_from"] and sp:
        p = sp                                   # a subdomain without its own record gets the parent's sp
    out["policy"] = p if p in ("none", "quarantine", "reject") else None
    out["subdomain_policy"] = sp if sp in ("none", "quarantine", "reject") else None
    try:
        out["pct"] = max(0, min(100, int(tags.get("pct", "100"))))
    except ValueError:
        out["pct"] = 100
    out["rua"], out["ruf"] = _mailtos(tags.get("rua", "")), _mailtos(tags.get("ruf", ""))
    out["adkim"] = "s" if (tags.get("adkim") or "r").lower() == "s" else "r"
    out["aspf"] = "s" if (tags.get("aspf") or "r").lower() == "s" else "r"
    if out["policy"] is None:
        out["status"] = "error"
        out["issues"].append(_issue("critical", "dmarc", "DMARC record has no valid policy", "The p= tag must be none, quarantine or reject. Receivers ignore a record without it."))
        return out
    if len(recs) > 1:
        out["status"] = "error"
    elif out["policy"] == "none":
        out["status"] = "monitor"
        out["issues"].append(_issue("warn", "dmarc", "DMARC is monitoring only (p=none)",
                                    "Receivers report forged mail but still deliver it. This is the right first step; move to quarantine and then reject once your own senders pass."))
    else:
        out["status"] = "ok" if out["pct"] == 100 else "partial"
        if out["pct"] < 100:
            out["issues"].append(_issue("warn", "dmarc", f"DMARC policy applies to {out['pct']}% of mail", f"pct={out['pct']} leaves the rest of forged mail untouched. Raise it to 100 when the reports stay clean."))
        if out["policy"] == "quarantine":
            out["issues"].append(_issue("info", "dmarc", "DMARC sends forged mail to spam (p=quarantine)", "Forged mail lands in the junk folder. p=reject refuses it outright and is the final step."))
    if not out["rua"]:
        out["issues"].append(_issue("warn", "dmarc", "No address for DMARC reports (rua)", "Without rua= you get no aggregate reports, so you cannot see who sends as your domain or whether your own mail passes."))
    for addr in out["rua"]:
        rd = addr.split("@")[-1]
        if rd and org_domain(rd) != org_domain(domain):
            auth, st = await dns.txt(f"{domain}._report._dmarc.{rd}")
            if not any(a.strip().lower().startswith("v=dmarc1") for a in auth) and not st.startswith("error"):
                out["issues"].append(_issue("warn", "dmarc", f"Reports to {addr} are not authorised",
                                            f"{rd} must publish a TXT record \"v=DMARC1\" at {domain}._report._dmarc.{rd}; without it many receivers will not send reports there."))
    if out["subdomain_policy"] == "none" and out["policy"] in ("quarantine", "reject") and not out["inherited_from"]:
        out["issues"].append(_issue("warn", "dmarc", "Subdomains are not protected (sp=none)", "Mail forged from any.subdomain of yours is still delivered. Remove sp=none or set it to the same policy."))
    return out


# ─────────────────────────────── verdict ─────────────────────────────────────
STAGES = ["No DMARC", "Monitoring", "Quarantine", "Reject"]


def _score(spf: dict, dkim: dict, dmarc: dict) -> int:
    s = {"ok": 30, "weak": 15, "error": 5}.get(spf["status"], 0)
    if dkim["status"] == "ok":
        bits = [x["bits"] or 0 for x in dkim["selectors"] if x["found"] and not x["problem"]]
        s += 25 if max(bits or [0]) >= 2048 or any(x.get("key_type") == "ed25519" for x in dkim["selectors"] if x["found"]) else 20
    if dmarc["policy"] == "reject":
        s += 45 if dmarc["pct"] == 100 else 38
    elif dmarc["policy"] == "quarantine":
        s += 35 if dmarc["pct"] == 100 else 28
    elif dmarc["policy"] == "none":
        s += 15 if dmarc["rua"] else 10
    return s


def grade(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 50 else "D" if score >= 25 else "F"


def build_steps(domain: str, spf: dict, dkim: dict, dmarc: dict, reports_to: str = "", traffic: Optional[dict] = None) -> list[dict]:
    """The next things to do, most important first. Each: {title, why, record?: {host, type, value}, note?}.
    `traffic` is the last 30 days from DMARC reports ({messages, pass_pct}) when there are any."""
    steps = []
    rua = reports_to or (dmarc["rua"][0] if dmarc["rua"] else f"dmarc-reports@{domain}")
    seen = (traffic or {}).get("messages") or 0
    pass_pct = (traffic or {}).get("pass_pct")
    if spf["status"] == "missing":
        steps.append({"title": "Publish an SPF record", "why": "It lists the servers allowed to send mail for the domain.",
                      "record": {"host": domain, "type": "TXT", "value": "v=spf1 include:<your mail provider> ~all"},
                      "note": "Replace <your mail provider> with the include your provider documents (for example spf.protection.outlook.com for Microsoft 365, _spf.google.com for Google Workspace). "
                              "If this domain never sends mail, publish v=spf1 -all instead."})
    elif len(spf["records"]) > 1:
        steps.append({"title": "Merge the SPF records into one", "why": "More than one v=spf1 record breaks SPF for every receiver.",
                      "note": "Keep a single TXT record that contains all the includes and addresses, then delete the others."})
    if spf["lookups"] > SPF_LIMIT:
        st = {"title": f"Bring SPF under the {SPF_LIMIT}-lookup limit (now {spf['lookups']})", "why": "Over the limit, SPF fails for all your mail.",
              "note": "First remove includes of services you no longer use."}
        if spf["flattened"]:
            st["record"] = {"host": domain, "type": "TXT", "value": spf["flattened"]}
            st["note"] += " The record shown lists today's addresses of your includes directly, which needs no lookups — but your providers can change their addresses, so check it again here regularly."
        steps.append(st)
    if spf["all"] == "+all":
        steps.append({"title": "Change +all to -all in SPF", "why": "+all authorises every server on the internet.",
                      "record": {"host": domain, "type": "TXT", "value": re.sub(r"\+all\b", "-all", spf["record"] or "")}})
    if dkim["status"] != "ok":
        steps.append({"title": "Switch on DKIM signing", "why": "DKIM proves a mail really came from you and survives forwarding; DMARC needs SPF or DKIM to pass.",
                      "note": "Generate a 2048-bit key in your mail system (Microsoft 365: Defender portal, Email authentication, DKIM; Google Workspace: Admin console, Apps, Gmail, Authenticate email), "
                              "publish the record it shows, then add the selector name here so RADIS checks it."})
    if dmarc["status"] == "missing":
        steps.append({"title": "Publish a DMARC record in monitoring mode", "why": "Nothing is blocked yet; you start receiving reports about everyone sending as your domain.",
                      "record": {"host": f"_dmarc.{domain}", "type": "TXT", "value": f"v=DMARC1; p=none; rua=mailto:{rua}; fo=1"}})
    elif dmarc["policy"] and not dmarc["rua"]:
        steps.append({"title": "Add a report address to DMARC", "why": "Reports are the only way to see who sends as you.",
                      "record": {"host": dmarc["host"], "type": "TXT", "value": (dmarc["record"] or "").rstrip("; ") + f"; rua=mailto:{rua}"}})
    ready = seen >= 100 and pass_pct is not None and pass_pct >= 98
    def with_policy(p):
        rec = re.sub(r"\bp\s*=\s*\w+", f"p={p}", dmarc["record"] or "", count=1, flags=re.I)
        return re.sub(r";?\s*pct\s*=\s*\d+", "", rec, flags=re.I)
    if dmarc["policy"] == "none" and dmarc["status"] != "error":
        if ready:
            steps.append({"title": "Move DMARC to quarantine", "why": f"{pass_pct}% of {seen:,} reported messages in the last 30 days pass DMARC, so forged mail can now go to spam.",
                          "record": {"host": dmarc["host"], "type": "TXT", "value": with_policy("quarantine")}})
        elif seen:
            steps.append({"title": "Fix your failing senders before enforcing", "why": f"Only {pass_pct}% of {seen:,} reported messages pass DMARC. Enforcing now would send your own mail to spam.",
                          "note": "Open \"Who sends as you\": every sender that is yours but fails needs SPF (add it to the record) or DKIM (sign with your domain). Move to quarantine at 98% or more."})
        else:
            steps.append({"title": "Collect reports for two to four weeks", "why": "No DMARC reports for this domain are in RADIS yet, so it is not known whether all your own senders pass.",
                          "note": "Reports arrive daily at the rua address. Upload them here or let RADIS read the reports mailbox, then move to quarantine once 98% or more passes."})
    if dmarc["policy"] == "quarantine":
        if dmarc["pct"] < 100:
            steps.append({"title": "Apply the policy to 100% of mail", "why": f"pct={dmarc['pct']} leaves part of forged mail untouched.",
                          "record": {"host": dmarc["host"], "type": "TXT", "value": with_policy("quarantine")}})
        elif ready or not seen:
            steps.append({"title": "Move DMARC to reject", "why": (f"{pass_pct}% of {seen:,} reported messages pass. " if seen else "") + "Reject refuses forged mail instead of putting it in spam; it is the final step.",
                          "record": {"host": dmarc["host"], "type": "TXT", "value": with_policy("reject")},
                          **({} if seen else {"note": "No reports are in RADIS for this domain yet. Look at a few weeks of reports first, so that none of your own senders is refused."})})
    if dmarc["policy"] == "reject" and dmarc["pct"] < 100:
        steps.append({"title": "Apply reject to 100% of mail", "why": f"pct={dmarc['pct']} lets part of forged mail through.",
                      "record": {"host": dmarc["host"], "type": "TXT", "value": with_policy("reject")}})
    return steps


async def check_domain(domain: str, selectors=None, dns=None, reports_to: str = "", traffic: Optional[dict] = None) -> dict:
    dns = dns or Dns()
    _, state = await dns.txt(domain)
    if state == "nxdomain" and not await dns.mx(domain):
        # the name itself does not exist: saying "no SPF record" would be a guess about a domain that is not there
        gone = _issue("critical", "dns", "The domain was not found in DNS",
                      f"{domain} does not exist in public DNS as seen from this server. Check the spelling. If it is right, the RADIS server cannot reach a working DNS resolver.")
        blank = {"status": "unknown", "issues": [], "record": None}
        return {"domain": domain, "checked_at": datetime.now(timezone.utc).isoformat(), "resolvable": False, "mx": [],
                "spf": {**blank, "records": [], "all": None, "lookups": 0, "limit": SPF_LIMIT, "tree": None, "flattened": None},
                "dkim": {"status": "unknown", "selectors": [], "tried": 0, "issues": []},
                "dmarc": {**blank, "host": f"_dmarc.{domain}", "inherited_from": None, "policy": None, "subdomain_policy": None, "pct": 100,
                          "rua": [], "ruf": [], "adkim": "r", "aspf": "r", "tags": {}},
                "score": None, "grade": None, "stage": None, "stage_label": None, "protected": False, "issues": [gone], "steps": []}
    spf = await check_spf(dns, domain)
    dkim = await check_dkim(dns, domain, selectors or [])
    dmarc = await check_dmarc(dns, domain)
    mx = await dns.mx(domain)
    score = _score(spf, dkim, dmarc)
    stage = {"none": 1, "quarantine": 2, "reject": 3}.get(dmarc["policy"] or "", 0)
    order = {"critical": 0, "warn": 1, "info": 2}
    issues = sorted(spf["issues"] + dkim["issues"] + dmarc["issues"], key=lambda i: order[i["level"]])
    return {"domain": domain, "checked_at": datetime.now(timezone.utc).isoformat(), "resolvable": True, "mx": mx, "spf": spf, "dkim": dkim, "dmarc": dmarc,
            "score": score, "grade": grade(score), "stage": stage, "stage_label": STAGES[stage],
            "protected": dmarc["policy"] in ("quarantine", "reject") and dmarc["pct"] == 100 and dmarc["status"] != "error",
            "issues": issues, "steps": build_steps(domain, spf, dkim, dmarc, reports_to, traffic)}
