"""v9.25.0 - E-mail authentication: the database side.

- `run_check`       reads a domain's SPF / DKIM / DMARC from DNS and stores the result
- `import_file`     stores DMARC aggregate reports from an uploaded or mailed file
- `summary`, `trend`, `sources`, `delivery`   what the reports say, for one domain and a number of days
- `fetch_mailbox`   reads new reports from the reports mailbox (Microsoft 365 mail connector)
- `start_test`, `check_test`   the placement test: where did one test mail land, inbox or junk
- `run`             the background loop: mailbox every hour, DNS re-check of every domain once a day
"""
from __future__ import annotations

import asyncio
import base64
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import case, delete, func, select

from email_security import connectors as C
from email_security import dmarcreport as R
from email_security import domainauth as A
from email_security import mailparse as mp
from email_security import pipeline
from models.email_model import (DmarcReports, DmarcRows, EmailAuthDomains, EmailAuthSettings, EmailAuthTests,
                                EmailConnectors, EmailMessages)

MAILBOX_EVERY = 3600
RECHECK_EVERY = 24 * 3600
MAX_ATTACHMENT = 25 * 1024 * 1024
STATS = {"running": False, "last_tick": None}
_ptr_cache: dict[str, Optional[str]] = {}


def now() -> datetime:
    return datetime.now(timezone.utc)


async def get_settings(db) -> EmailAuthSettings:
    s = await db.get(EmailAuthSettings, 1)
    if s is None:
        s = EmailAuthSettings(id=1)
        db.add(s)
        await db.flush()
    return s


# ─────────────────────────────── DNS check ───────────────────────────────────
def _fingerprint(result: dict) -> str:
    return "|".join([result["spf"].get("record") or "", result["dmarc"].get("record") or "",
                     ",".join(sorted(s["selector"] for s in result["dkim"]["selectors"] if s["found"]))])


async def reported_selectors(db, row: EmailAuthDomains) -> list[str]:
    """DKIM selectors that receivers saw signing for this domain, from the stored reports (newest first)."""
    rows = (await db.execute(select(DmarcRows.dkim).where(DmarcRows.domain_id == row.id, DmarcRows.dkim.isnot(None))
                             .order_by(DmarcRows.day.desc()).limit(500))).scalars().all()
    out = []
    for sigs in rows:
        for s in sigs or []:
            d = s.get("domain") or ""
            if s.get("selector") and (d == row.domain or d.endswith("." + row.domain)) and s["selector"] not in out:
                out.append(s["selector"])
    return A.clean_selectors(out)[:10]


async def run_check(db, row: EmailAuthDomains, dns=None) -> dict:
    """Checks the domain now and stores the result on the row (the caller commits)."""
    st = await get_settings(db)
    traffic = await summary(db, row.id, 30)
    selectors = list(row.dkim_selectors or [])
    selectors += [s for s in await reported_selectors(db, row) if s not in selectors]
    result = await A.check_domain(row.domain, selectors, dns, reports_to=st.mailbox or "",
                                  traffic=traffic if traffic["messages"] else None)
    if row.result is None or _fingerprint(row.result) != _fingerprint(result):
        row.changed_at = now()
    row.result, row.score, row.grade, row.stage, row.checked_at = result, result["score"], result["grade"], result["stage"], now()
    return result


# ─────────────────────────────── reports ─────────────────────────────────────
def _match(domain: str, monitored: dict[str, int]) -> Optional[int]:
    """The monitored domain a report belongs to: the domain itself or the closest parent."""
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        hit = monitored.get(".".join(parts[i:]))
        if hit:
            return hit
    return None


async def import_report(db, rep: dict, monitored: dict[str, int], source: str, user: str = "") -> str:
    """Stores one parsed report. Returns "imported", "duplicate" or "skipped" (its domain is not monitored)."""
    did = _match(rep["domain"], monitored)
    if not did:
        return "skipped"
    dup = (await db.execute(select(DmarcReports.id).where(DmarcReports.org == rep["org"], DmarcReports.report_id == rep["report_id"],
                                                          DmarcReports.domain == rep["domain"]))).first()
    if dup:
        return "duplicate"
    r = DmarcReports(domain_id=did, domain=rep["domain"], org=rep["org"], email=rep["email"], report_id=rep["report_id"],
                     begin_at=rep["begin"], end_at=rep["end"], policy=rep["policy"], source=source, created_by=user or None,
                     messages=sum(x["count"] for x in rep["rows"]), passed=sum(x["count"] for x in rep["rows"] if x["passed"]))
    db.add(r)
    await db.flush()
    for x in rep["rows"]:
        db.add(DmarcRows(report_id=r.id, domain_id=did, org=rep["org"], day=rep["begin"], ip=x["ip"], count=x["count"],
                         disposition=x["disposition"], dkim_aligned=x["dkim_aligned"], spf_aligned=x["spf_aligned"], passed=x["passed"],
                         header_from=x["header_from"], envelope_from=x["envelope_from"], dkim=x["dkim"], spf=x["spf"], override=x["override"] or None))
    await db.flush()
    return "imported"


async def monitored_domains(db) -> dict[str, int]:
    return {d: i for i, d in (await db.execute(select(EmailAuthDomains.id, EmailAuthDomains.domain))).all()}


async def import_file(db, name: str, data: bytes, source: str = "upload", user: str = "", monitored=None) -> list[dict]:
    """Every report inside one file: [{file, state, domain?, org?, messages?, error?}]. Never raises for a bad file."""
    monitored = monitored if monitored is not None else await monitored_domains(db)
    try:
        docs = R.extract(name, data)
    except R.ReportError as e:
        return [{"file": name, "state": "error", "error": str(e)}]
    out = []
    for doc in docs:
        try:
            rep = R.parse(doc)
        except R.ReportError as e:
            out.append({"file": name, "state": "error", "error": str(e)})
            continue
        state = await import_report(db, rep, monitored, source, user)
        out.append({"file": name, "state": state, "domain": rep["domain"], "org": rep["org"],
                    "messages": sum(x["count"] for x in rep["rows"]), "day": rep["begin"].date().isoformat()})
    return out


def _since(days: int) -> datetime:
    return now() - timedelta(days=max(1, min(int(days or 30), 365)))


def _pct(part, whole) -> Optional[float]:
    return round(100.0 * part / whole, 1) if whole else None


async def summary(db, domain_id: int, days: int = 30) -> dict:
    """Totals from the reports of the last `days` days. Counts are messages, as the receivers reported them."""
    W = (DmarcRows.domain_id == domain_id, DmarcRows.day >= _since(days))
    c = DmarcRows.count
    q = select(func.coalesce(func.sum(c), 0),
               func.coalesce(func.sum(case((DmarcRows.passed.is_(True), c), else_=0)), 0),
               func.coalesce(func.sum(case((DmarcRows.spf_aligned.is_(True), c), else_=0)), 0),
               func.coalesce(func.sum(case((DmarcRows.dkim_aligned.is_(True), c), else_=0)), 0),
               func.coalesce(func.sum(case((DmarcRows.disposition == "none", c), else_=0)), 0),
               func.coalesce(func.sum(case((DmarcRows.disposition == "quarantine", c), else_=0)), 0),
               func.coalesce(func.sum(case((DmarcRows.disposition == "reject", c), else_=0)), 0),
               func.count(func.distinct(DmarcRows.ip)), func.min(DmarcRows.day), func.max(DmarcRows.day)).where(*W)
    total, passed, spf, dkim, delivered, quarantined, rejected, ips, first, last = (await db.execute(q)).one()
    failing = (await db.execute(select(func.count(func.distinct(DmarcRows.ip))).where(*W, DmarcRows.passed.is_(False)))).scalar() or 0
    reports = (await db.execute(select(func.count(DmarcReports.id), func.count(func.distinct(DmarcReports.org)))
                                .where(DmarcReports.domain_id == domain_id, DmarcReports.begin_at >= _since(days)))).one()
    total = int(total)
    return {"days": days, "messages": total, "passed": int(passed), "failed": total - int(passed), "pass_pct": _pct(int(passed), total),
            "spf_pct": _pct(int(spf), total), "dkim_pct": _pct(int(dkim), total),
            "delivered": int(delivered), "quarantined": int(quarantined), "rejected": int(rejected),
            "sources": int(ips or 0), "failing_sources": int(failing), "reports": int(reports[0]), "reporters": int(reports[1]),
            "first_day": first.date().isoformat() if first else None, "last_day": last.date().isoformat() if last else None}


async def trend(db, domain_id: int, days: int = 30) -> list[dict]:
    day = func.date_trunc("day", DmarcRows.day)
    c = DmarcRows.count
    rows = (await db.execute(select(day, func.sum(case((DmarcRows.passed.is_(True), c), else_=0)), func.sum(c))
                             .where(DmarcRows.domain_id == domain_id, DmarcRows.day >= _since(days)).group_by(day).order_by(day))).all()
    return [{"day": d.date().isoformat(), "passed": int(p or 0), "failed": int((t or 0) - (p or 0))} for d, p, t in rows]


def _kind(src: dict, domain: str) -> str:
    """What a sending address looks like, from its results alone: authorised (everything passes), forwarded
    (the receiver said it overrode the result for a forwarder or list), yours (it authenticates as your domain
    or signs with it, but does not pass DMARC - a sender of yours that needs fixing) or unknown (nothing ties it
    to you: possibly someone forging your domain)."""
    if not src["failed"]:
        return "authorised"
    mine = lambda d: d == domain or d.endswith("." + domain)                      # noqa: E731
    if any(mine(d) for d in src["dkim_domains"]) or any(mine(d) for d in src["spf_domains"]):
        return "yours" if src["passed"] or not src["forwarded"] else "forwarded"
    if src["forwarded"]:
        return "forwarded"
    return "partly" if src["passed"] else "unknown"


async def sources(db, domain_id: int, domain: str, days: int = 30, limit: int = 100, dns=None) -> dict:
    """Sending addresses, busiest first, with what the receivers decided. Aggregated from at most 20,000 report
    lines (the heaviest first); `truncated` says when there were more."""
    cap = 20000
    rows = (await db.execute(select(DmarcRows).where(DmarcRows.domain_id == domain_id, DmarcRows.day >= _since(days))
                             .order_by(DmarcRows.count.desc()).limit(cap + 1))).scalars().all()
    truncated, rows = len(rows) > cap, rows[:cap]
    by: dict[str, dict] = {}
    for r in rows:
        s = by.setdefault(r.ip, {"ip": r.ip, "messages": 0, "passed": 0, "failed": 0, "spf_aligned": 0, "dkim_aligned": 0,
                                 "delivered": 0, "quarantined": 0, "rejected": 0, "dkim_domains": [], "spf_domains": [],
                                 "from": [], "reporters": [], "forwarded": False, "last_day": None})
        n = int(r.count or 0)
        s["messages"] += n
        s["passed" if r.passed else "failed"] += n
        s["spf_aligned"] += n if r.spf_aligned else 0
        s["dkim_aligned"] += n if r.dkim_aligned else 0
        s[{"quarantine": "quarantined", "reject": "rejected"}.get(r.disposition, "delivered")] += n
        for d in r.dkim or []:
            if d.get("domain") and d["domain"] not in s["dkim_domains"]:
                s["dkim_domains"].append(d["domain"])
        for d in r.spf or []:
            if d.get("domain") and d["domain"] not in s["spf_domains"]:
                s["spf_domains"].append(d["domain"])
        if r.header_from and r.header_from not in s["from"]:
            s["from"].append(r.header_from)
        if r.org not in s["reporters"]:
            s["reporters"].append(r.org)
        s["forwarded"] = s["forwarded"] or any(k in (r.override or "") for k in ("forward", "mailing_list"))
        day = r.day.date().isoformat()
        s["last_day"] = max(s["last_day"] or day, day)
    out = sorted(by.values(), key=lambda s: -s["messages"])[:limit]
    for s in out:
        s["kind"] = _kind(s, domain)
        s["pass_pct"] = _pct(s["passed"], s["messages"])
        for k in ("dkim_domains", "spf_domains", "from", "reporters"):
            s[k] = s[k][:5]
    await _hostnames(out[:40], dns)
    return {"sources": out, "total": len(by), "truncated": truncated}


async def _hostnames(srcs: list[dict], dns=None) -> None:
    """Reverse-DNS names for the given sources (cached for the life of the process; a failed lookup is no name)."""
    need = [s["ip"] for s in srcs if s["ip"] not in _ptr_cache]
    if need:
        try:
            dns = dns or A.Dns(lifetime=2.0)
            names = await asyncio.wait_for(asyncio.gather(*[dns.ptr(ip) for ip in need], return_exceptions=True), timeout=8)
            for ip, name in zip(need, names):
                _ptr_cache[ip] = name if isinstance(name, str) else None
        except Exception:
            pass
        if len(_ptr_cache) > 5000:
            _ptr_cache.clear()
    for s in srcs:
        s["host"] = _ptr_cache.get(s["ip"])


async def delivery(db, domain_id: int, domain: str, days: int = 30) -> dict:
    """The sending report. `receivers`: per receiving provider, how much mail showing this domain was delivered,
    sent to spam (quarantine) or refused, as that provider reported it. `mail_server`: what your own mail server
    logged for outbound mail from this domain (only when a mail-server connector feeds RADIS)."""
    c = DmarcRows.count
    rows = (await db.execute(
        select(DmarcRows.org, func.sum(c), func.sum(case((DmarcRows.disposition == "none", c), else_=0)),
               func.sum(case((DmarcRows.disposition == "quarantine", c), else_=0)),
               func.sum(case((DmarcRows.disposition == "reject", c), else_=0)),
               func.sum(case((DmarcRows.passed.is_(True), c), else_=0)))
        .where(DmarcRows.domain_id == domain_id, DmarcRows.day >= _since(days)).group_by(DmarcRows.org).order_by(func.sum(c).desc()).limit(50))).all()
    receivers = [{"receiver": o, "messages": int(t), "delivered": int(d), "quarantined": int(q), "rejected": int(r),
                  "passed": int(p), "pass_pct": _pct(int(p), int(t)), "delivered_pct": _pct(int(d), int(t))} for o, t, d, q, r, p in rows]
    M = EmailMessages
    W = (M.received_at >= _since(days), M.direction == "outbound", func.lower(M.sender_domain) == domain)
    st = dict((await db.execute(select(func.coalesce(M.status, "unknown"), func.count()).where(*W).group_by(M.status))).all())
    ok = sum(n for k, n in st.items() if k in ("delivered", "sent"))
    failed = (await db.execute(select(M.received_at, M.recipients, M.status, M.status_detail, M.subject)
                               .where(*W, M.status.in_(("bounced", "rejected", "deferred"))).order_by(M.received_at.desc()).limit(25))).all()
    total = sum(st.values())
    return {"receivers": receivers,
            "mail_server": {"messages": total, "accepted": ok, "bounced": st.get("bounced", 0), "rejected": st.get("rejected", 0),
                            "deferred": st.get("deferred", 0), "accepted_pct": _pct(ok, total),
                            "problems": [{"at": a.isoformat(), "to": (r or [None])[0], "status": s, "detail": (d or "")[:300], "subject": (sub or "")[:120]}
                                         for a, r, s, d, sub in failed]}}


async def delete_domain(db, row: EmailAuthDomains) -> None:
    await db.execute(delete(DmarcRows).where(DmarcRows.domain_id == row.id))
    await db.execute(delete(DmarcReports).where(DmarcReports.domain_id == row.id))
    await db.execute(delete(EmailAuthTests).where(EmailAuthTests.domain_id == row.id))
    await db.delete(row)


# ─────────────────────────────── connectors ──────────────────────────────────
async def _connector(db, connector_id, client=None, kinds=("m365", "gmail")):
    row = await db.get(EmailConnectors, connector_id) if connector_id else None
    if row is None:
        raise C.ConnectorError("the mail connector no longer exists; choose one again")
    if row.kind not in kinds:
        raise C.ConnectorError("this needs a Microsoft 365 mail connector" if kinds == ("m365",) else "this needs a Microsoft 365 or Google Workspace mail connector")
    http = client or C.http_client()
    return row, C.build(row.kind, row.config or {}, pipeline.unseal(row.secret_enc), dict(row.state or {}), http), http


async def fetch_mailbox(db, client=None, user: str = "") -> dict:
    """Reads the report e-mails that arrived in the reports mailbox since the last successful read and stores the
    reports attached to them. Returns {ok, mails, imported, duplicate, skipped, errors, error?}; the outcome is
    also kept on the settings row. Never raises."""
    st = await get_settings(db)
    out = {"ok": False, "mails": 0, "imported": 0, "duplicate": 0, "skipped": 0, "errors": 0}
    st.last_check_at = now()
    if not st.connector_id or not st.mailbox:
        out["error"] = "No reports mailbox is set."
        return out
    http = None
    try:
        _row, conn, http = await _connector(db, st.connector_id, client, kinds=("m365",))
        since = (st.last_ok_at - timedelta(hours=1)) if st.last_ok_at else now() - timedelta(days=14)
        mb = mp_quote(st.mailbox)
        url = (f"/users/{mb}/mailFolders/inbox/messages?$filter=receivedDateTime ge {since.strftime('%Y-%m-%dT%H:%M:%SZ')}"
               "&$orderby=receivedDateTime asc&$top=50&$select=id,subject,receivedDateTime,hasAttachments")
        monitored = await monitored_domains(db)
        newest, pages = None, 0
        while url and pages < 20:
            j = await conn._call("GET", url)
            pages += 1
            for m in j.get("value", []):
                newest = C_parse_dt(m.get("receivedDateTime")) or newest
                if not m.get("hasAttachments"):
                    continue
                out["mails"] += 1
                a = await conn._call("GET", f"/users/{mb}/messages/{mp_quote(m['id'])}/attachments")
                for att in a.get("value", []):
                    name = (att.get("name") or "").lower()
                    if not att.get("contentBytes") or not name.endswith((".xml", ".gz", ".zip")) or int(att.get("size") or 0) > MAX_ATTACHMENT:
                        continue
                    try:
                        data = base64.b64decode(att["contentBytes"])
                    except ValueError:
                        out["errors"] += 1
                        continue
                    for res in await import_file(db, att.get("name") or "report", data, "mailbox", user, monitored):
                        out["errors" if res["state"] == "error" else res["state"]] += 1
            url = j.get("@odata.nextLink")
        st.last_ok_at = newest or st.last_ok_at or now()
        st.last_error = None
        st.last_note = (f"{out['mails']} report e-mail(s) read: {out['imported']} new report(s), {out['duplicate']} already stored, "
                        f"{out['skipped']} for domains not monitored here, {out['errors']} unreadable.")
        out["ok"] = True
    except C.ConnectorError as e:
        st.last_error = out["error"] = str(e)[:600]
    except Exception as e:                                           # a network fault must not end the loop
        st.last_error = out["error"] = f"{type(e).__name__}: {e}"[:600]
    finally:
        if http is not None and client is None:
            await http.aclose()
    return out


def mp_quote(s: str) -> str:
    from urllib.parse import quote
    return quote(s, safe="@")


def C_parse_dt(v):
    from email_security.connectors.base import parse_dt
    return parse_dt(v)


# ─────────────────────────────── placement test ──────────────────────────────
async def start_test(db, domain: EmailAuthDomains, connector_id: int, mailbox: str, user: str = "") -> EmailAuthTests:
    t = EmailAuthTests(domain_id=domain.id, code="RADIS-" + secrets.token_hex(4).upper(), connector_id=connector_id,
                       mailbox=mailbox.strip().lower(), created_by=user or None)
    db.add(t)
    await db.flush()
    return t


def _verdict(domain: str, folder: str, sender: str, headers) -> dict:
    auth = mp.parse_auth(headers)
    sd = (sender or "").split("@")[-1].lower()
    return {"placement": "junk" if folder == "junk" else "inbox", "from": sender, "from_matches": sd == domain or sd.endswith("." + domain),
            "spf": auth.get("spf"), "dkim": auth.get("dkim"), "dmarc": auth.get("dmarc"), "raw": auth.get("raw")}


async def check_test(db, t: EmailAuthTests, client=None) -> dict:
    """Looks for the test mail in the target mailbox (inbox and junk). Returns {found, ...result} or
    {found: False, error?}. Stores the result once found. Never raises."""
    if t.result:
        return {"found": True, **t.result}
    dom = await db.get(EmailAuthDomains, t.domain_id)
    http = None
    try:
        row, conn, http = await _connector(db, t.connector_id, client)
        hit = None
        if row.kind == "m365":
            mb = mp_quote(t.mailbox)
            for folder, wk in (("inbox", "inbox"), ("junk", "junkemail")):
                j = await conn._call("GET", f"/users/{mb}/mailFolders/{wk}/messages?$filter=contains(subject,'{t.code}')"
                                            "&$top=1&$select=id,subject,from,receivedDateTime,internetMessageHeaders")
                for m in j.get("value", []):
                    sender = ((m.get("from") or {}).get("emailAddress") or {}).get("address") or ""
                    hit = {**_verdict(dom.domain, folder, sender.lower(), m.get("internetMessageHeaders")), "received_at": m.get("receivedDateTime")}
                if hit:
                    break
        else:
            from urllib.parse import quote
            j = await conn._call(t.mailbox, "GET", f"/users/me/messages?q={quote('subject:' + t.code)}&includeSpamTrash=true&maxResults=1")
            for ref in j.get("messages", [])[:1]:
                m = await conn.fetch(t.mailbox, ref["id"])
                when = m.get("received_at")
                hit = {**_verdict(dom.domain, "junk" if m.get("folder") == "Spam" else "inbox", (m.get("sender") or "").lower(), m.get("headers")),
                       "received_at": when.isoformat() if when else None}
        t.last_error = None
        if not hit:
            return {"found": False}
        hit["provider"] = "Microsoft 365" if row.kind == "m365" else "Google Workspace"
        t.result, t.found_at = hit, now()
        return {"found": True, **hit}
    except C.ConnectorError as e:
        t.last_error = str(e)[:600]
    except Exception as e:
        t.last_error = f"{type(e).__name__}: {e}"[:600]
    finally:
        if http is not None and client is None:
            await http.aclose()
    return {"found": False, "error": t.last_error}


# ─────────────────────────────── background loop ─────────────────────────────
async def tick(db, dns=None, client=None) -> dict:
    """One pass: read the reports mailbox when an hour has passed, re-check domains last checked a day ago."""
    out = {"mailbox": None, "checked": 0}
    st = await get_settings(db)
    if st.connector_id and st.mailbox and (st.last_check_at is None or (now() - st.last_check_at).total_seconds() >= MAILBOX_EVERY):
        out["mailbox"] = await fetch_mailbox(db, client)
        await db.commit()
    due = (await db.execute(select(EmailAuthDomains).where(
        (EmailAuthDomains.checked_at.is_(None)) | (EmailAuthDomains.checked_at < now() - timedelta(seconds=RECHECK_EVERY))).limit(20))).scalars().all()
    for row in due:
        await run_check(db, row, dns)
        await db.commit()
        out["checked"] += 1
    return out


async def run():
    from db.db import get_async_session
    STATS["running"] = True
    print("[email] authentication checks (SPF / DKIM / DMARC) started")
    await asyncio.sleep(45)
    while True:
        try:
            STATS["last_tick"] = now().isoformat()
            async with get_async_session() as db:
                await tick(db)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            print(f"[email] authentication pass failed: {type(e).__name__}: {e}")
        await asyncio.sleep(300)
