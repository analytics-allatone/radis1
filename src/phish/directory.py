"""v9.24.0 - Audiences that follow the Microsoft 365 / Entra ID directory.

An audience with source "entra" mirrors the directory read through an Identity > Entra ID connector: people who
joined are added, people who left are removed, names, departments and managers are kept up to date. It is synced
on demand and once a day.

Graph call (Microsoft Graph v1.0, "List users"):
    GET /users?$select=id,mail,userPrincipalName,givenName,surname,department,accountEnabled,userType
              &$expand=manager($select=mail,userPrincipalName)&$top=999      (paged by @odata.nextLink)
    application permission User.Read.All (Directory.Read.All also covers it)
Not run against a live tenant here; exercised against a fake Graph in src/tests/test_phish9240.py.

Kept out of the audience, and counted in the sync note so nothing disappears silently: disabled accounts, guests,
accounts without a mailbox, and every address outside the verified domains - the same rule as for an upload.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import delete, func, select

from models.identity_model import EntraConnectors
from models.phish_model import PhishAudiences, PhishRecipients
from phish import service as S

UTC = timezone.utc
SYNC_EVERY = timedelta(hours=24)
USER_PARAMS = {"$select": "id,mail,userPrincipalName,givenName,surname,department,accountEnabled,userType",
               "$expand": "manager($select=mail,userPrincipalName)", "$top": 999}


async def connectors(db) -> list[dict]:
    rows = (await db.execute(select(EntraConnectors).order_by(EntraConnectors.name))).scalars().all()
    return [{"id": r.id, "name": r.name, "tenant_domain": r.tenant_domain, "enabled": bool(r.enabled),
             "last_test_ok": r.last_test_ok} for r in rows]


def pick_people(users: list[dict], domains: list, department: str = "") -> tuple[list[dict], dict]:
    """(people to keep, counts of what was left out and why)."""
    want = (department or "").strip().lower()
    skipped = {"disabled": 0, "guest": 0, "no_mailbox": 0, "outside_domains": 0, "other_department": 0}
    keep: dict[str, dict] = {}
    for u in users:
        if u.get("accountEnabled") is False:
            skipped["disabled"] += 1
            continue
        if str(u.get("userType") or "Member").lower() != "member":
            skipped["guest"] += 1
            continue
        email = str(u.get("mail") or "").strip().lower()
        if not email:
            skipped["no_mailbox"] += 1
            continue
        if not S.is_internal(email, domains):
            skipped["outside_domains"] += 1
            continue
        dept = str(u.get("department") or "").strip()
        if want and dept.lower() != want:
            skipped["other_department"] += 1
            continue
        mgr = u.get("manager") if isinstance(u.get("manager"), dict) else {}
        manager = str(mgr.get("mail") or mgr.get("userPrincipalName") or "").strip().lower()
        keep[email] = {"email": email, "first_name": (u.get("givenName") or "").strip() or None, "last_name": (u.get("surname") or "").strip() or None,
                       "department": dept or None, "manager": manager or None}
    return list(keep.values()), skipped


async def sync_audience(db, audience: PhishAudiences, client=None) -> dict:
    """Make the audience match the directory. {"ok": True, added, updated, removed, total, skipped{...}} or
    {"ok": False, "error"}. The result is also written on the audience (last_sync_*). On an error the audience is
    left exactly as it was."""
    from identity.entra import make_client
    from identity.graph import GraphError
    now = datetime.now(UTC)

    async def fail(msg: str) -> dict:
        audience.last_sync_at, audience.last_sync_ok, audience.last_sync_note = now, False, msg[:600]
        await db.commit()
        return {"ok": False, "error": msg}

    st = await S.get_settings(db)
    if not st.verified_domains:
        return await fail("No verified sending domain is set (Phishing simulation > Settings); nobody could be accepted.")
    row = await db.get(EntraConnectors, audience.entra_connector_id) if audience.entra_connector_id else None
    if row is None:
        return await fail("The Entra ID connector of this audience no longer exists. Choose another under Identity > Entra ID.")
    g = make_client(row, client)
    try:
        users = await g.list_all("users", dict(USER_PARAMS), what="list users")
    except GraphError as e:
        hint = " The app registration needs the application permission User.Read.All with admin consent." if e.status in (401, 403) else ""
        return await fail(f"Microsoft 365 did not return the users: {e}.{hint}")
    except Exception as e:                                           # noqa: BLE001
        return await fail(f"Microsoft 365 could not be reached: {type(e).__name__}: {str(e)[:200]}")
    finally:
        if client is None:
            await g.close()
    people, skipped = pick_people(users, st.verified_domains, audience.directory_filter or "")
    have = {r.email.lower(): r for r in (await db.execute(select(PhishRecipients).where(PhishRecipients.audience_id == audience.id))).scalars().all()}
    added = updated = 0
    for p in people:
        r = have.pop(p["email"], None)
        if r is None:
            db.add(PhishRecipients(audience_id=audience.id, **p))
            added += 1
        elif (r.first_name, r.last_name, r.department, r.manager) != (p["first_name"], p["last_name"], p["department"], p["manager"]):
            r.first_name, r.last_name, r.department, r.manager = p["first_name"], p["last_name"], p["department"], p["manager"]
            updated += 1
    removed = len(have)
    if have:
        await db.execute(delete(PhishRecipients).where(PhishRecipients.id.in_([r.id for r in have.values()])))
    left = ", ".join(f"{n} {label}" for label, n in (("disabled", skipped["disabled"]), ("guests", skipped["guest"]), ("without a mailbox", skipped["no_mailbox"]),
                                                     ("outside your verified domains", skipped["outside_domains"]),
                                                     ("in another department", skipped["other_department"])) if n)
    note = (f"{len(people)} people from {row.name}: {added} added, {updated} updated, {removed} removed."
            + (f" Left out: {left}." if left else ""))
    audience.last_sync_at, audience.last_sync_ok, audience.last_sync_note, audience.updated_at = now, True, note[:600], now
    await db.commit()
    return {"ok": True, "added": added, "updated": updated, "removed": removed, "total": len(people), "skipped": skipped, "note": note}


async def auto_sync(db, now: Optional[datetime] = None) -> list[dict]:
    """Sync every directory audience that was not synced in the last 24 hours."""
    now = now or datetime.now(UTC)
    rows = (await db.execute(select(PhishAudiences).where(PhishAudiences.source == "entra").where(PhishAudiences.auto_sync.is_(True)))).scalars().all()
    out = []
    for a in rows:
        last = a.last_sync_at if (a.last_sync_at is None or a.last_sync_at.tzinfo) else a.last_sync_at.replace(tzinfo=UTC)
        if last is None or now - last >= SYNC_EVERY:
            out.append({"audience_id": a.id, **(await sync_audience(db, a))})
    return out


async def count(db, audience_id: int) -> int:
    return (await db.execute(select(func.count(PhishRecipients.id)).where(PhishRecipients.audience_id == audience_id))).scalar() or 0
