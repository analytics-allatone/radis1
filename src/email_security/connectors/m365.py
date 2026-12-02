"""Microsoft 365 / Exchange Online through Microsoft Graph (v1.0).

App registration (client credentials): tenant id, client id, client secret.
Application permissions (admin consent): Mail.ReadWrite, User.Read.All.

Polling: per mailbox, a delta query on the Inbox
    GET /users/{id}/mailFolders/inbox/messages/delta  → @odata.deltaLink kept in state
then each new message in full ($select incl. internetMessageHeaders + body) and its
attachment metadata. Every request sends Prefer: IdType="ImmutableId" so a message
keeps its id when we move it (quarantine → release).

Actions: move to Junk Email / the "GuardLynx Quarantine" folder (created on first
use), soft delete (move to Deleted Items — recoverable), release (move to Inbox),
tag (Outlook category "GuardLynx: <verdict>").
"""
from __future__ import annotations

import time
from datetime import timedelta
from typing import Optional
from urllib.parse import quote as _quote

import httpx

from email_security import mailparse as mp
from email_security.connectors.base import ConnectorError, error_text, parse_dt, request, utcnow

GRAPH = "https://graph.microsoft.com/v1.0"
LOGIN = "https://login.microsoftonline.com"
QUARANTINE_FOLDER = "GuardLynx Quarantine"
MSG_SELECT = ("id,internetMessageId,subject,from,sender,replyTo,toRecipients,ccRecipients,receivedDateTime,"
              "bodyPreview,body,hasAttachments,parentFolderId,internetMessageHeaders,categories")
WELL_KNOWN = {"junk": "junkemail", "delete": "deleteditems", "release": "inbox"}


def quote(s: str) -> str:
    return _quote(s, safe="@")


def _addr(o) -> tuple[str, str]:
    e = (o or {}).get("emailAddress") or {}
    return (e.get("name") or "").strip(), (e.get("address") or "").strip().lower()


class M365Connector:
    kind = "m365"

    def __init__(self, config: dict, secrets: dict, state: dict, client: httpx.AsyncClient):
        self.cfg = config or {}
        self.sec = secrets or {}
        self.state = state if state is not None else {}
        self.client = client
        self._tok: Optional[str] = None
        self._tok_exp = 0.0
        for k in ("tenant_id", "client_id"):
            if not self.cfg.get(k):
                raise ConnectorError(f"{k} is required")
        if not self.sec.get("client_secret"):
            raise ConnectorError("client_secret is required")

    # ── auth + http ─────────────────────────────────────────────────────
    async def _token(self) -> str:
        if self._tok and time.monotonic() < self._tok_exp - 60:
            return self._tok
        r = await request(self.client, "POST", f"{LOGIN}/{self.cfg['tenant_id']}/oauth2/v2.0/token", data={
            "client_id": self.cfg["client_id"], "client_secret": self.sec["client_secret"],
            "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"})
        if r.status_code != 200:
            raise ConnectorError(f"Azure AD token request failed — {error_text(r)}")
        j = r.json()
        self._tok = j["access_token"]
        self._tok_exp = time.monotonic() + int(j.get("expires_in", 3600))
        return self._tok

    async def _call(self, method: str, url: str, **kw) -> dict:
        if not url.startswith("http"):
            url = GRAPH + url
        extra = kw.pop("headers", {})
        prefer = ", ".join(filter(None, ['IdType="ImmutableId"', extra.pop("Prefer", None)]))
        for attempt in (0, 1):
            headers = {"Authorization": f"Bearer {await self._token()}", "Prefer": prefer, **extra}
            r = await request(self.client, method, url, headers=headers, **kw)
            if r.status_code == 401 and attempt == 0:
                self._tok = None
                continue
            if r.status_code >= 400:
                hint = ""
                if r.status_code == 403:
                    hint = " — grant the app Mail.ReadWrite and User.Read.All (application) and admin consent"
                raise ConnectorError(f"Graph {method} {url.split('?')[0].replace(GRAPH, '')}: {error_text(r)}{hint}")
            if r.status_code == 204 or not r.content:
                return {}
            return r.json()
        raise ConnectorError("Graph authentication failed")

    # ── mailboxes ───────────────────────────────────────────────────────
    async def mailboxes(self) -> list[str]:
        listed = [m.strip().lower() for m in (self.cfg.get("mailboxes") or []) if m and m.strip()]
        if listed and not self.cfg.get("all_users"):
            return listed
        out: list[str] = []
        url = "/users?$select=id,mail,userPrincipalName,accountEnabled&$top=999"
        cap = int(self.cfg.get("max_mailboxes") or 1000)
        while url and len(out) < cap:
            j = await self._call("GET", url)
            for u in j.get("value", []):
                if u.get("accountEnabled") is False or not u.get("mail"):
                    continue
                out.append(u["mail"].lower())
            url = j.get("@odata.nextLink")
        return out[:cap]

    async def test(self) -> dict:
        await self._token()
        boxes = await self.mailboxes()
        detail = f"token OK; {len(boxes)} mailbox(es) in scope"
        if boxes:
            j = await self._call("GET", f"/users/{quote(boxes[0])}/mailFolders/inbox?$select=id,displayName,totalItemCount")
            detail += f"; {boxes[0]} inbox has {j.get('totalItemCount', '?')} message(s)"
        return {"ok": True, "detail": detail, "mailboxes": boxes[:20], "mailbox_count": len(boxes)}

    # ── polling ─────────────────────────────────────────────────────────
    async def poll(self, max_messages: int = 300) -> list[dict]:
        out: list[dict] = []
        deltas = self.state.setdefault("delta", {})
        lookback = utcnow() - timedelta(hours=int(self.cfg.get("initial_lookback_hours") or 24))
        boxes = await self.mailboxes()
        self.state["mailbox_count"] = len(boxes)
        for mb in boxes:
            if len(out) >= max_messages:
                break
            url = deltas.get(mb) or (f"/users/{quote(mb)}/mailFolders/inbox/messages/delta"
                                     f"?$select=id,receivedDateTime,subject")
            first_sync = mb not in deltas
            ids: list[str] = []
            while url:
                j = await self._call("GET", url, headers={"Prefer": "odata.maxpagesize=50"})
                for m in j.get("value", []):
                    if "@removed" in m or not m.get("id"):
                        continue
                    rd = parse_dt(m.get("receivedDateTime"))
                    if first_sync and rd and rd < lookback:
                        continue
                    ids.append(m["id"])
                if j.get("@odata.deltaLink"):
                    deltas[mb] = j["@odata.deltaLink"]
                url = j.get("@odata.nextLink")
            for mid in ids[: max(0, max_messages - len(out))]:
                try:
                    out.append(await self.fetch(mb, mid))
                except ConnectorError as e:
                    if "ErrorItemNotFound" in str(e) or "404" in str(e):
                        continue          # moved/deleted between delta and fetch
                    raise
        return out

    async def fetch(self, mailbox: str, mid: str) -> dict:
        m = await self._call("GET", f"/users/{quote(mailbox)}/messages/{quote(mid)}?$select={MSG_SELECT}")
        atts = []
        if m.get("hasAttachments"):
            a = await self._call("GET", f"/users/{quote(mailbox)}/messages/{quote(mid)}/attachments"
                                        f"?$select=id,name,contentType,size,isInline")
            atts = [{"name": x.get("name"), "content_type": x.get("contentType"), "size": x.get("size")}
                    for x in a.get("value", []) if not (x.get("isInline") and (x.get("contentType") or "").startswith("image/"))]
        return self.normalize(mailbox, m, atts)

    @staticmethod
    def normalize(mailbox: str, m: dict, atts: list[dict]) -> dict:
        headers = [[h.get("name"), h.get("value")] for h in (m.get("internetMessageHeaders") or [])]
        name, addr = _addr(m.get("from") or m.get("sender"))
        body = m.get("body") or {}
        html = body.get("content") if (body.get("contentType") or "").lower() == "html" else None
        text = body.get("content") if not html else mp.html_to_text(html)
        rcpts = [_addr(x)[1] for x in (m.get("toRecipients") or []) + (m.get("ccRecipients") or [])]
        reply = [_addr(x)[1] for x in (m.get("replyTo") or [])]
        return {
            "source": "graph", "mailbox": mailbox, "provider_id": m.get("id"),
            "internet_message_id": m.get("internetMessageId"), "received_at": parse_dt(m.get("receivedDateTime")),
            "sender": addr, "sender_name": name, "reply_to": reply[0] if reply else None,
            "return_path": mp.split_addr(mp.hget(mp.header_list(headers), "Return-Path"))[1] or None,
            "recipients": [r for r in rcpts if r] or [mailbox], "subject": m.get("subject") or "",
            "snippet": m.get("bodyPreview") or "", "headers": headers, "body_html": html, "body_text": text or "",
            "attachments": atts, "folder": "Inbox",
        }

    # ── actions ─────────────────────────────────────────────────────────
    async def _quarantine_folder(self, mailbox: str) -> str:
        folders = self.state.setdefault("folders", {})
        if folders.get(mailbox):
            return folders[mailbox]
        name = self.cfg.get("quarantine_folder") or QUARANTINE_FOLDER
        flt = quote(f"displayName eq '{name}'")
        j = await self._call("GET", f"/users/{quote(mailbox)}/mailFolders?$filter={flt}&$select=id,displayName")
        if j.get("value"):
            fid = j["value"][0]["id"]
        else:
            fid = (await self._call("POST", f"/users/{quote(mailbox)}/mailFolders",
                                    json={"displayName": name, "isHidden": False}))["id"]
        folders[mailbox] = fid
        return fid

    async def apply(self, action: str, mailbox: str, provider_id: str, verdict: Optional[str] = None) -> dict:
        """Returns {"provider_id", "folder"}. Raises ConnectorError."""
        if action in ("deliver", "none", None):
            return {"provider_id": provider_id, "folder": None}
        base = f"/users/{quote(mailbox)}/messages/{quote(provider_id)}"
        if action == "tag":
            m = await self._call("GET", f"{base}?$select=categories")
            cats = list(dict.fromkeys((m.get("categories") or []) + [f"GuardLynx: {verdict or 'flagged'}"]))
            await self._call("PATCH", base, json={"categories": cats})
            return {"provider_id": provider_id, "folder": None}
        if action == "quarantine":
            dest, label = await self._quarantine_folder(mailbox), QUARANTINE_FOLDER
        elif action in WELL_KNOWN:
            dest = WELL_KNOWN[action]
            label = {"junkemail": "Junk Email", "deleteditems": "Deleted Items", "inbox": "Inbox"}[dest]
        else:
            raise ConnectorError(f"unsupported action {action}")
        moved = await self._call("POST", f"{base}/move", json={"destinationId": dest})
        return {"provider_id": moved.get("id") or provider_id, "folder": label}
