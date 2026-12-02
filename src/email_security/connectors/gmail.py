"""Google Workspace (Gmail API) with a service account + domain-wide delegation.

Setup: a service account with a JSON key; in the Admin console → Security → API
controls → Domain-wide delegation, authorise its client id for
    https://www.googleapis.com/auth/gmail.modify
    https://www.googleapis.com/auth/admin.directory.user.readonly
`admin_email` is the Workspace admin impersonated to list users.

Polling, per mailbox (token minted with sub=<mailbox>):
    first run:  users.getProfile → historyId, then messages.list q="in:inbox after:<epoch>"
    afterwards: users.history.list startHistoryId=… historyTypes=messageAdded labelId=INBOX
    each new id: messages.get format=full (headers, text/html parts, attachment metadata)
A 404 on history (too old) falls back to a fresh list.

Actions (users.messages.modify / trash / untrash): quarantine = add the
"GuardLynx-Quarantine" label and remove INBOX; junk = add SPAM, remove INBOX;
delete = trash; release = untrash if needed, add INBOX, remove SPAM + quarantine
label; tag = add "GuardLynx-Flagged".
"""
from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Optional
from urllib.parse import quote

import httpx
import jwt as pyjwt

from email_security import mailparse as mp
from email_security.connectors.base import ConnectorError, error_text, request, utcnow

GMAIL = "https://gmail.googleapis.com/gmail/v1"
DIRECTORY = "https://admin.googleapis.com/admin/directory/v1"
TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPE_GMAIL = "https://www.googleapis.com/auth/gmail.modify"
SCOPE_DIR = "https://www.googleapis.com/auth/admin.directory.user.readonly"
QUARANTINE_LABEL = "GuardLynx-Quarantine"
TAG_LABEL = "GuardLynx-Flagged"


def _b64(data: Optional[str]) -> str:
    if not data:
        return ""
    try:
        return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)).decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return ""


def _walk(part: dict, out: dict):
    mime = (part.get("mimeType") or "").lower()
    body = part.get("body") or {}
    fname = part.get("filename") or ""
    if fname or body.get("attachmentId"):
        hdrs = mp.header_list(part.get("headers"))
        disp = (mp.hget(hdrs, "Content-Disposition") or "").lower()
        if fname and not (mime.startswith("image/") and "inline" in disp):
            out["attachments"].append({"name": fname, "content_type": mime, "size": body.get("size")})
    elif mime == "text/plain" and body.get("data"):
        out["text"].append(_b64(body["data"]))
    elif mime == "text/html" and body.get("data"):
        out["html"].append(_b64(body["data"]))
    for p in part.get("parts") or []:
        _walk(p, out)


class GmailConnector:
    kind = "gmail"

    def __init__(self, config: dict, secrets: dict, state: dict, client: httpx.AsyncClient):
        self.cfg = config or {}
        self.state = state if state is not None else {}
        self.client = client
        sa = (secrets or {}).get("service_account")
        if isinstance(sa, str):
            try:
                sa = json.loads(sa)
            except ValueError as e:
                raise ConnectorError("service account key is not valid JSON") from e
        if not isinstance(sa, dict) or not sa.get("client_email") or not sa.get("private_key"):
            raise ConnectorError("a service-account JSON key (client_email + private_key) is required")
        self.sa = sa
        self._tokens: dict[tuple, tuple[str, float]] = {}
        self._labels: dict[str, dict] = {}

    # ── auth ────────────────────────────────────────────────────────────
    async def _token(self, subject: str, scope: str) -> str:
        key = (subject, scope)
        tok = self._tokens.get(key)
        if tok and time.monotonic() < tok[1] - 60:
            return tok[0]
        now = int(time.time())
        claims = {"iss": self.sa["client_email"], "sub": subject, "scope": scope,
                  "aud": self.sa.get("token_uri") or TOKEN_URL, "iat": now, "exp": now + 3600}
        try:
            assertion = pyjwt.encode(claims, self.sa["private_key"], algorithm="RS256",
                                     headers={"kid": self.sa.get("private_key_id")} if self.sa.get("private_key_id") else None)
        except Exception as e:  # noqa: BLE001
            raise ConnectorError(f"cannot sign with the service-account key: {e}") from e
        r = await request(self.client, "POST", TOKEN_URL, data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion})
        if r.status_code != 200:
            hint = ""
            if "unauthorized_client" in r.text:
                hint = (" — authorise the service account's client id for domain-wide delegation with the "
                        "gmail.modify and admin.directory.user.readonly scopes")
            raise ConnectorError(f"Google token for {subject} failed — {error_text(r)}{hint}")
        j = r.json()
        self._tokens[key] = (j["access_token"], time.monotonic() + int(j.get("expires_in", 3600)))
        return j["access_token"]

    async def _call(self, subject: str, method: str, url: str, scope: str = SCOPE_GMAIL, **kw) -> dict:
        if not url.startswith("http"):
            url = GMAIL + url
        r = await request(self.client, method, url,
                          headers={"Authorization": f"Bearer {await self._token(subject, scope)}"}, **kw)
        if r.status_code >= 400:
            raise ConnectorError(f"Gmail {method} {url.split('?')[0].replace(GMAIL, '').replace(DIRECTORY, '')} "
                                 f"({subject}): {error_text(r)}", )
        return r.json() if r.content else {}

    # ── mailboxes ───────────────────────────────────────────────────────
    async def mailboxes(self) -> list[str]:
        listed = [m.strip().lower() for m in (self.cfg.get("mailboxes") or []) if m and m.strip()]
        if listed and not self.cfg.get("all_users"):
            return listed
        admin = self.cfg.get("admin_email")
        if not admin:
            raise ConnectorError("admin_email is required to list users (or list the mailboxes to monitor)")
        out: list[str] = []
        token = None
        cap = int(self.cfg.get("max_mailboxes") or 1000)
        while len(out) < cap:
            q = f"{DIRECTORY}/users?customer={quote(self.cfg.get('customer') or 'my_customer')}&maxResults=500" \
                f"&projection=basic&viewType=admin_view"
            if self.cfg.get("domain"):
                q += f"&domain={quote(self.cfg['domain'])}"
            if token:
                q += f"&pageToken={quote(token)}"
            j = await self._call(admin, "GET", q, scope=SCOPE_DIR)
            for u in j.get("users", []):
                if u.get("suspended") or u.get("archived") or not u.get("primaryEmail"):
                    continue
                out.append(u["primaryEmail"].lower())
            token = j.get("nextPageToken")
            if not token:
                break
        return out[:cap]

    async def test(self) -> dict:
        boxes = await self.mailboxes()
        detail = f"service account OK; {len(boxes)} mailbox(es) in scope"
        if boxes:
            p = await self._call(boxes[0], "GET", "/users/me/profile")
            detail += f"; {p.get('emailAddress')} holds {p.get('messagesTotal', '?')} message(s)"
        return {"ok": True, "detail": detail, "mailboxes": boxes[:20], "mailbox_count": len(boxes)}

    # ── polling ─────────────────────────────────────────────────────────
    async def _list_recent(self, mb: str, limit: int) -> list[str]:
        hours = int(self.cfg.get("initial_lookback_hours") or 24)
        after = int((utcnow() - timedelta(hours=hours)).timestamp())
        ids: list[str] = []
        token = None
        while len(ids) < limit:
            url = f"/users/me/messages?q={quote(f'in:inbox after:{after}')}&maxResults=100"
            if token:
                url += f"&pageToken={quote(token)}"
            j = await self._call(mb, "GET", url)
            ids += [m["id"] for m in j.get("messages", [])]
            token = j.get("nextPageToken")
            if not token:
                break
        return ids[:limit]

    async def poll(self, max_messages: int = 300) -> list[dict]:
        out: list[dict] = []
        hist = self.state.setdefault("history", {})
        boxes = await self.mailboxes()
        self.state["mailbox_count"] = len(boxes)
        for mb in boxes:
            if len(out) >= max_messages:
                break
            room = max_messages - len(out)
            ids: list[str] = []
            start = hist.get(mb)
            if start:
                token = None
                try:
                    while True:
                        url = f"/users/me/history?startHistoryId={quote(str(start))}&historyTypes=messageAdded&labelId=INBOX"
                        if token:
                            url += f"&pageToken={quote(token)}"
                        j = await self._call(mb, "GET", url)
                        for h in j.get("history", []):
                            for a in h.get("messagesAdded", []):
                                mid = (a.get("message") or {}).get("id")
                                if mid and mid not in ids:
                                    ids.append(mid)
                        if j.get("historyId"):
                            hist[mb] = str(j["historyId"])
                        token = j.get("nextPageToken")
                        if not token:
                            break
                except ConnectorError as e:
                    if "HTTP 404" not in str(e):
                        raise
                    start = None          # history expired → resync below
            if not start:
                prof = await self._call(mb, "GET", "/users/me/profile")
                ids = await self._list_recent(mb, room)
                hist[mb] = str(prof.get("historyId"))
            for mid in ids[:room]:
                try:
                    out.append(await self.fetch(mb, mid))
                except ConnectorError as e:
                    if "HTTP 404" in str(e):
                        continue
                    raise
        return out

    async def fetch(self, mailbox: str, mid: str) -> dict:
        m = await self._call(mailbox, "GET", f"/users/me/messages/{quote(mid)}?format=full")
        return self.normalize(mailbox, m)

    @staticmethod
    def normalize(mailbox: str, m: dict) -> dict:
        payload = m.get("payload") or {}
        headers = mp.header_list(payload.get("headers"))
        parts = {"text": [], "html": [], "attachments": []}
        _walk(payload, parts)
        html = "\n".join(parts["html"]) or None
        text = "\n".join(parts["text"]) or (mp.html_to_text(html) if html else "")
        name, addr = mp.split_addr(mp.hget(headers, "From"))
        rcpts = mp.split_addrs(", ".join(filter(None, [mp.hget(headers, "To"), mp.hget(headers, "Cc")])))
        reply = mp.split_addrs(mp.hget(headers, "Reply-To"))
        try:
            when = datetime.fromtimestamp(int(m.get("internalDate")) / 1000, tz=timezone.utc)
        except (TypeError, ValueError):
            try:
                when = parsedate_to_datetime(mp.hget(headers, "Date"))
            except (TypeError, ValueError):
                when = None
        labels = m.get("labelIds") or []
        return {
            "source": "gmail", "mailbox": mailbox, "provider_id": m.get("id"),
            "internet_message_id": mp.hget(headers, "Message-ID") or mp.hget(headers, "Message-Id"),
            "received_at": when, "sender": addr, "sender_name": name, "reply_to": reply[0] if reply else None,
            "return_path": mp.split_addr(mp.hget(headers, "Return-Path"))[1] or None,
            "recipients": rcpts or [mailbox], "subject": mp.decode_mime(mp.hget(headers, "Subject")),
            "snippet": m.get("snippet") or "", "headers": [[k, v] for k, v in headers], "body_html": html,
            "body_text": text, "attachments": parts["attachments"],
            "folder": "Spam" if "SPAM" in labels else "Inbox" if "INBOX" in labels else None,
        }

    # ── actions ─────────────────────────────────────────────────────────
    async def _label(self, mailbox: str, name: str) -> str:
        cache = self.state.setdefault("labels", {}).setdefault(mailbox, {})
        if cache.get(name):
            return cache[name]
        j = await self._call(mailbox, "GET", "/users/me/labels")
        lid = next((x["id"] for x in j.get("labels", []) if x.get("name") == name), None)
        if not lid:
            lid = (await self._call(mailbox, "POST", "/users/me/labels", json={
                "name": name, "labelListVisibility": "labelShow", "messageListVisibility": "show"}))["id"]
        cache[name] = lid
        return lid

    async def apply(self, action: str, mailbox: str, provider_id: str, verdict: Optional[str] = None) -> dict:
        if action in ("deliver", "none", None):
            return {"provider_id": provider_id, "folder": None}
        base = f"/users/me/messages/{quote(provider_id)}"
        if action == "tag":
            await self._call(mailbox, "POST", f"{base}/modify", json={"addLabelIds": [await self._label(mailbox, TAG_LABEL)]})
            return {"provider_id": provider_id, "folder": None}
        if action == "quarantine":
            q = await self._label(mailbox, self.cfg.get("quarantine_label") or QUARANTINE_LABEL)
            await self._call(mailbox, "POST", f"{base}/modify", json={"addLabelIds": [q], "removeLabelIds": ["INBOX"]})
            return {"provider_id": provider_id, "folder": self.cfg.get("quarantine_label") or QUARANTINE_LABEL}
        if action == "junk":
            await self._call(mailbox, "POST", f"{base}/modify", json={"addLabelIds": ["SPAM"], "removeLabelIds": ["INBOX"]})
            return {"provider_id": provider_id, "folder": "Spam"}
        if action == "delete":
            await self._call(mailbox, "POST", f"{base}/trash")
            return {"provider_id": provider_id, "folder": "Trash"}
        if action == "release":
            m = await self._call(mailbox, "GET", f"{base}?format=minimal")
            if "TRASH" in (m.get("labelIds") or []):
                await self._call(mailbox, "POST", f"{base}/untrash")
            q = await self._label(mailbox, self.cfg.get("quarantine_label") or QUARANTINE_LABEL)
            await self._call(mailbox, "POST", f"{base}/modify",
                             json={"addLabelIds": ["INBOX"], "removeLabelIds": ["SPAM", q]})
            return {"provider_id": provider_id, "folder": "Inbox"}
        raise ConnectorError(f"unsupported action {action}")
