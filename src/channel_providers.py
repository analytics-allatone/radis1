import time
import base64
from typing import Optional
import json
import ssl
import asyncio
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication
from urllib.parse import urlparse, parse_qs, unquote
# import logging
# logger = logging.getLogger("uvicorn.error")
import httpx
from datetime import timezone


# ═══════════════════════════════ Gmail (SMTP) ═══════════════════════════════
def _smtp_login_sync(host, port, user, password):
    with smtplib.SMTP(host, port, timeout=15) as s:
        s.starttls(context=ssl.create_default_context())
        s.login(user, password)


def _smtp_send_sync(host, port, user, password, sender, recipient, subject, body):
    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = recipient
    with smtplib.SMTP(host, port, timeout=20) as s:
        s.starttls(context=ssl.create_default_context())
        s.login(user, password)
        s.send_message(msg)


def _smtp_send_with_attachment_sync(host, port, user, password, sender, recipient,
                                    subject, body, attachment_bytes, attachment_filename):
    # size_mb = len(attachment_bytes) / (1024 * 1024)
    # logger.info(
        # f"Preparing email with attachment: {attachment_filename} ({size_mb:.2f} MB)"
    # )
    print(
        f"[GMAIL] Attachment: {attachment_filename}, "
        f"size={len(attachment_bytes)} bytes "
        f"({len(attachment_bytes) / (1024 * 1024):.2f} MB)")                                   
    msg = MIMEMultipart()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = recipient
    msg.attach(MIMEText(body, "plain", "utf-8"))
    part = MIMEApplication(attachment_bytes, _subtype="pdf")
    part.add_header("Content-Disposition", "attachment", filename=attachment_filename)
    msg.attach(part)
    print("[GMAIL] Connecting to smtp.gmail.com:587")
                                        
    # logger.info(f"Connecting to SMTP server at {host}:{port}")
    try:
        
        with smtplib.SMTP(host, port, timeout=120) as s:
            s.starttls(context=ssl.create_default_context())
            s.login(user, password)
            print("[GMAIL] SMTP login successful")
            print("[GMAIL] Sending message with attachment...")

            # logger.info(f"Sending email to {recipient}...")
            s.send_message(msg)
            print("[GMAIL] Message sent successfully")
            # logger.info("Email sent successfully")

    except smtplib.SMTPException as e:
        print(f"Failed to send email via SMTP: {str(e)}")
        # logger.error(f"Failed to send email via SMTP: {str(e)}")
        raise

async def verify_gmail(creds: dict) -> str:
    await asyncio.to_thread(_smtp_login_sync, "smtp.gmail.com", 587,
                            creds["email"], creds["password"])
    return creds["email"]


async def send_gmail(creds: dict, recipient: str, subject: str, body: str) -> None:
    await asyncio.to_thread(_smtp_send_sync, "smtp.gmail.com", 587,
                            creds["email"], creds["password"], creds["email"],
                            recipient, subject, body)


async def send_gmail_with_attachment(creds: dict, recipient: str, subject: str, body: str,
                                     attachment_bytes: bytes, attachment_filename: str) -> None:
    await asyncio.to_thread(_smtp_send_with_attachment_sync, "smtp.gmail.com", 587,
                            creds["email"], creds["password"], creds["email"], recipient,
                            subject, body, attachment_bytes, attachment_filename)


# ═══════════════════ HTML send (v9.21.0 phishing simulation) ═══════════════
# Plain-text senders above are for alerts. A simulated phishing email is HTML (it carries a tracked
# link and an open pixel) and sets an X-RADIS-Phishing-Simulation header so the organisation's own
# inbox security can tell a drill apart from a real attack. Only the two real e-mail channels.
def _smtp_send_html_sync(host, port, user, password, sender, from_name, recipient, subject, html, headers):
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = f"{from_name} <{sender}>" if from_name else sender
    msg["To"] = recipient
    for k, v in (headers or {}).items():
        msg[k] = str(v)
    msg.attach(MIMEText("This message requires an HTML-capable mail client.", "plain", "utf-8"))
    msg.attach(MIMEText(html, "html", "utf-8"))
    with smtplib.SMTP(host, port, timeout=30) as s:
        s.starttls(context=ssl.create_default_context())
        s.login(user, password)
        s.send_message(msg)


async def send_gmail_html(creds: dict, recipient: str, subject: str, html: str,
                          from_name: str = "", headers: Optional[dict] = None) -> None:
    await asyncio.to_thread(_smtp_send_html_sync, "smtp.gmail.com", 587,
                            creds["email"], creds["password"], creds["email"],
                            from_name, recipient, subject, html, headers)


# ═══════════════════ Outlook / Microsoft 365 — GRAPH API (OAuth) ═══════════
# creds = {"tenant_id", "client_id", "client_secret", "sender_email"}
_graph_token_cache: dict = {}   # keyed by client_id, so multiple accounts don't clash
async def _graph_token(creds: dict) -> str:
    key = creds["client_id"]
    cached = _graph_token_cache.get(key)
    if cached and time.time() < cached["exp"] - 60:
        return cached["val"] 
    url = f"https://login.microsoftonline.com/{creds['tenant_id']}/oauth2/v2.0/token"
    data = {
        "client_id": creds["client_id"],
        "client_secret": creds["client_secret"],
        "scope": "https://graph.microsoft.com/.default",
        "grant_type": "client_credentials",
    }
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(url, data=data)
        if r.status_code != 200:
            raise RuntimeError(f"Graph auth failed: {r.text[:200]}")
        j = r.json()
    _graph_token_cache[key] = {"val": j["access_token"],
                               "exp": time.time() + int(j.get("expires_in", 3600))}
    return j["access_token"] 
async def verify_outlook365(creds: dict) -> str:
    for f in ("tenant_id", "client_id", "client_secret", "sender_email"):
        if not creds.get(f):
            raise RuntimeError(f"Missing field: {f}")
    try:
        _graph_token_cache.pop(creds["client_id"], None)   # a test always asks Microsoft again: permissions may just have changed
        token = await _graph_token(creds)   # raises RuntimeError itself if auth fails
    except RuntimeError:
        raise
    except Exception as e:
        raise RuntimeError(f"Could not obtain Graph token: {e}")
    # v9.6.7: signing in is not the right to send. The token lists the app's application permissions
    # ("roles"); without Mail.Send every send is refused with 403, so the test says so now.
    roles = graph_token_roles(token)
    if roles is not None and "Mail.Send" not in roles:
        raise RuntimeError("Signed in to Microsoft 365, but the app has no permission to send mail: add Mail.Send as an "
                           "APPLICATION permission (API permissions -> Microsoft Graph -> Application permissions) and grant admin "
                           "consent. The app currently has: " + (", ".join(sorted(roles)) or "no application permissions") + ".")
    return creds["sender_email"]


def graph_token_roles(token) -> Optional[list]:
    """The application permissions inside a Graph access token (its `roles` claim); None when the token
    cannot be read. The token is not verified here - Microsoft does that; this only reads what it grants."""
    try:
        import base64 as _b64
        import json as _json
        part = str(token).split(".")[1]
        part += "=" * (-len(part) % 4)
        claims = _json.loads(_b64.urlsafe_b64decode(part.encode()))
        roles = claims.get("roles")
        return [str(x) for x in roles] if isinstance(roles, list) else []
    except Exception:                                           # noqa: BLE001
        return None

def _graph_mail_payload(sender_email, recipient, subject, body, attachment_bytes=None,
                        attachment_filename=None):
    msg = {
        "subject": subject,
        "body": {"contentType": "Text", "content": body},
        "toRecipients": [{"emailAddress": {"address": recipient}}],
    }
    if attachment_bytes is not None:
        msg["attachments"] = [{
            "@odata.type": "#microsoft.graph.fileAttachment",
            "name": attachment_filename,
            "contentType": "application/pdf",
            "contentBytes": base64.b64encode(attachment_bytes).decode(),
        }]
    return {"message": msg, "saveToSentItems": False} 
GRAPH_SEND_HINTS = {
    "ErrorAccessDenied": "the app may not send as this mailbox: Mail.Send must be an APPLICATION permission with admin consent "
                         "(API permissions -> Microsoft Graph -> Application permissions -> Mail.Send -> Grant admin consent), "
                         "and an Exchange application access policy must not exclude the mailbox",
    "Authorization_RequestDenied": "Mail.Send (Application) is missing or has no admin consent on the app registration",
    "MailboxNotEnabledForRESTAPI": "the sender has no Exchange Online mailbox (it needs a licence, or use a shared mailbox)",
    "ErrorInvalidUser": "the sender address is not a mailbox in this tenant",
    "ResourceNotFound": "the sender address is not a user or mailbox in this tenant",
    "InvalidAuthenticationToken": "the sign-in token was refused: check the tenant id, client id and client secret (and that the secret has not expired)",
}


def graph_error(status: int, text: str, sender: str) -> str:
    """Microsoft Graph's own reason for a refused sendMail, in one line with what to change (v9.6.7:
    the message used to be only 'Client error 403 Forbidden for url ...')."""
    code = msg = ""
    try:
        import json as _json
        e = (_json.loads(text) or {}).get("error") or {}
        code, msg = str(e.get("code") or ""), str(e.get("message") or "")
    except ValueError:
        msg = (text or "")[:200]
    hint = GRAPH_SEND_HINTS.get(code) or ("the app registration lacks the Mail.Send application permission or its admin consent" if status == 403 else "")
    out = f"Microsoft 365 refused to send as {sender} (HTTP {status}{', ' + code if code else ''})"
    if msg:
        out += f": {msg[:300]}"
    return out + (f" - {hint}" if hint else "")


def _graph_check(r, sender: str, client_id: Optional[str] = None) -> None:
    if r.status_code >= 400:
        if r.status_code in (401, 403) and client_id:
            _graph_token_cache.pop(client_id, None)          # the next attempt signs in again (new permissions take effect)
        raise RuntimeError(graph_error(r.status_code, r.text, sender))


async def send_outlook365(creds: dict, recipient: str, subject: str, body: str) -> None:
    token = await _graph_token(creds)
    url = f"https://graph.microsoft.com/v1.0/users/{creds['sender_email']}/sendMail"
    payload = _graph_mail_payload(creds["sender_email"], recipient, subject, body)
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(url, headers={"Authorization": f"Bearer {token}"}, json=payload)
        _graph_check(r, creds["sender_email"], creds.get("client_id"))   # 202 Accepted on success 
async def send_outlook365_with_attachment(creds: dict, recipient: str, subject: str, body: str,
                                          attachment_bytes: bytes, attachment_filename: str) -> None:
    token = await _graph_token(creds)
    url = f"https://graph.microsoft.com/v1.0/users/{creds['sender_email']}/sendMail"
    payload = _graph_mail_payload(creds["sender_email"], recipient, subject, body,
                                  attachment_bytes, attachment_filename)
    async with httpx.AsyncClient(timeout=60) as c:
        r = await c.post(url, headers={"Authorization": f"Bearer {token}"}, json=payload)
        _graph_check(r, creds["sender_email"], creds.get("client_id"))

async def send_outlook365_html(creds: dict, recipient: str, subject: str, html: str,
                               from_name: str = "", headers: Optional[dict] = None) -> None:
    token = await _graph_token(creds)
    url = f"https://graph.microsoft.com/v1.0/users/{creds['sender_email']}/sendMail"
    msg = {
        "subject": subject,
        "body": {"contentType": "HTML", "content": html},
        "toRecipients": [{"emailAddress": {"address": recipient}}],
    }
    if from_name:
        msg["from"] = {"emailAddress": {"address": creds["sender_email"], "name": from_name}}
    if headers:
        msg["internetMessageHeaders"] = [{"name": k, "value": str(v)} for k, v in headers.items()]
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(url, headers={"Authorization": f"Bearer {token}"},
                         json={"message": msg, "saveToSentItems": False})
        _graph_check(r, creds["sender_email"], creds.get("client_id"))


async def list_outlook365_messages(creds: dict, mailbox: str, since, top: int = 50) -> list:
    """v9.24.0: the messages that arrived in a mailbox's inbox since `since` (oldest first; id, subject, from,
    receivedDateTime, body). The app needs the application permission Mail.Read for that mailbox. Used by the
    phishing-simulation report mailbox."""
    token = await _graph_token(creds)
    url = f"https://graph.microsoft.com/v1.0/users/{mailbox}/mailFolders/inbox/messages"
    params = {"$filter": f"receivedDateTime ge {since.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}", "$orderby": "receivedDateTime asc",
              "$top": str(top), "$select": "id,subject,from,receivedDateTime,body"}
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.get(url, headers={"Authorization": f"Bearer {token}"}, params=params)
        if r.status_code >= 400:
            if r.status_code in (401, 403):
                _graph_token_cache.pop(creds.get("client_id"), None)
                raise RuntimeError(f"Microsoft 365 refused to read {mailbox} (HTTP {r.status_code}): the app needs the application permission "
                                   "Mail.Read with admin consent, and an Exchange application access policy must not exclude this mailbox")
            raise RuntimeError(f"Microsoft 365 could not list the messages of {mailbox} (HTTP {r.status_code}): {r.text[:200]}")
        return [m for m in (r.json().get("value") or []) if isinstance(m, dict)]


# ═══════════════════════════════ Telegram ═══════════════════════════════════
async def verify_telegram(creds: dict) -> str:
    token = creds["bot_token"]
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.get(f"https://api.telegram.org/bot{token}/getMe")
    j = r.json()
    if not j.get("ok"):
        raise RuntimeError(j.get("description", "Invalid bot token"))
    return "@" + j["result"]["username"]


async def send_telegram(creds: dict, recipient: str, subject: str, body: str) -> None:
    token = creds["bot_token"]
    text = f"{subject}\n\n{body}" if subject else body
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.post(f"https://api.telegram.org/bot{token}/sendMessage",
                         json={"chat_id": recipient, "text": text})
        r.raise_for_status()


async def send_telegram_with_attachment(creds: dict, recipient: str, subject: str, body: str,
                                        attachment_bytes: bytes, attachment_filename: str) -> None:
    token = creds["bot_token"]
    caption = f"{subject}\n\n{body}" if subject else body
    files = {"document": (attachment_filename, attachment_bytes, "application/pdf")}
    data = {"chat_id": recipient, "caption": caption[:1024]}
    async with httpx.AsyncClient(timeout=60) as c:
        r = await c.post(f"https://api.telegram.org/bot{token}/sendDocument",
                         data=data, files=files)
        r.raise_for_status()


# ═══════════════════════════ WhatsApp (Twilio) ═══════════════════════════════
async def verify_whatsapp(creds: dict) -> str:
    sid, token = creds["account_sid"], creds["auth_token"]
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}.json"
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.get(url, auth=(sid, token))
    if r.status_code != 200:
        raise RuntimeError("Invalid Twilio Account SID / Auth Token")
    return creds.get("from_number", sid)


async def send_whatsapp(creds: dict, recipient: str, subject: str, body: str) -> None:
    sid, token = creds["account_sid"], creds["auth_token"]
    from_num = creds["from_number"]
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
    data = {
        "From": from_num if from_num.startswith("whatsapp:") else f"whatsapp:{from_num}",
        "To": recipient if recipient.startswith("whatsapp:") else f"whatsapp:{recipient}",
        "Body": body[:1500],
    }
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(url, data=data, auth=(sid, token))
        r.raise_for_status()


# ═══════════════════════════════ SMS (Twilio) ════════════════════════════════
async def verify_sms(creds: dict) -> str:
    return await verify_whatsapp(creds)


async def send_sms(creds: dict, recipient: str, subject: str, body: str) -> None:
    sid, token = creds["account_sid"], creds["auth_token"]
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
    data = {"From": creds["from_number"], "To": recipient, "Body": body[:1500]}
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(url, data=data, auth=(sid, token))
        r.raise_for_status()


# ═══════════════════ Teams — Graph API (delegated, refresh token) ═════════
_teams_token_cache: dict = {}


async def _teams_token(creds: dict) -> str:
    key = creds["client_id"]
    cached = _teams_token_cache.get(key)
    if cached and time.time() < cached["exp"] - 60:
        return cached["val"]

    url = f"https://login.microsoftonline.com/{creds['tenant_id']}/oauth2/v2.0/token"
    data = {
        "client_id": creds["client_id"],
        "grant_type": "refresh_token",
        "refresh_token": creds["refresh_token"],
        "scope": "offline_access ChannelMessage.Send",
    }
    if creds.get("client_secret"):
        data["client_secret"] = creds["client_secret"]
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(url, data=data)
        if r.status_code != 200:
            raise RuntimeError(f"Teams token refresh failed: {r.text[:200]}")
        j = r.json()
    _teams_token_cache[key] = {"val": j["access_token"],
                              "exp": time.time() + int(j.get("expires_in", 3600))}
    # Microsoft may rotate the refresh_token — keep the latest one in creds for
    # the caller to persist back to the DB if it changed.
    if j.get("refresh_token"):
        creds["refresh_token"] = j["refresh_token"]
    return j["access_token"]


def parse_teams_link(value: str):
    """Extract (team_id, channel_id) from a Teams deep-link, or from
    'team_id|channel_id'."""
    if value and value.strip().startswith("http"):
        p = urlparse(value)
        parts = p.path.split("/")
        channel_id = unquote(parts[parts.index("channel") + 1]) if "channel" in parts else None
        team_id = parse_qs(p.query).get("groupId", [None])[0]
    elif "|" in (value or ""):
        team_id, channel_id = value.split("|", 1)
    else:
        team_id = channel_id = None
    if not (team_id and channel_id):
        raise RuntimeError("Could not extract team-id/channel-id from the Teams value")
    return team_id, channel_id


async def verify_teams(creds: dict) -> str:
    for f in ("tenant_id", "client_id", "refresh_token"):
        if not creds.get(f):
            raise RuntimeError(f"Missing field: {f}")
    token = await _teams_token(creds)
    # Don't call /v1.0/me — it needs User.Read/profile scope which we never
    # request (we only ask for ChannelMessage.Send). Instead decode the JWT's
    # own payload locally to confirm it's a real token and show who it's for.
    try:
        payload_b64 = token.split(".")[1]
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded))
        who = claims.get("upn") or claims.get("unique_name") or claims.get("preferred_username")
    except Exception:
        who = None
    if not who:
        raise RuntimeError("Got a token but could not read identity from it — token may be malformed")
    return who

async def send_teams(creds: dict, recipient: str, subject: str, body: str) -> None:
    """`recipient` = the Teams deep-link (or 'team_id|channel_id') identifying
    WHICH channel to post into — this is the CommunicationChannel row's value."""
    team_id, channel_id = parse_teams_link(recipient)
    token = await _teams_token(creds)
    url = f"https://graph.microsoft.com/v1.0/teams/{team_id}/channels/{channel_id}/messages"
    text = f"{subject}\n\n{body}" if subject else body
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(url, headers={"Authorization": f"Bearer {token}"},
                         json={"body": {"content": text}})
        r.raise_for_status()   # 201 Created


# ═══════════════════════════════ Jira ════════════════════════════════════════
def _jira_auth(creds: dict):
    return (creds["email"], creds["api_token"])


async def verify_jira(creds: dict) -> str:
    base = creds["base_url"].rstrip("/")
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.get(f"{base}/rest/api/3/myself", auth=_jira_auth(creds))
        if r.status_code == 401:
            raise RuntimeError("Invalid Jira email / API token")
        r.raise_for_status()
        who = r.json().get("displayName", creds["email"])
        pr = await c.get(f"{base}/rest/api/3/project/{creds['project_key']}", auth=_jira_auth(creds))
        if pr.status_code == 404:
            raise RuntimeError(f"Project key '{creds['project_key']}' not found")
        pr.raise_for_status()
    return f"{who} @ {creds['project_key']}"


async def send_jira(creds: dict, recipient: str, subject: str, body: str) -> None:
    base = creds["base_url"].rstrip("/")
    payload = {"fields": {
        "project": {"key": creds["project_key"]},
        "summary": subject or "Security Alert",
        "description": {"type": "doc", "version": 1,
                        "content": [{"type": "paragraph",
                                    "content": [{"type": "text", "text": body}]}]},
        "issuetype": {"name": "Task"},
    }}
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(f"{base}/rest/api/3/issue", json=payload, auth=_jira_auth(creds))
        r.raise_for_status()


# ═══════════════ Webhooks: Slack / Discord (no account needed) ══════════════
async def send_slack_webhook(webhook_url: str, text: str) -> None:
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.post(webhook_url, json={"text": text})
        r.raise_for_status()


async def send_discord_webhook(webhook_url: str, text: str) -> None:
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.post(webhook_url, json={"content": text})
        r.raise_for_status()


# ═══════════════════════════ registries ═════════════════════════════════════
VERIFY = {
    "gmail": verify_gmail, "outlook365": verify_outlook365,
    "telegram": verify_telegram, "whatsapp": verify_whatsapp, "sms": verify_sms,
    "jira": verify_jira, "teams": verify_teams,
}

SEND = {
    "gmail": send_gmail, "outlook365": send_outlook365,
    "telegram": send_telegram, "whatsapp": send_whatsapp, "sms": send_sms,
    "jira": send_jira, "teams": send_teams,
}

REQUIRED_FIELDS = {
    "gmail": ["email", "password"],
    "outlook365": ["tenant_id", "client_id", "client_secret", "sender_email"],
    "telegram": ["bot_token"],
    "whatsapp": ["account_sid", "auth_token", "from_number"],
    "sms": ["account_sid", "auth_token", "from_number"],
    "jira": ["base_url", "email", "api_token", "project_key"],
    "teams": ["tenant_id", "client_id", "refresh_token"],
}

# v9.21.0: HTML send for phishing-simulation email — fn(creds, recipient, subject, html, from_name, headers)
SEND_HTML = {
    "gmail": send_gmail_html,
    "outlook365": send_outlook365_html,
}

# Channels that can send a file directly: fn(creds, recipient, subject, body, bytes, filename)
SEND_WITH_ATTACHMENT = {
    "gmail": send_gmail_with_attachment,
    "outlook365": send_outlook365_with_attachment,
    "telegram": send_telegram_with_attachment,
}
