"""Microsoft 365 (Graph) and Gmail connectors against mocked HTTP
(httpx.MockTransport implementing the documented endpoints):
poll → normalised records → score → quarantine action → release."""
import asyncio
import json
import os
import sys
import base64
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from email_security import connectors as C  # noqa: E402
from email_security.connectors.mailserver import command_for  # noqa: E402
from email_security.scoring import decide_action, score_message  # noqa: E402

ORG = {"org_domains": ["guardlynx.in"]}


def run(coro):
    return asyncio.run(coro)


# ── Microsoft Graph mock ─────────────────────────────────────────────────

class FakeGraph:
    def __init__(self):
        self.folders = {"inbox": "AAMkInbox", "junkemail": "AAMkJunk", "deleteditems": "AAMkDeleted"}
        self.custom = {}            # displayName -> id
        self.loc = {"AAMkMsg1": "AAMkInbox", "AAMkMsg2": "AAMkInbox"}
        self.calls = []
        self.token_requests = 0
        self.categories = {}

    def handler(self, req: httpx.Request) -> httpx.Response:
        url = urlsplit(str(req.url))
        path = unquote(url.path)
        self.calls.append((req.method, path))
        if url.netloc == "login.microsoftonline.com":
            body = parse_qs(req.content.decode())
            assert path == "/tenant-123/oauth2/v2.0/token"
            assert body["grant_type"] == ["client_credentials"]
            assert body["scope"] == ["https://graph.microsoft.com/.default"]
            if body["client_secret"] != ["s3cret"]:
                return httpx.Response(401, json={"error": "invalid_client", "error_description": "AADSTS7000215"})
            self.token_requests += 1
            return httpx.Response(200, json={"access_token": "graph-token", "expires_in": 3599, "token_type": "Bearer"})
        assert req.headers["Authorization"] == "Bearer graph-token"
        assert 'IdType="ImmutableId"' in req.headers.get("Prefer", "")
        mb = "/v1.0/users/rahul@guardlynx.in"
        if path == "/v1.0/users":
            return httpx.Response(200, json={"value": [
                {"id": "u1", "mail": "rahul@guardlynx.in", "accountEnabled": True},
                {"id": "u2", "mail": None, "userPrincipalName": "svc@guardlynx.onmicrosoft.com"}]})
        if path == f"{mb}/mailFolders/inbox":
            return httpx.Response(200, json={"id": "AAMkInbox", "displayName": "Inbox", "totalItemCount": 2})
        if path == f"{mb}/mailFolders/inbox/messages/delta":
            if "deltatoken" in url.query:
                return httpx.Response(200, json={"value": [], "@odata.deltaLink":
                                                 "https://graph.microsoft.com/v1.0/users/rahul@guardlynx.in/mailFolders/inbox/messages/delta?$deltatoken=t2"})
            if "skiptoken" not in url.query:
                return httpx.Response(200, json={"value": [{"id": "AAMkMsg1", "receivedDateTime": "2099-01-01T10:00:00Z"}],
                                                 "@odata.nextLink": "https://graph.microsoft.com/v1.0/users/rahul@guardlynx.in/mailFolders/inbox/messages/delta?$skiptoken=p2"})
            return httpx.Response(200, json={"value": [{"id": "AAMkMsg2", "receivedDateTime": "2099-01-01T10:05:00Z"},
                                                       {"id": "AAMkGone", "@removed": {"reason": "deleted"}}],
                                             "@odata.deltaLink": "https://graph.microsoft.com/v1.0/users/rahul@guardlynx.in/mailFolders/inbox/messages/delta?$deltatoken=t1"})
        if path == f"{mb}/messages/AAMkMsg1" and req.method == "GET":
            return httpx.Response(200, json={
                "id": "AAMkMsg1", "internetMessageId": "<p1@m365-securemail.top>",
                "subject": "Unusual sign-in activity - verify your account",
                "from": {"emailAddress": {"name": "Microsoft 365", "address": "no-reply@m365-securemail.top"}},
                "toRecipients": [{"emailAddress": {"name": "Rahul", "address": "rahul@guardlynx.in"}}],
                "receivedDateTime": "2099-01-01T10:00:00Z", "bodyPreview": "We detected unusual sign-in activity",
                "body": {"contentType": "html", "content":
                         "<p>We detected unusual sign-in activity. Verify your identity.</p>"
                         "<a href='http://185.234.219.12/o365/login.php'>https://login.microsoftonline.com</a>"},
                "hasAttachments": False, "parentFolderId": "AAMkInbox",
                "internetMessageHeaders": [
                    {"name": "Authentication-Results", "value": "spf=softfail smtp.mailfrom=m365-securemail.top; dkim=none; dmarc=none"}]})
        if path == f"{mb}/messages/AAMkMsg2" and req.method == "GET":
            return httpx.Response(200, json={
                "id": "AAMkMsg2", "internetMessageId": "<ok@infosys.com>", "subject": "Notes",
                "from": {"emailAddress": {"name": "Priya", "address": "priya@infosys.com"}},
                "toRecipients": [{"emailAddress": {"address": "rahul@guardlynx.in"}}],
                "receivedDateTime": "2099-01-01T10:05:00Z", "bodyPreview": "notes",
                "body": {"contentType": "text", "content": "Notes attached."}, "hasAttachments": True,
                "internetMessageHeaders": [{"name": "Authentication-Results",
                                            "value": "spf=pass; dkim=pass header.d=infosys.com; dmarc=pass header.from=infosys.com"}]})
        if path == f"{mb}/messages/AAMkMsg2/attachments":
            return httpx.Response(200, json={"value": [
                {"id": "a1", "name": "notes.pdf", "contentType": "application/pdf", "size": 1200, "isInline": False},
                {"id": "a2", "name": "logo.png", "contentType": "image/png", "size": 300, "isInline": True}]})
        if path == f"{mb}/mailFolders" and req.method == "GET":
            name = parse_qs(url.query).get("$filter", [""])[0]
            hit = [{"id": i, "displayName": n} for n, i in self.custom.items() if f"'{n}'" in name]
            return httpx.Response(200, json={"value": hit})
        if path == f"{mb}/mailFolders" and req.method == "POST":
            body = json.loads(req.content)
            self.custom[body["displayName"]] = "AAMkQuarantine"
            return httpx.Response(201, json={"id": "AAMkQuarantine", "displayName": body["displayName"]})
        if path.startswith(f"{mb}/messages/") and path.endswith("/move"):
            mid = path.split("/")[-2]
            dest = json.loads(req.content)["destinationId"]
            self.loc[mid] = self.folders.get(dest, dest)
            return httpx.Response(201, json={"id": mid, "parentFolderId": self.loc[mid]})
        if path.startswith(f"{mb}/messages/") and req.method == "PATCH":
            self.categories[path.split("/")[-1]] = json.loads(req.content)["categories"]
            return httpx.Response(200, json={})
        return httpx.Response(404, json={"error": {"code": "ErrorItemNotFound", "message": path}})


def test_m365_poll_score_quarantine_release():
    g = FakeGraph()

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(g.handler)) as client:
            state = {}
            conn = C.build("m365", {"tenant_id": "tenant-123", "client_id": "app-1", "all_users": True},
                           {"client_secret": "s3cret"}, state, client)
            t = await conn.test()
            assert t["ok"] and t["mailbox_count"] == 1
            msgs = await conn.poll()
            assert [m["provider_id"] for m in msgs] == ["AAMkMsg1", "AAMkMsg2"]
            assert state["delta"]["rahul@guardlynx.in"].endswith("deltatoken=t1")
            phish, ok = msgs
            assert phish["sender"] == "no-reply@m365-securemail.top" and phish["recipients"] == ["rahul@guardlynx.in"]
            assert phish["headers"][0][0] == "Authentication-Results"
            assert ok["attachments"] == [{"name": "notes.pdf", "content_type": "application/pdf", "size": 1200}]

            r1 = score_message(phish, ORG)
            assert r1["verdict"] == "phish"
            assert decide_action(r1) == "quarantine"
            assert score_message(ok, {**ORG, "sender_known": True})["verdict"] == "clean"

            res = await conn.apply("quarantine", "rahul@guardlynx.in", "AAMkMsg1", "phish")
            assert res == {"provider_id": "AAMkMsg1", "folder": "RADIS Quarantine"}
            assert g.loc["AAMkMsg1"] == "AAMkQuarantine"
            assert state["folders"]["rahul@guardlynx.in"] == "AAMkQuarantine"
            # folder is reused, not created twice
            await conn.apply("quarantine", "rahul@guardlynx.in", "AAMkMsg2", "phish")
            assert sum(1 for c in g.calls if c == ("POST", "/v1.0/users/rahul@guardlynx.in/mailFolders")) == 1

            res = await conn.apply("release", "rahul@guardlynx.in", "AAMkMsg1")
            assert res["folder"] == "Inbox" and g.loc["AAMkMsg1"] == "AAMkInbox"
            await conn.apply("junk", "rahul@guardlynx.in", "AAMkMsg2")
            assert g.loc["AAMkMsg2"] == "AAMkJunk"
            await conn.apply("delete", "rahul@guardlynx.in", "AAMkMsg2")
            assert g.loc["AAMkMsg2"] == "AAMkDeleted"           # soft delete: recoverable
            await conn.apply("tag", "rahul@guardlynx.in", "AAMkMsg1", "suspicious")

            # second poll follows the delta link and finds nothing new
            assert await conn.poll() == []
            assert state["delta"]["rahul@guardlynx.in"].endswith("deltatoken=t2")

            bad = C.build("m365", {"tenant_id": "tenant-123", "client_id": "app-1"}, {"client_secret": "wrong"}, {}, client)
            with pytest.raises(C.ConnectorError, match="token request failed"):
                await bad.test()
    run(go())


# ── Gmail mock ───────────────────────────────────────────────────────────

def _key():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()).decode()
    return k.public_key(), pem


def _b64(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


class FakeGmail:
    def __init__(self, pub):
        import jwt
        self.jwt, self.pub = jwt, pub
        self.labels = {"m1": ["INBOX", "UNREAD"], "m2": ["INBOX"]}
        self.user_labels = [{"id": "Label_1", "name": "Work"}]
        self.subjects = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        url = urlsplit(str(req.url))
        path = unquote(url.path)
        q = parse_qs(url.query)
        if url.netloc == "oauth2.googleapis.com":
            body = parse_qs(req.content.decode())
            assert body["grant_type"] == ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
            claims = self.jwt.decode(body["assertion"][0], self.pub, algorithms=["RS256"],
                                     audience="https://oauth2.googleapis.com/token")
            assert claims["iss"] == "guardlynx@proj.iam.gserviceaccount.com"
            self.subjects.append((claims["sub"], claims["scope"]))
            return httpx.Response(200, json={"access_token": f"tok:{claims['sub']}:{claims['scope'].rsplit('/', 1)[-1]}",
                                             "expires_in": 3599})
        auth = req.headers["Authorization"]
        if url.netloc == "admin.googleapis.com":
            assert auth == "Bearer tok:admin@guardlynx.in:admin.directory.user.readonly"
            assert q["customer"] == ["my_customer"]
            return httpx.Response(200, json={"users": [
                {"primaryEmail": "meera@guardlynx.in", "suspended": False},
                {"primaryEmail": "old@guardlynx.in", "suspended": True}]})
        assert auth == "Bearer tok:meera@guardlynx.in:gmail.modify"
        base = "/gmail/v1/users/me"
        if path == f"{base}/profile":
            return httpx.Response(200, json={"emailAddress": "meera@guardlynx.in", "messagesTotal": 812, "historyId": "5000"})
        if path == f"{base}/messages" and req.method == "GET":
            assert q["q"][0].startswith("in:inbox after:")
            return httpx.Response(200, json={"messages": [{"id": "m1", "threadId": "t1"}]})
        if path == f"{base}/history":
            assert q["startHistoryId"] == ["5000"] and q["historyTypes"] == ["messageAdded"]
            return httpx.Response(200, json={"history": [{"id": "5001", "messagesAdded": [{"message": {"id": "m2"}}]}],
                                             "historyId": "5009"})
        if path == f"{base}/messages/m1" and req.method == "GET":
            if q.get("format") == ["minimal"]:
                return httpx.Response(200, json={"id": "m1", "labelIds": self.labels["m1"]})
            return httpx.Response(200, json={
                "id": "m1", "threadId": "t1", "labelIds": self.labels["m1"], "snippet": "Invoice attached",
                "internalDate": "4070908800000",
                "payload": {"mimeType": "multipart/mixed", "headers": [
                    {"name": "From", "value": "Accounts <billing@quick-invoices.biz>"},
                    {"name": "To", "value": "meera@guardlynx.in"},
                    {"name": "Subject", "value": "Invoice INV-20931 overdue"},
                    {"name": "Message-ID", "value": "<x1@quick-invoices.biz>"},
                    {"name": "Authentication-Results", "value": "mx.google.com; spf=pass smtp.mailfrom=quick-invoices.biz; dkim=none; dmarc=none"}],
                    "parts": [
                        {"mimeType": "multipart/alternative", "parts": [
                            {"mimeType": "text/plain", "body": {"size": 40, "data": _b64("Please find the overdue invoice attached.")}},
                            {"mimeType": "text/html", "body": {"size": 60, "data": _b64("<p>Please find the overdue invoice attached.</p>")}}]},
                        {"mimeType": "application/x-msdownload", "filename": "INV-20931.pdf.exe",
                         "body": {"attachmentId": "att-1", "size": 402112}}]}})
        if path == f"{base}/messages/m2" and req.method == "GET":
            return httpx.Response(200, json={"id": "m2", "labelIds": ["INBOX"], "snippet": "hi", "internalDate": "4070908900000",
                                             "payload": {"mimeType": "text/plain", "headers": [
                                                 {"name": "From", "value": "priya@infosys.com"}, {"name": "To", "value": "meera@guardlynx.in"},
                                                 {"name": "Subject", "value": "hello"}],
                                                 "body": {"data": _b64("hello")}}})
        if path == f"{base}/labels" and req.method == "GET":
            return httpx.Response(200, json={"labels": self.user_labels})
        if path == f"{base}/labels" and req.method == "POST":
            b = json.loads(req.content)
            lab = {"id": f"Label_{len(self.user_labels) + 1}", "name": b["name"]}
            self.user_labels.append(lab)
            return httpx.Response(200, json=lab)
        if path.endswith("/modify"):
            mid = path.split("/")[-2]
            b = json.loads(req.content)
            cur = [x for x in self.labels[mid] if x not in b.get("removeLabelIds", [])]
            self.labels[mid] = cur + [x for x in b.get("addLabelIds", []) if x not in cur]
            return httpx.Response(200, json={"id": mid, "labelIds": self.labels[mid]})
        if path.endswith("/trash"):
            mid = path.split("/")[-2]
            self.labels[mid] = [x for x in self.labels[mid] if x != "INBOX"] + ["TRASH"]
            return httpx.Response(200, json={"id": mid})
        if path.endswith("/untrash"):
            mid = path.split("/")[-2]
            self.labels[mid] = [x for x in self.labels[mid] if x != "TRASH"]
            return httpx.Response(200, json={"id": mid})
        return httpx.Response(404, json={"error": {"code": 404, "message": "Not Found", "status": "NOT_FOUND"}})


def test_gmail_poll_score_quarantine_release():
    pub, pem = _key()
    g = FakeGmail(pub)
    sa = {"type": "service_account", "client_email": "guardlynx@proj.iam.gserviceaccount.com",
          "private_key": pem, "private_key_id": "kid1", "token_uri": "https://oauth2.googleapis.com/token"}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(g.handler)) as client:
            state = {}
            conn = C.build("gmail", {"admin_email": "admin@guardlynx.in", "all_users": True},
                           {"service_account": json.dumps(sa)}, state, client)
            t = await conn.test()
            assert t["ok"] and t["mailboxes"] == ["meera@guardlynx.in"]
            msgs = await conn.poll()
            assert [m["provider_id"] for m in msgs] == ["m1"]
            assert state["history"]["meera@guardlynx.in"] == "5000"
            m = msgs[0]
            assert m["sender"] == "billing@quick-invoices.biz" and m["sender_name"] == "Accounts"
            assert m["attachments"] == [{"name": "INV-20931.pdf.exe", "content_type": "application/x-msdownload", "size": 402112}]
            assert "overdue invoice" in m["body_text"]
            r = score_message(m, ORG)
            assert r["verdict"] == "malware" and decide_action(r) == "quarantine"

            res = await conn.apply("quarantine", "meera@guardlynx.in", "m1", "malware")
            assert res["folder"] == "GuardLynx-Quarantine"
            assert "INBOX" not in g.labels["m1"] and "Label_2" in g.labels["m1"]
            assert any(lab["name"] == "GuardLynx-Quarantine" for lab in g.user_labels)
            await conn.apply("delete", "meera@guardlynx.in", "m1")
            assert "TRASH" in g.labels["m1"]
            res = await conn.apply("release", "meera@guardlynx.in", "m1")
            assert res["folder"] == "Inbox"
            assert "INBOX" in g.labels["m1"] and "TRASH" not in g.labels["m1"] and "Label_2" not in g.labels["m1"]
            await conn.apply("junk", "meera@guardlynx.in", "m1")
            assert "SPAM" in g.labels["m1"] and "INBOX" not in g.labels["m1"]

            # incremental: history.list from the stored historyId
            msgs2 = await conn.poll()
            assert [x["provider_id"] for x in msgs2] == ["m2"]
            assert state["history"]["meera@guardlynx.in"] == "5009"
    run(go())


def test_mailserver_commands():
    assert command_for("release", "postfix", "4F2A81C0123") == "postsuper -H 4F2A81C0123"
    assert command_for("delete", "zimbra", "4F2A81C0123") == "/opt/zimbra/common/sbin/postsuper -d 4F2A81C0123 hold"
    assert command_for("release", "postfix", "4F2A; rm -rf /") is None
    assert command_for("release", "exchange", "x") is None
    ran = []

    async def runner(cmd):
        ran.append(cmd)
        return 0, ""
    conn = C.build("mailserver", {"flavor": "postfix"}, {}, {}, runner=runner)
    res = run(conn.apply("release", "4F2A81C0123"))
    assert res["status"] == "applied" and ran == ["postsuper -H 4F2A81C0123"]
    manual = C.build("mailserver", {"flavor": "postfix"}, {}, {})
    assert run(manual.apply("delete", "4F2A81C0123")) == {"status": "manual", "command": "postsuper -d 4F2A81C0123 hold",
                                                          "output": "run on the mail server"}
