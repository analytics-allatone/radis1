"""v9.6.7 - Outlook 365 (Microsoft Graph) sender: a refused send says why, and the connection test checks
the right to send, not only the sign-in.

    cd src && python -m pytest tests/test_outlook_send967.py -q
"""
import asyncio
import base64
import json
import os
import sys

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import channel_providers as P  # noqa: E402

REAL_CLIENT = httpx.AsyncClient
CREDS = {"tenant_id": "t-1", "client_id": "app-1", "client_secret": "s3cr3t-value", "sender_email": "infra@bank.in"}


def _token(roles):
    seg = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")   # noqa: E731
    return f"{seg({'alg': 'none'})}.{seg({'aud': 'https://graph.microsoft.com', **({'roles': roles} if roles is not None else {})})}.sig"


def test_roles_are_read_from_the_token():
    assert P.graph_token_roles(_token(["Mail.Send", "User.Read.All"])) == ["Mail.Send", "User.Read.All"]
    assert P.graph_token_roles(_token(None)) == []                 # an app with no application permission at all
    assert P.graph_token_roles("not-a-token") is None and P.graph_token_roles(None) is None


def test_refusals_are_explained():
    body = json.dumps({"error": {"code": "ErrorAccessDenied", "message": "Access is denied. Check credentials and try again."}})
    m = P.graph_error(403, body, "infra@bank.in")
    assert m.startswith("Microsoft 365 refused to send as infra@bank.in (HTTP 403, ErrorAccessDenied): Access is denied.")
    assert "Mail.Send must be an APPLICATION permission with admin consent" in m and "application access policy" in m
    m = P.graph_error(404, json.dumps({"error": {"code": "MailboxNotEnabledForRESTAPI", "message": "The mailbox is either inactive, soft-deleted, or is hosted on-premise."}}), "infra@bank.in")
    assert "has no Exchange Online mailbox" in m
    assert "lacks the Mail.Send application permission" in P.graph_error(403, "", "infra@bank.in")           # no body at all
    assert P.graph_error(500, "<html>oops</html>", "a@b.in") == "Microsoft 365 refused to send as a@b.in (HTTP 500): <html>oops</html>"
    assert "s3cr3t" not in m


def _patch(monkeypatch, roles, send_status=202, send_body=""):
    calls = []

    def handler(req):
        calls.append(req.url.path)
        if "oauth2/v2.0/token" in req.url.path:
            return httpx.Response(200, json={"access_token": _token(roles), "expires_in": 3600})
        return httpx.Response(send_status, text=send_body)
    monkeypatch.setattr(P.httpx, "AsyncClient", lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(handler), **kw))
    P._graph_token_cache.clear()
    return calls


def test_connection_test_needs_mail_send(monkeypatch):
    _patch(monkeypatch, ["AuditLog.Read.All", "Directory.Read.All"])
    with pytest.raises(RuntimeError) as e:
        asyncio.run(P.verify_outlook365(CREDS))
    assert "no permission to send mail" in str(e.value) and "The app currently has: AuditLog.Read.All, Directory.Read.All." in str(e.value)
    _patch(monkeypatch, [])
    with pytest.raises(RuntimeError, match="The app currently has: no application permissions."):
        asyncio.run(P.verify_outlook365(CREDS))
    _patch(monkeypatch, ["Mail.Send"])
    assert asyncio.run(P.verify_outlook365(CREDS)) == "infra@bank.in"


def test_a_refused_send_names_the_reason_and_signs_in_again_next_time(monkeypatch):
    body = json.dumps({"error": {"code": "ErrorAccessDenied", "message": "Access is denied. Check credentials and try again."}})
    calls = _patch(monkeypatch, [], 403, body)
    with pytest.raises(RuntimeError) as e:
        asyncio.run(P.send_outlook365(CREDS, "ciso@bank.in", "s", "b"))
    assert "HTTP 403, ErrorAccessDenied" in str(e.value) and "developer.mozilla.org" not in str(e.value)
    assert "app-1" not in P._graph_token_cache                      # the old token is dropped: new permissions apply at the next send
    with pytest.raises(RuntimeError):
        asyncio.run(P.send_outlook365_with_attachment(CREDS, "ciso@bank.in", "s", "b", b"%PDF-1.4", "r.pdf"))
    assert sum(1 for c in calls if "oauth2" in c) == 2
    # and a send that works still works
    calls = _patch(monkeypatch, ["Mail.Send"], 202)
    asyncio.run(P.send_outlook365(CREDS, "ciso@bank.in", "s", "b"))
    assert calls[-1] == "/v1.0/users/infra@bank.in/sendMail"


def test_a_stored_account_can_be_checked_again(monkeypatch):
    """POST /channel-accounts/{id}/verify: uses the stored credentials, reports the reason, updates the flag."""
    from api.v1 import channel_account_api as A

    class Row:
        id, channel_type, identifier, is_verified = 7, "outlook365", "infra@bank.in", True
        credentials_enc = A._encrypt(CREDS)

    class Db:
        commits = 0
        async def get(self, model, pk): return Row if pk == 7 else None
        async def commit(self): Db.commits += 1

    _patch(monkeypatch, ["Directory.Read.All"])
    out = asyncio.run(A.verify_channel_account(7, Db()))
    assert out["ok"] is False and "no permission to send mail" in out["detail"] and "s3cr3t" not in json.dumps(out)
    assert Row.is_verified is False and Db.commits == 1
    _patch(monkeypatch, ["Mail.Send"])
    out = asyncio.run(A.verify_channel_account(7, Db()))
    assert out == {"id": 7, "ok": True, "identifier": "infra@bank.in", "detail": "The provider accepted the stored credentials."}
    assert Row.is_verified is True and Db.commits == 2
    with pytest.raises(A.HTTPException) as e:
        asyncio.run(A.verify_channel_account(8, Db()))
    assert e.value.status_code == 404
