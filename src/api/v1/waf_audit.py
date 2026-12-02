"""Audit trail for every WAF change made from the console (v8.8, WAF → Logs → Admin audit).

Many WAF endpoints (sites, rules, certificates, routing, gateways) did not write
audit entries. This HTTP middleware records every successful or failed mutating
request under /api/v1/waf/ that the handler did not audit itself (utils.audit.audit
marks the request), with the acting user from the bearer token, the target id from
the path and the request fields — secret values (keys, passwords, PFX, tokens) are
never stored.
"""
from __future__ import annotations

import json
import re

from fastapi import Request

MUTATING = {"POST": "create", "PUT": "apply", "PATCH": "update", "DELETE": "delete"}
PREFIX = "/api/v1/waf/"
# requests that change nothing (checks, previews, tests)
READ_ONLY = re.compile(r"^/api/v1/waf/(url-check|hosts/dns-check|redirects/test|sites/\d+/routing/test)$")
SECRET = re.compile(r"key|pass|secret|token|pfx|p12|private|pem|chain|cert", re.I)
VERB_PATHS = {"rotate", "deploy", "undeploy", "reorder", "activate", "retry", "renew", "verify-dns", "sweep",
              "block", "unblock", "import", "policy", "upload", "self-signed", "acme"}


def action_for(method: str, path: str) -> tuple[str, str | None]:
    """('waf.sites.rules.create', '5') for POST /api/v1/waf/sites/5/rules."""
    segs = [s for s in path[len(PREFIX):].split("/") if s]
    target = next((s for s in segs if s.isdigit()), None)
    names = [s for s in segs if not s.isdigit()]
    verb = MUTATING.get(method, method.lower())
    if names and names[-1] in VERB_PATHS:
        verb = names.pop().replace("-", "_") if method == "POST" or names else verb
    return "waf." + ".".join(n.replace("-", "_") for n in names or ["waf"]) + "." + verb, target


def summarize(body: bytes) -> dict | None:
    if not body:
        return None
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return {"body": f"{len(body)} bytes (not JSON)"}

    def clean(v, depth=0):
        if isinstance(v, dict):
            return {k: ("<redacted>" if SECRET.search(str(k)) and v[k] not in (None, "", [], {}) else clean(x, depth + 1))
                    for k, x in list(v.items())[:40]} if depth < 4 else "{…}"
        if isinstance(v, list):
            return [clean(x, depth + 1) for x in v[:25]] + (["…"] if len(v) > 25 else [])
        if isinstance(v, str) and len(v) > 300:
            return v[:300] + "…"
        return v
    out = clean(data)
    txt = json.dumps(out, default=str)
    return out if len(txt) <= 6000 else {"truncated": txt[:6000]}


def _actor(request: Request) -> dict:
    auth = request.headers.get("authorization") or ""
    if not auth.lower().startswith("bearer "):
        return {}
    try:
        from auth.jwt_auth import decode_token
        return decode_token(auth.split(" ", 1)[1].strip())
    except Exception:                                    # noqa: BLE001 — unauthenticated → 401 from the route anyway
        return {}


async def waf_change_audit(request: Request, call_next):
    method, path = request.method, request.url.path
    if method not in MUTATING or not path.startswith(PREFIX) or READ_ONLY.match(path):
        return await call_next(request)
    body = await request.body()
    response = await call_next(request)
    if request.scope.get("state", {}).get("audited") or response.status_code in (401, 403, 404, 405, 422) and not _actor(request):
        return response
    try:
        from db.db import get_async_session
        from models.audit_log_model import AuditLogs
        from utils.rate_limit import client_ip
        actor = _actor(request)
        action, target = action_for(method, path)
        async with get_async_session() as db:
            db.add(AuditLogs(actor_id=actor.get("id"), actor_email=actor.get("email") or actor.get("sub"),
                             actor_role=actor.get("role"), action=action[:120],
                             target_type=action.split(".")[1] if "." in action else None, target_id=target,
                             outcome="success" if response.status_code < 400 else "failure",
                             source_ip=client_ip(request), user_agent=request.headers.get("user-agent"),
                             detail={"method": method, "path": path, "status": response.status_code,
                                     "request": summarize(body)}))
            await db.commit()
    except Exception as e:                               # noqa: BLE001 — auditing never breaks the request
        print(f"[audit] WAF change not recorded ({method} {path}): {e!r}")
    return response
