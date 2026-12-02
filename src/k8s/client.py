"""A small async client for the Kubernetes API (httpx), enough for read-only monitoring plus the few operator actions.

    async with K8sClient(server, token=..., ca_pem=..., verify_tls=True) as c:
        items, rv, notes = await c.list_all("/api/v1/pods")          # paged with limit / continue
        events, rv = await c.watch("/api/v1/events", rv, 5)            # ADDED / MODIFIED / DELETED / BOOKMARK
        text = await c.pod_log("default", "web-0", container="app", tail_lines=500)

API behaviour this relies on (kubernetes.io, "Kubernetes API Concepts" and the API reference):
  * list chunking: `limit` + `continue`; the list's `metadata.resourceVersion` stays constant across the chunks; an
    expired continue token answers 410 Gone and "the client will need to start from the beginning" — list_all
    restarts the list once without the token.
  * watch: `?watch=1&resourceVersion=<rv>&allowWatchBookmarks=true&timeoutSeconds=<n>` streams one JSON event per line
    ({type, object}); BOOKMARK carries only a newer resourceVersion; a 410 (HTTP status, or an ERROR event whose object
    is a Status with code 410) means the rv is too old — "clearing their local cache, performing a list operation, and
    starting the watch from the resourceVersion returned by that new list" — raised as K8sError(gone=True).
  * errors come back as a `Status` object {kind: Status, status: Failure, reason, message, code}.
  * TLS: the cluster CA (kubeconfig certificate-authority-data / the service-account ca.crt) is the only trust anchor;
    `verify_tls=False` mirrors kubeconfig insecure-skip-tls-verify and is never the default.
Credentials are kept in memory only; nothing here logs a token or key.
"""
from __future__ import annotations

import asyncio
import json
import os
import ssl
import tempfile
import time
from typing import Any, Optional
from urllib.parse import quote

import httpx

USER_AGENT = "GuardLynx-k8s-monitor/9.4"
MAX_LOG_BYTES = 2 * 1024 * 1024        # cap on one log read (limitBytes)
MAX_LOG_LINES = 5000


class K8sError(Exception):
    """An API error with the HTTP status and the Status reason; `resource` names what was being read."""

    def __init__(self, status: Optional[int], reason: str, message: str, resource: Optional[str] = None):
        self.status, self.reason, self.message, self.resource = status, reason or "", message or "", resource
        super().__init__(self._text())

    def _text(self) -> str:
        what = f" ({self.resource})" if self.resource else ""
        if self.status is None:
            return f"API server unreachable{what}: {self.message}"
        if self.status == 401:
            return f"401 Unauthorized{what}: the token / certificate is not accepted (expired, revoked or for another cluster)"
        if self.status == 403:
            return f"403 Forbidden{what}: {self.message or 'the service account lacks this permission'}"
        return f"{self.status} {self.reason or 'error'}{what}: {self.message}"

    @property
    def auth(self) -> bool:
        return self.status == 401

    @property
    def forbidden(self) -> bool:
        return self.status == 403

    @property
    def gone(self) -> bool:
        return self.status == 410

    @property
    def not_found(self) -> bool:
        return self.status == 404


def ssl_context(ca_pem: Optional[str], verify_tls: bool = True, client_cert_pem: Optional[str] = None,
                client_key_pem: Optional[str] = None) -> ssl.SSLContext:
    """TLS context trusting only the cluster CA (or the system store when no CA is given), with the kubeconfig's
    client certificate loaded when present. The PEMs go through a private temp dir that is removed at once
    (ssl.load_cert_chain reads files only)."""
    if verify_tls:
        try:
            ctx = ssl.create_default_context(cadata=ca_pem) if ca_pem else ssl.create_default_context()
        except (ssl.SSLError, ValueError) as e:
            raise K8sError(None, "BadCA", f"the CA bundle is not a valid PEM certificate ({e.__class__.__name__})") from None
        # Python 3.13 turns on VERIFY_X509_STRICT by default (RFC 5280 extras such as Authority Key Identifier on every
        # certificate). kubectl / client-go (Go crypto/x509) do not require them and many cluster CAs (k3s, older
        # kubeadm, managed control planes) lack them; chain, expiry and hostname are still verified.
        if hasattr(ssl, "VERIFY_X509_STRICT"):
            ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if client_cert_pem and client_key_pem:
        d = tempfile.mkdtemp(prefix="glk8s-")
        try:
            cf, kf = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
            for p, v in ((cf, client_cert_pem), (kf, client_key_pem)):
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(v)
            try:
                ctx.load_cert_chain(cf, kf)
            except ssl.SSLError as e:
                raise K8sError(None, "BadClientCert", f"the client certificate / key from the kubeconfig cannot be loaded ({e.reason or e.__class__.__name__})") from None
        finally:
            for p in os.listdir(d):
                try:
                    os.remove(os.path.join(d, p))
                except OSError:
                    pass
            os.rmdir(d)
    return ctx


def _status_error(r: httpx.Response, resource: Optional[str]) -> K8sError:
    reason, msg = r.reason_phrase or "", ""
    try:
        body = r.json()
        if isinstance(body, dict):
            reason = body.get("reason") or reason
            msg = body.get("message") or ""
    except (ValueError, json.JSONDecodeError):
        msg = (r.text or "")[:200]
    return K8sError(r.status_code, reason, msg[:400], resource)


class K8sClient:
    def __init__(self, server: str, *, token: Optional[str] = None, ca_pem: Optional[str] = None, client_cert_pem: Optional[str] = None,
                 client_key_pem: Optional[str] = None, verify_tls: bool = True, proxy_url: Optional[str] = None,
                 transport: Optional[httpx.AsyncBaseTransport] = None, timeout: float = 20.0):
        self.server = (server or "").rstrip("/")
        if not self.server.startswith("https://"):
            raise K8sError(None, "BadServer", "the API server URL must start with https://")
        headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        kw: dict[str, Any] = {"base_url": self.server, "headers": headers, "timeout": httpx.Timeout(timeout, connect=10.0), "follow_redirects": False}
        if transport is not None:
            kw["transport"] = transport
        else:
            kw["verify"] = ssl_context(ca_pem, verify_tls, client_cert_pem, client_key_pem)
            if proxy_url:
                kw["proxy"] = proxy_url
            kw["trust_env"] = False          # only the proxy configured on the cluster, never the server's env
        self._c = httpx.AsyncClient(**kw)
        self.calls = 0

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.aclose()

    async def aclose(self):
        await self._c.aclose()

    async def _req(self, method: str, path: str, *, params: Optional[dict] = None, json_body: Any = None, content_type: Optional[str] = None,
                   resource: Optional[str] = None, accept: Optional[str] = None) -> httpx.Response:
        self.calls += 1
        headers = {}
        if content_type:
            headers["Content-Type"] = content_type
        if accept:
            headers["Accept"] = accept
        try:
            r = await self._c.request(method, path, params=params, content=json.dumps(json_body).encode() if json_body is not None else None, headers=headers)
        except httpx.ProxyError as e:
            raise K8sError(None, "Proxy", f"proxy refused the connection ({str(e)[:160]})", resource) from None
        except httpx.ConnectError as e:
            msg = str(e)
            if "CERTIFICATE_VERIFY_FAILED" in msg or "certificate verify failed" in msg:
                raise K8sError(None, "TLS", "the API server certificate is not signed by the CA bundle given for this cluster "
                                            "(paste the cluster CA, or check the server URL / hostname)", resource) from None
            raise K8sError(None, "Connect", (msg or e.__class__.__name__)[:200], resource) from None
        except httpx.TimeoutException:
            raise K8sError(None, "Timeout", "no answer within the timeout", resource) from None
        except httpx.HTTPError as e:
            raise K8sError(None, e.__class__.__name__, str(e)[:200], resource) from None
        except ssl.SSLError as e:          # TLS 1.3 reports a refused client certificate after the handshake
            why = "the API server requires a valid client certificate" if "CERTIFICATE_REQUIRED" in str(e) or "UNKNOWN_CA" in str(e) else (e.reason or str(e))[:160]
            raise K8sError(None, "TLS", why, resource) from None
        if r.status_code >= 400:
            raise _status_error(r, resource)
        return r

    async def get_json(self, path: str, params: Optional[dict] = None, resource: Optional[str] = None) -> dict:
        r = await self._req("GET", path, params=params, resource=resource)
        try:
            return r.json()
        except ValueError:
            raise K8sError(r.status_code, "BadJSON", "the answer is not JSON (is this really the Kubernetes API server?)", resource) from None

    # ── reads ────────────────────────────────────────────────────────────────
    async def version(self) -> dict:
        """GET /version → {major, minor, gitVersion, platform, …}."""
        return await self.get_json("/version", resource="version")

    async def list_all(self, path: str, *, limit: int = 500, max_items: int = 50000, resource: Optional[str] = None,
                       params: Optional[dict] = None) -> tuple[list[dict], Optional[str], list[str]]:
        """Every item of a collection, chunked with limit / continue. Returns (items, list resourceVersion, notes).
        A 410 on a continue token restarts the list once from the beginning (note added)."""
        notes: list[str] = []
        restarted = False
        while True:
            items: list[dict] = []
            cont: Optional[str] = None
            rv: Optional[str] = None
            try:
                while True:
                    p = {"limit": str(limit), **(params or {})}
                    if cont:
                        p["continue"] = cont
                    body = await self.get_json(path, p, resource=resource or path)
                    items.extend(body.get("items") or [])
                    meta = body.get("metadata") or {}
                    rv = meta.get("resourceVersion") or rv
                    cont = meta.get("continue") or None
                    if not cont:
                        return items, rv, notes
                    if len(items) >= max_items:
                        notes.append(f"{resource or path}: stopped after {len(items)} items (cap)")
                        return items, rv, notes
            except K8sError as e:
                if e.gone and cont and not restarted:
                    restarted = True
                    notes.append(f"{resource or path}: continue token expired (410 Gone) — list restarted")
                    continue
                raise

    async def watch(self, path: str, resource_version: str, timeout_s: int = 5, *, max_events: int = 5000,
                    resource: Optional[str] = None) -> tuple[list[dict], Optional[str]]:
        """Changes after `resource_version` for up to `timeout_s` (server-side timeoutSeconds closes the stream).
        Returns (events [{type, object}] without BOOKMARKs, the newest resourceVersion seen). 410 → K8sError(gone)."""
        params = {"watch": "1", "resourceVersion": resource_version, "allowWatchBookmarks": "true", "timeoutSeconds": str(int(timeout_s))}
        out: list[dict] = []
        last = resource_version
        self.calls += 1
        deadline = time.monotonic() + timeout_s + 5
        try:
            async with self._c.stream("GET", path, params=params, timeout=httpx.Timeout(timeout_s + 10, connect=10.0)) as r:
                if r.status_code >= 400:
                    await r.aread()
                    raise _status_error(r, resource or path)
                async for line in r.aiter_lines():
                    if not line.strip():
                        continue
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    typ = ev.get("type")
                    obj = ev.get("object") or {}
                    if typ == "ERROR":
                        code = obj.get("code")
                        raise K8sError(int(code) if code else 500, obj.get("reason") or "Error", obj.get("message") or "watch error", resource or path)
                    rv = (obj.get("metadata") or {}).get("resourceVersion")
                    if rv:
                        last = rv
                    if typ != "BOOKMARK":
                        out.append(ev)
                    if len(out) >= max_events or time.monotonic() > deadline:
                        break
        except K8sError:
            raise
        except httpx.TimeoutException:
            pass                         # an idle stream: nothing changed
        except httpx.HTTPError as e:
            raise K8sError(None, e.__class__.__name__, str(e)[:200], resource or path) from None
        return out, last

    async def rules_review(self, namespace: str) -> dict:
        """POST /apis/authorization.k8s.io/v1/selfsubjectrulesreviews → status {resourceRules, nonResourceRules,
        incomplete, evaluationError}. Informational only (the docs warn it is not an authorization decision)."""
        body = {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectRulesReview", "spec": {"namespace": namespace}}
        r = await self._req("POST", "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", json_body=body, content_type="application/json",
                            resource="selfsubjectrulesreviews")
        return (r.json() or {}).get("status") or {}

    async def access_review(self, verb: str, resource: str, group: str = "", subresource: Optional[str] = None,
                            namespace: Optional[str] = None) -> dict:
        """POST /apis/authorization.k8s.io/v1/selfsubjectaccessreviews (spec.resourceAttributes) → {allowed, denied, reason}."""
        attrs = {"verb": verb, "resource": resource, "group": group}
        if subresource:
            attrs["subresource"] = subresource
        if namespace:
            attrs["namespace"] = namespace
        body = {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview", "spec": {"resourceAttributes": attrs}}
        r = await self._req("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", json_body=body, content_type="application/json",
                            resource="selfsubjectaccessreviews")
        st = (r.json() or {}).get("status") or {}
        return {"allowed": bool(st.get("allowed")), "denied": bool(st.get("denied")), "reason": st.get("reason") or st.get("evaluationError")}

    async def metrics_version(self) -> Optional[str]:
        """The metrics.k8s.io group version the cluster serves (preferred), or None when metrics-server (or another
        Metrics API adapter) is not installed."""
        try:
            g = await self.get_json("/apis/metrics.k8s.io", resource="metrics.k8s.io")
        except K8sError as e:
            if e.not_found or e.status == 503:
                return None
            raise
        pv = (g.get("preferredVersion") or {}).get("groupVersion")
        if pv:
            return pv
        vs = [v.get("groupVersion") for v in g.get("versions") or [] if v.get("groupVersion")]
        return vs[0] if vs else None

    async def pod_log(self, namespace: str, pod: str, *, container: Optional[str] = None, tail_lines: Optional[int] = 500,
                      since_seconds: Optional[int] = None, previous: bool = False, timestamps: bool = True,
                      limit_bytes: int = MAX_LOG_BYTES) -> str:
        """GET /api/v1/namespaces/{ns}/pods/{name}/log with container, tailLines, sinceSeconds, previous, timestamps and
        limitBytes (capped at 2 MB / 5000 lines)."""
        p: dict[str, str] = {"limitBytes": str(max(1024, min(int(limit_bytes), MAX_LOG_BYTES))), "timestamps": "true" if timestamps else "false"}
        if container:
            p["container"] = container
        if tail_lines:
            p["tailLines"] = str(max(1, min(int(tail_lines), MAX_LOG_LINES)))
        if since_seconds:
            p["sinceSeconds"] = str(max(1, int(since_seconds)))
        if previous:
            p["previous"] = "true"
        r = await self._req("GET", f"/api/v1/namespaces/{quote(namespace, safe='')}/pods/{quote(pod, safe='')}/log", params=p,
                            resource="pods/log", accept="text/plain, */*")
        return r.text

    async def get(self, path: str, resource: Optional[str] = None) -> dict:
        return await self.get_json(path, resource=resource)

    # ── writes (operator role) ───────────────────────────────────────────────
    async def delete(self, path: str, resource: Optional[str] = None) -> dict:
        r = await self._req("DELETE", path, resource=resource)
        try:
            return r.json()
        except ValueError:
            return {}

    async def patch(self, path: str, body: dict, *, kind: str = "merge", resource: Optional[str] = None) -> dict:
        """PATCH with application/merge-patch+json (kind="merge") or application/strategic-merge-patch+json."""
        ct = "application/strategic-merge-patch+json" if kind == "strategic" else "application/merge-patch+json"
        r = await self._req("PATCH", path, json_body=body, content_type=ct, resource=resource)
        return r.json()


async def gather_limited(coros: list, limit: int = 4) -> list:
    sem = asyncio.Semaphore(limit)

    async def one(c):
        async with sem:
            return await c
    return await asyncio.gather(*(one(c) for c in coros), return_exceptions=True)
