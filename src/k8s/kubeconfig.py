"""Uploaded kubeconfig → what the collector needs (server, CA, bearer token or client certificate, proxy, TLS verify).

Field names are those of the kubeconfig (v1) reference (https://kubernetes.io/docs/reference/config-api/kubeconfig.v1/):
`clusters[].cluster.{server, certificate-authority-data, certificate-authority, insecure-skip-tls-verify, proxy-url,
tls-server-name}`, `users[].user.{token, tokenFile, client-certificate-data, client-key-data, client-certificate,
client-key, username, password, exec, auth-provider}`, `contexts[].context.{cluster, user, namespace}`,
`current-context`.

Not supported, refused with a clear message:
  * `exec` / `auth-provider` plugins (aws eks get-token, gke-gcloud-auth-plugin, kubelogin, oci ce cluster
    generate-token …) — the RADIS server cannot run the cloud CLI; use a read-only service-account token.
  * file references (`certificate-authority`, `client-certificate`, `client-key`, `tokenFile`) — the files are on the
    machine the kubeconfig came from; export it with `kubectl config view --raw --flatten --minify` so they are
    embedded as *-data.
  * basic auth (`username` / `password`) — removed from Kubernetes in 1.19.
"""
from __future__ import annotations

import base64
from typing import Optional

import yaml

EXEC_HELP = ("this context authenticates with an exec / auth-provider plugin ({what}), which the RADIS server cannot run. "
             "Create a read-only service account and use its token instead (Add cluster → Help shows the commands for OKE, EKS, AKS, GKE and self-managed clusters).")


class KubeconfigError(ValueError):
    pass


def _load(text: str) -> dict:
    if not text or not text.strip():
        raise KubeconfigError("the kubeconfig is empty")
    if len(text) > 512 * 1024:
        raise KubeconfigError("the kubeconfig is larger than 512 KB — export only the context you need (kubectl config view --raw --flatten --minify)")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise KubeconfigError(f"not valid YAML: {str(e).splitlines()[0][:160]}") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("contexts"), list) or not isinstance(doc.get("clusters"), list):
        raise KubeconfigError("not a kubeconfig (no clusters / contexts lists) — export it with kubectl config view --raw --flatten --minify")
    return doc


def _named(items, key: str) -> dict:
    out = {}
    for it in items or []:
        if isinstance(it, dict) and it.get("name") is not None:
            out[str(it["name"])] = it.get(key) or {}
    return out


def _b64(v: str, what: str) -> str:
    try:
        return base64.b64decode(v, validate=False).decode()
    except Exception:  # noqa: BLE001
        raise KubeconfigError(f"{what} is not valid base64") from None


def _auth_kind(user: dict) -> tuple[str, Optional[str]]:
    """(kind, why unsupported or None): token | client-cert | exec | auth-provider | file | basic | none."""
    if user.get("exec"):
        cmd = (user["exec"] or {}).get("command") or "exec"
        return "exec", EXEC_HELP.format(what=f"exec: {cmd}")
    if user.get("auth-provider"):
        return "auth-provider", EXEC_HELP.format(what=f"auth-provider: {(user['auth-provider'] or {}).get('name') or '?'}")
    if user.get("token"):
        return "token", None
    if user.get("client-certificate-data") and user.get("client-key-data"):
        return "client-cert", None
    if user.get("tokenFile") or user.get("client-certificate") or user.get("client-key"):
        return "file", ("this context refers to files on the machine it came from (tokenFile / client-certificate / client-key). "
                        "Export it with: kubectl config view --raw --flatten --minify --context <name> — the files are then embedded.")
    if user.get("username") or user.get("password"):
        return "basic", "basic authentication (username / password) was removed from Kubernetes in 1.19 — use a service-account token."
    return "none", "this context has no credentials (no token, client certificate or plugin)."


def contexts(text: str) -> dict:
    """{current, contexts: [{name, cluster, server, user, namespace, auth, supported, problem}]} — nothing secret."""
    doc = _load(text)
    clusters, users = _named(doc.get("clusters"), "cluster"), _named(doc.get("users"), "user")
    out = []
    for c in doc.get("contexts") or []:
        if not isinstance(c, dict):
            continue
        ctx = c.get("context") or {}
        cl = clusters.get(str(ctx.get("cluster")))
        us = users.get(str(ctx.get("user")), {})
        kind, problem = _auth_kind(us)
        if cl is None:
            problem = f"cluster {ctx.get('cluster')!r} is not in the file"
        elif cl.get("certificate-authority") and not cl.get("certificate-authority-data"):
            problem = problem or ("the CA bundle is a file reference (certificate-authority) — export with kubectl config view --raw --flatten --minify, "
                                  "or paste the CA in the form")
        out.append({"name": c.get("name"), "cluster": ctx.get("cluster"), "server": (cl or {}).get("server"), "user": ctx.get("user"),
                    "namespace": ctx.get("namespace"), "auth": kind, "supported": problem is None, "problem": problem,
                    "insecure_skip_tls_verify": bool((cl or {}).get("insecure-skip-tls-verify")), "proxy_url": (cl or {}).get("proxy-url")})
    if not out:
        raise KubeconfigError("the kubeconfig has no contexts")
    return {"current": doc.get("current-context"), "contexts": out}


def extract(text: str, context: Optional[str] = None) -> dict:
    """The connection for one context (default: current-context): {server, ca_pem, token | client_cert_pem +
    client_key_pem, verify_tls, proxy_url, namespace, context, auth}. Raises KubeconfigError with the reason when the
    context cannot be used from the server."""
    doc = _load(text)
    name = context or doc.get("current-context")
    ctxs = _named(doc.get("contexts"), "context")
    if not name:
        if len(ctxs) == 1:
            name = next(iter(ctxs))
        else:
            raise KubeconfigError("the kubeconfig has no current-context — pick a context")
    if name not in ctxs:
        raise KubeconfigError(f"context {name!r} is not in the kubeconfig")
    ctx = ctxs[name]
    cl = _named(doc.get("clusters"), "cluster").get(str(ctx.get("cluster")))
    if cl is None:
        raise KubeconfigError(f"cluster {ctx.get('cluster')!r} of context {name!r} is not in the kubeconfig")
    us = _named(doc.get("users"), "user").get(str(ctx.get("user")), {})
    kind, problem = _auth_kind(us)
    if problem:
        raise KubeconfigError(f"context {name!r}: {problem}")
    server = str(cl.get("server") or "").strip()
    if not server.startswith("https://"):
        raise KubeconfigError(f"context {name!r}: the API server must be an https:// URL (got {server[:60]!r})")
    out = {"server": server, "context": name, "namespace": ctx.get("namespace"), "auth": kind,
           "verify_tls": not bool(cl.get("insecure-skip-tls-verify")), "proxy_url": cl.get("proxy-url") or None, "ca_pem": None}
    if cl.get("certificate-authority-data"):
        out["ca_pem"] = _b64(cl["certificate-authority-data"], "certificate-authority-data")
        if "BEGIN CERTIFICATE" not in out["ca_pem"]:
            raise KubeconfigError("certificate-authority-data does not contain a PEM certificate")
    elif cl.get("certificate-authority"):
        raise KubeconfigError(f"context {name!r}: the CA bundle is a file reference (certificate-authority) — export with kubectl config view --raw --flatten --minify")
    if kind == "token":
        out["token"] = str(us["token"]).strip()
    else:
        out["client_cert_pem"] = _b64(us["client-certificate-data"], "client-certificate-data")
        out["client_key_pem"] = _b64(us["client-key-data"], "client-key-data")
        if "BEGIN CERTIFICATE" not in out["client_cert_pem"] or "PRIVATE KEY" not in out["client_key_pem"]:
            raise KubeconfigError("client-certificate-data / client-key-data are not PEM")
    return out
