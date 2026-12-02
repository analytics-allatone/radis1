"""Kubernetes monitoring (v9.4): clusters read through the Kubernetes API (service-account token or an uploaded
kubeconfig) and / or the RADIS node agent (DaemonSet, area containers). Everything reads what k8s/collector.py
stored, except pod logs, the YAML view and actions, which go to the API server live. Nothing is invented: empty
answers say what to enable.

    GET    /k8s/clusters                                   clusters with mode, version, nodes ready, pods by phase, warnings, agents
    POST   /k8s/clusters                                   add (token or kubeconfig context; secrets Fernet-encrypted)
    PATCH  /k8s/clusters/{id}                              edit (blank secret keeps the stored one)
    DELETE /k8s/clusters/{id}                              delete the cluster and everything collected for it
    POST   /k8s/clusters/{id}/test                         version + SelfSubjectAccessReview per permission + SelfSubjectRulesReview
    POST   /k8s/clusters/{id}/sync                         run the API feeds now
    POST   /k8s/kubeconfig/contexts                        contexts of an uploaded kubeconfig (nothing stored)
    GET    /k8s/help                                       read-only / operator ClusterRole YAML, kubectl commands, provider notes
    GET    /k8s/help/{readonly|operator}.yaml              the same YAML as a download
    GET    /k8s/clusters/{id}/overview                     KPIs, problems, namespace usage, warnings
    GET    /k8s/clusters/{id}/nodes                        nodes with usage and node-agent status
    GET    /k8s/clusters/{id}/workloads                    deployments, statefulsets, daemonsets, jobs, cronjobs (+ HPAs, PVCs)
    GET    /k8s/clusters/{id}/pods                         pods (namespace, status, node, workload, q)
    GET    /k8s/clusters/{id}/pods/{ns}/{name}             pod drill-down: containers, usage vs requests / limits, events
    GET    /k8s/clusters/{id}/pods/{ns}/{name}/logs        live logs (tail / since / previous / search / download)
    GET    /k8s/clusters/{id}/pods/{ns}/{name}/yaml        live object as YAML, secrets redacted
    GET    /k8s/clusters/{id}/series                       metric series (scope, namespace, name, container, metrics, hours)
    GET    /k8s/clusters/{id}/services                     services (+ endpoints ready), ingresses, network policies
    GET    /k8s/clusters/{id}/events                       Kubernetes events (hours, type, namespace, kind, name, reason, q)
    GET    /k8s/clusters/{id}/security                     posture findings
    GET    /k8s/clusters/{id}/servicemap                   workload ↔ workload ↔ external at a clock value (?at=&window=)
    GET    /k8s/clusters/{id}/agents                       node agents (<cluster>-<node>) and their containers
    POST   /k8s/clusters/{id}/actions                      delete pod, rollout restart, scale, cordon / uncordon (confirmed, audited)
    GET    /k8s/status                                     collector loop state
"""
from __future__ import annotations

import io
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import select, func, delete, and_, or_, String, cast
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from k8s import collector as CO
from k8s import kubeconfig as KC
from k8s import manifests as MF
from k8s import normalize as N
from k8s import topology as TP
from k8s.client import K8sError, ssl_context
from models.k8s_model import K8sClusters, K8sObjects, K8sEvents, K8sMetrics
from models.security_alert_model import SecurityAlerts
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from utils.crypto import encrypt

k8s_router = APIRouter(prefix="/k8s")
NAME_RE = r"^[a-z0-9]([-a-z0-9]{0,38}[a-z0-9])?$"
NS_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
OBJ_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")


def _now():
    return datetime.now(timezone.utc)


def _iso(d):
    return d.isoformat() if d else None


def _role(user: dict) -> str:
    return user.get("role") or ""


def _admin(user: dict):
    if _role(user) not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can manage Kubernetes clusters")


def _responder(user: dict):
    if _role(user) not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can run Kubernetes actions")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


# ── clusters ─────────────────────────────────────────────────────────────────
class ClusterIn(BaseModel):
    name: str = Field(pattern=NAME_RE)
    mode: str = Field("api", pattern="^(api|agent|both)$")
    auth_kind: Optional[str] = Field(None, pattern="^(token|kubeconfig)$")
    api_server: Optional[str] = Field(None, max_length=512)
    ca_pem: Optional[str] = Field(None, max_length=65536)
    token: Optional[str] = Field(None, max_length=8192)
    kubeconfig: Optional[str] = Field(None, max_length=524288)
    context: Optional[str] = Field(None, max_length=255)
    verify_tls: bool = True
    proxy_url: Optional[str] = Field(None, max_length=512)
    namespaces: Optional[list[str]] = None
    enabled: bool = True


class ClusterPatch(ClusterIn):
    name: Optional[str] = Field(None, pattern=NAME_RE)
    mode: Optional[str] = Field(None, pattern="^(api|agent|both)$")
    verify_tls: Optional[bool] = None
    enabled: Optional[bool] = None


def _cert_hint(pem: str) -> str:
    try:
        from cryptography import x509
        c = x509.load_pem_x509_certificate(pem.encode())
        return "client certificate " + c.subject.rfc4514_string()[:120]
    except Exception:  # noqa: BLE001
        return "client certificate"


def _check_ca(ca: Optional[str]) -> Optional[str]:
    if not ca or not ca.strip():
        return None
    ca = ca.strip()
    if "BEGIN CERTIFICATE" not in ca:
        raise HTTPException(400, "the CA bundle must be PEM (-----BEGIN CERTIFICATE----- …) — kubectl prints it with the command in Help")
    try:
        ssl_context(ca, True)
    except K8sError as e:
        raise HTTPException(400, e.message) from None
    return ca


def _check_server(url: Optional[str]) -> str:
    u = (url or "").strip().rstrip("/")
    if not re.match(r"^https://[A-Za-z0-9.\-\[\]:]+(:\d{1,5})?(/[\w\-./]*)?$", u):
        raise HTTPException(400, "the API server URL must look like https://host:6443 (kubectl config view --minify prints it)")
    return u


def _check_proxy(p: Optional[str]) -> Optional[str]:
    p = (p or "").strip()
    if not p:
        return None
    if not re.match(r"^(http|https|socks5)://[^\s]+$", p):
        raise HTTPException(400, "the proxy must be an http://, https:// or socks5:// URL")
    if p.startswith("socks5://"):
        raise HTTPException(400, "socks5 proxies are not supported by the RADIS server — use an HTTP(S) proxy")
    return p


def _namespaces(v: Optional[list[str]]) -> list[str]:
    out = []
    for n in v or []:
        n = str(n).strip()
        if not n:
            continue
        if not NS_RE.match(n):
            raise HTTPException(400, f"{n!r} is not a namespace name")
        out.append(n)
    return sorted(set(out))


def _api_fields(body: ClusterIn, existing: Optional[K8sClusters], mode: str) -> dict:
    """The API-access columns for a create / edit: server, auth kind, encrypted credentials, hint, context, proxy.
    Blank secrets keep the stored ones. Raises 400 with the reason (kubeconfig exec plugins, file references …)."""
    if mode == "agent":
        return {}
    cur = CO.credentials(existing) if existing is not None and existing.credentials_enc else {}
    kind = body.auth_kind or (existing.auth_kind if existing is not None else None) or ("kubeconfig" if body.kubeconfig else "token")
    out: dict = {"auth_kind": kind}
    if kind == "kubeconfig" and body.kubeconfig:
        try:
            kc = KC.extract(body.kubeconfig, body.context or None)
        except KC.KubeconfigError as e:
            raise HTTPException(400, str(e)) from None
        cred = {"ca_pem": kc.get("ca_pem")}
        if kc["auth"] == "token":
            cred["token"] = kc["token"]
            hint = f"kubeconfig {kc['context']} · bearer token …{kc['token'][-4:]}"
        else:
            cred["client_cert_pem"], cred["client_key_pem"] = kc["client_cert_pem"], kc["client_key_pem"]
            hint = f"kubeconfig {kc['context']} · {_cert_hint(kc['client_cert_pem'])}"
        if body.ca_pem:
            cred["ca_pem"] = _check_ca(body.ca_pem)
        out.update(api_server=_check_server(body.api_server or kc["server"]), kube_context=kc["context"], credentials_enc=encrypt(json.dumps(cred)),
                   credential_hint=hint[:200], proxy_url=_check_proxy(body.proxy_url) if body.proxy_url is not None else (kc.get("proxy_url") or None))
        return out
    if kind == "kubeconfig":
        if not cur:
            raise HTTPException(400, "upload the kubeconfig (exported with kubectl config view --raw --flatten --minify) and pick a context")
        if body.ca_pem:
            cur["ca_pem"] = _check_ca(body.ca_pem)
            out["credentials_enc"] = encrypt(json.dumps(cur))
        if body.api_server:
            out["api_server"] = _check_server(body.api_server)
        if body.proxy_url is not None:
            out["proxy_url"] = _check_proxy(body.proxy_url)
        return out
    # service-account token
    server = _check_server(body.api_server or (existing.api_server if existing is not None else None))
    tok = (body.token or "").strip()
    if tok:
        if any(ch.isspace() for ch in tok) or len(tok) < 20:
            raise HTTPException(400, "the token looks wrong — paste the whole service-account token (one line, no spaces)")
        cur = {k: v for k, v in cur.items() if k in ("ca_pem",)}
        cur["token"] = tok
    if not cur.get("token"):
        raise HTTPException(400, "a bearer token is needed — create the read-only service account (Help) and paste its token")
    if body.ca_pem is not None and body.ca_pem.strip():
        cur["ca_pem"] = _check_ca(body.ca_pem)
    out.update(api_server=server, credentials_enc=encrypt(json.dumps(cur)), credential_hint=f"service-account token …{cur['token'][-4:]}",
               kube_context=None)
    if body.proxy_url is not None:
        out["proxy_url"] = _check_proxy(body.proxy_url)
    return out


def _status_of(c: K8sClusters) -> str:
    if not c.enabled:
        return "disabled"
    if not CO.api_enabled(c):
        return "agent mode"
    if c.last_sync_ok is False:
        return "error"
    return "connected" if c.last_sync_ok else "never synced"


def _cluster_out(c: K8sClusters, stats: Optional[dict] = None) -> dict:
    st = c.state or {}
    cred = {}
    try:
        cred = CO.credentials(c) if c.credentials_enc else {}
    except K8sError:
        cred = {}
    return {"id": c.id, "name": c.name, "mode": c.mode, "auth_kind": c.auth_kind, "api_server": c.api_server, "kube_context": c.kube_context,
            "credential_hint": c.credential_hint, "has_ca": bool(cred.get("ca_pem")), "verify_tls": c.verify_tls, "proxy_url": c.proxy_url,
            "namespaces": c.namespaces or [], "enabled": c.enabled, "version": c.server_version, "status": _status_of(c),
            "last_sync": _iso(c.last_sync), "last_sync_ok": c.last_sync_ok, "last_error": c.last_error, "last_ok_at": _iso(c.last_ok_at),
            "last_summary": c.last_summary or {}, "last_test_at": _iso(c.last_test_at), "last_test_ok": c.last_test_ok,
            "last_test_error": c.last_test_error, "last_test_detail": c.last_test_detail, "metrics_api": st.get("metrics_version"),
            "metrics_absent": bool(st.get("metrics_absent")), "denied": st.get("denied") or [], "stats": stats or {},
            "created_by": c.created_by, "updated_by": c.updated_by, "created_at": _iso(c.created_at), "updated_at": _iso(c.updated_at)}


async def _cluster(db: AsyncSession, cid: int) -> K8sClusters:
    c = await db.get(K8sClusters, cid)
    if not c:
        raise HTTPException(404, "cluster not found")
    return c


async def _stats(db: AsyncSession, clusters: list[K8sClusters]) -> dict:
    """Per cluster: nodes ready / total, pods by phase, crash-looping pods, workloads, warnings (1 h), node agents."""
    ids = [c.id for c in clusters]
    out: dict = {c.id: {"nodes": 0, "nodes_ready": 0, "pods": {}, "crashloop": 0, "workloads": 0, "warnings_1h": 0, "agents": 0, "agents_online": 0} for c in clusters}
    if not ids:
        return out
    O = K8sObjects
    rd = O.summary["ready"].astext.label("rd")          # labelled: GROUP BY the label (bound params differ otherwise)
    for cid, ready, n in (await db.execute(select(O.cluster_id, rd, func.count()).where(O.cluster_id.in_(ids), O.kind == "Node", O.deleted_at.is_(None))
                                           .group_by(O.cluster_id, rd))).all():
        out[cid]["nodes"] += int(n)
        if ready == "true":
            out[cid]["nodes_ready"] += int(n)
    ph_, st_ = O.summary["phase"].astext.label("ph"), O.summary["status"].astext.label("st")
    for cid, ph, stt, n in (await db.execute(select(O.cluster_id, ph_, st_, func.count())
                                             .where(O.cluster_id.in_(ids), O.kind == "Pod", O.deleted_at.is_(None))
                                             .group_by(O.cluster_id, ph_, st_))).all():
        k = (ph or "Unknown")
        out[cid]["pods"][k] = out[cid]["pods"].get(k, 0) + int(n)
        if stt == "CrashLoopBackOff":
            out[cid]["crashloop"] += int(n)
    for cid, n in (await db.execute(select(O.cluster_id, func.count()).where(O.cluster_id.in_(ids), O.kind.in_(N.WORKLOAD_KINDS), O.deleted_at.is_(None))
                                    .group_by(O.cluster_id))).all():
        out[cid]["workloads"] = int(n)
    for cid, n in (await db.execute(select(K8sEvents.cluster_id, func.count()).where(K8sEvents.cluster_id.in_(ids), K8sEvents.type == "Warning",
                                                                                     K8sEvents.ts >= _now() - timedelta(hours=1)).group_by(K8sEvents.cluster_id))).all():
        out[cid]["warnings_1h"] = int(n)
    for c in clusters:
        ags = await TP.node_agents(db, c.name)
        out[c.id]["agents"] = len(ags)
        out[c.id]["agents_online"] = sum(1 for a in ags if a["last_seen"] and CO._parse(a["last_seen"]) and _now() - CO._parse(a["last_seen"]) < timedelta(minutes=5))
        if not CO.api_enabled(c):
            out[c.id]["nodes"] = len(ags)
            out[c.id]["nodes_ready"] = out[c.id]["agents_online"]
            ac = await TP.agent_containers(db, c.name)
            pods = TP.agent_pods(ac["containers"])
            out[c.id]["pods"] = {"Running": sum(1 for p in pods if p["status"] == "Running"), "Other": sum(1 for p in pods if p["status"] != "Running")} if pods else {}
            out[c.id]["agent_inventory"] = ac["available"]
    return out


@k8s_router.get("/clusters")
async def list_clusters(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists the monitored clusters: name, mode (api | agent | both), API server, credential hint (never the token,
    key or kubeconfig), TLS verify, proxy, namespaces, Kubernetes version, sync / test outcome, metrics API status,
    the kinds the token may not list, and per-cluster stats (nodes ready / total, pods by phase, crash-looping pods,
    workloads, warnings in the last hour, node agents named <cluster>-<node> and how many reported in 5 min)."""
    rows = (await db.execute(select(K8sClusters).order_by(K8sClusters.name))).scalars().all()
    stats = await _stats(db, rows)
    return standard_success_response(data=[_cluster_out(c, stats.get(c.id)) for c in rows], message="kubernetes clusters")


@k8s_router.post("/clusters", status_code=201)
async def add_cluster(body: ClusterIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Adds a cluster. `name` is a DNS label (node agents name themselves <name>-<nodeName>). mode api / both needs
    API access: auth_kind "token" (api_server + service-account bearer token + optional CA PEM) or "kubeconfig"
    (the file text + context; exec / auth-provider plugins and file references are refused with the reason). TLS
    verification is on unless verify_tls=false; optional http(s) proxy; namespaces limits what is read (empty =
    all). Secrets are Fernet-encrypted, never returned or logged. Admin only, audited; 409 for a duplicate name."""
    _admin(user)
    if (await db.execute(select(K8sClusters).where(K8sClusters.name == body.name))).scalars().first():
        raise HTTPException(409, "a cluster with this name already exists")
    api = _api_fields(body, None, body.mode)
    c = K8sClusters(name=body.name, mode=body.mode, enabled=body.enabled, verify_tls=api.pop("verify_tls", body.verify_tls),
                    namespaces=_namespaces(body.namespaces), state={}, created_by=_who(user), updated_by=_who(user), **api)
    if body.mode == "agent":
        c.auth_kind = "none"
    db.add(c)
    await db.flush()
    await audit(db, request, action="k8s.cluster.create", actor=user, target_type="k8s_cluster", target_id=c.name,
                detail={"mode": c.mode, "auth": c.auth_kind, "server": c.api_server, "verify_tls": c.verify_tls, "namespaces": c.namespaces}, commit=False)
    await db.commit()
    await db.refresh(c)
    msg = "cluster added — press Test" if CO.api_enabled(c) else "cluster added — deploy the node agent DaemonSet"
    return standard_success_response(data=_cluster_out(c), message=msg)


@k8s_router.patch("/clusters/{cid}")
async def patch_cluster(cid: int, body: ClusterPatch, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Edits a cluster: name, mode, API server, token / kubeconfig (blank keeps the stored secret), CA, TLS verify,
    proxy, namespaces, enabled. Changing the server or credentials resets the collector cursors. Admin only, audited."""
    _admin(user)
    c = await _cluster(db, cid)
    changed = []
    if body.name and body.name != c.name:
        if (await db.execute(select(K8sClusters).where(K8sClusters.name == body.name))).scalars().first():
            raise HTTPException(409, "a cluster with this name already exists")
        c.name = body.name
        changed.append("name")
    mode = body.mode or c.mode
    if body.mode and body.mode != c.mode:
        c.mode = body.mode
        changed.append("mode")
    secrets_given = any([body.token, body.kubeconfig, body.ca_pem, body.api_server, body.auth_kind and body.auth_kind != c.auth_kind, body.proxy_url is not None])
    if mode != "agent" and (secrets_given or not c.api_server):
        old_server, old_kind = c.api_server, c.auth_kind
        api = _api_fields(body, c, mode)
        api.pop("verify_tls", None)
        for k, v in api.items():
            setattr(c, k, v)
        if c.api_server != old_server or c.auth_kind != old_kind or body.token or body.kubeconfig or body.ca_pem:
            c.state = {}                       # another server / identity: list everything again
            changed.append("api access")
    if body.verify_tls is not None and body.verify_tls != c.verify_tls:
        c.verify_tls = body.verify_tls
        changed.append("verify_tls")
    if body.namespaces is not None:
        c.namespaces = _namespaces(body.namespaces)
        c.state = {**(c.state or {}), "events_rv": None, "last": {}}
        changed.append("namespaces")
    if body.enabled is not None:
        c.enabled = body.enabled
    if mode == "agent":
        c.auth_kind = "none" if not c.api_server else c.auth_kind
    c.updated_by = _who(user)
    await audit(db, request, action="k8s.cluster.update", actor=user, target_type="k8s_cluster", target_id=c.name,
                detail={"changed": changed, "mode": c.mode, "verify_tls": c.verify_tls}, commit=False)
    await db.commit()
    await db.refresh(c)
    return standard_success_response(data=_cluster_out(c), message="cluster updated")


@k8s_router.delete("/clusters/{cid}")
async def delete_cluster(cid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes a cluster and everything collected for it (objects, events, metrics). Node agents are not removed
    (delete the DaemonSet in the cluster, then remove the agents on the Agents page). Admin only, audited."""
    _admin(user)
    c = await _cluster(db, cid)
    for m in (K8sObjects, K8sEvents, K8sMetrics):
        await db.execute(delete(m).where(m.cluster_id == c.id))
    name = c.name
    await db.delete(c)
    await audit(db, request, action="k8s.cluster.delete", actor=user, target_type="k8s_cluster", target_id=name, commit=False)
    await db.commit()
    return standard_success_response(data={"id": cid}, message="cluster and its data deleted")


@k8s_router.post("/clusters/{cid}/test")
async def test_cluster(cid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Checks API access: GET /version, one SelfSubjectAccessReview per permission the monitoring needs (read set),
    the operator set (delete pods, restart / scale, cordon) and `list secrets` (must be denied for a read-only
    account), the SelfSubjectRulesReview of the first namespace, and metrics.k8s.io discovery. A failure is a 200
    with ok=false and the reason (401, TLS, unreachable …). Admin only, audited."""
    _admin(user)
    c = await _cluster(db, cid)
    if not c.api_server or c.mode == "agent":
        raise HTTPException(409, "this cluster is in agent mode — there is no API access to test; check the node agents instead")
    r = await CO.test_cluster(c)
    await audit(db, request, action="k8s.cluster.test", actor=user, target_type="k8s_cluster", target_id=c.name,
                outcome="success" if r["ok"] else "failure", detail={"error": r["error"]}, commit=False)
    await db.commit()
    await db.refresh(c)
    return standard_success_response(data={**_cluster_out(c), "ok": r["ok"]}, message="connection works" if r["ok"] else "connection failed")


class SyncIn(BaseModel):
    feeds: Optional[list[str]] = None


@k8s_router.post("/clusters/{cid}/sync")
async def sync_cluster(cid: int, request: Request, body: Optional[SyncIn] = None, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Runs the API feeds now (inventory, events, metrics; default all) and returns the counts and notes.
    Admin or analyst, audited."""
    _responder(user)
    c = await _cluster(db, cid)
    if not CO.api_enabled(c):
        raise HTTPException(409, "this cluster is in agent mode — node agents report on their own")
    if c.id in CO.STATE["running"]:
        raise HTTPException(409, "a sync of this cluster is already running")
    feeds = {f for f in (body.feeds if body and body.feeds else ("inventory", "events", "metrics")) if f in ("inventory", "events", "metrics")}
    CO.STATE["running"].add(c.id)
    try:
        r = await CO.sync_cluster(db, c, feeds)
    finally:
        CO.STATE["running"].discard(c.id)
    await audit(db, request, action="k8s.cluster.sync", actor=user, target_type="k8s_cluster", target_id=c.name,
                outcome="success" if r["ok"] else "failure", detail={"feeds": sorted(feeds), "error": r["error"]}, commit=False)
    await db.commit()
    await db.refresh(c)
    st = await _stats(db, [c])
    return standard_success_response(data={**_cluster_out(c, st.get(c.id)), "result": r}, message="sync finished" if r["ok"] else "sync failed")


class KubeconfigIn(BaseModel):
    kubeconfig: str = Field(max_length=524288)


@k8s_router.post("/kubeconfig/contexts")
async def kubeconfig_contexts(body: KubeconfigIn, user: dict = Depends(verify_token)):
    """Parses an uploaded kubeconfig and lists its contexts (name, cluster, server, user, namespace, auth kind,
    whether RADIS can use it and why not). Nothing is stored and no secret is returned. Admin only."""
    _admin(user)
    try:
        return standard_success_response(data=KC.contexts(body.kubeconfig), message="kubeconfig contexts")
    except KC.KubeconfigError as e:
        raise HTTPException(400, str(e)) from None


@k8s_router.get("/help")
async def help_(user: dict = Depends(verify_token)):
    """What to prepare in the cluster: the read-only ClusterRole YAML (get/list/watch on nodes, namespaces, pods,
    pods/log, services, endpoints / endpointslices, workloads, jobs, cronjobs, events, ingresses, networkpolicies,
    HPAs, PVCs / PVs, clusterrolebindings for posture, metrics.k8s.io — never Secrets) with a ServiceAccount and a
    token Secret, the optional operator ClusterRole for actions, shell-labelled kubectl commands (Linux - bash and
    Windows - PowerShell), notes for OKE / EKS / AKS / GKE / self-managed, the permission checks Test runs."""
    return standard_success_response(data=MF.help_payload(), message="kubernetes help")


@k8s_router.get("/help/{which}.yaml")
async def help_yaml(which: str, user: dict = Depends(verify_token)):
    """Downloads guardlynx-k8s-readonly.yaml or guardlynx-k8s-operator.yaml."""
    if which not in ("readonly", "operator"):
        raise HTTPException(404, "readonly.yaml or operator.yaml")
    body = MF.readonly_yaml() if which == "readonly" else MF.operator_yaml()
    return Response(content=body, media_type="application/yaml",
                    headers={"Content-Disposition": f'attachment; filename="guardlynx-k8s-{which}.yaml"'})


@k8s_router.get("/status")
async def status(user: dict = Depends(verify_token)):
    """The collector loop: passes, errors, last loop time, clusters syncing, last retention run."""
    return standard_success_response(data={**{k: v for k, v in CO.STATE.items() if k != "running"}, "running": sorted(CO.STATE["running"])}, message="collector")


# ── reads ────────────────────────────────────────────────────────────────────
async def _objs(db: AsyncSession, cid: int, kinds, namespace: Optional[str] = None) -> list:
    q = select(K8sObjects).where(K8sObjects.cluster_id == cid, K8sObjects.kind.in_(list(kinds)), K8sObjects.deleted_at.is_(None))
    if namespace:
        q = q.where(K8sObjects.namespace == namespace)
    return (await db.execute(q.order_by(K8sObjects.namespace, K8sObjects.name))).scalars().all()


async def _latest(db: AsyncSession, cid: int, scope: str, metrics=("cpu_cores", "memory_bytes"), minutes: int = 10) -> dict:
    """{(namespace, name, container): {metric: value}} — the newest value of each in the last minutes."""
    rows = (await db.execute(select(K8sMetrics.namespace, K8sMetrics.name, K8sMetrics.container, K8sMetrics.metric, K8sMetrics.value, K8sMetrics.ts)
                             .where(K8sMetrics.cluster_id == cid, K8sMetrics.scope == scope, K8sMetrics.metric.in_(list(metrics)),
                                    K8sMetrics.ts >= _now() - timedelta(minutes=minutes)).order_by(K8sMetrics.ts.desc()))).all()
    out: dict = {}
    for ns, nm, ct, m, v, _ in rows:
        d = out.setdefault((ns, nm, ct), {})
        if m not in d:
            d[m] = float(v)
    return out


def _age(created) -> Optional[str]:
    return created.isoformat() if created else None


def _workload_index(rows: list) -> dict:
    return {(r.namespace, r.name): (r.owner_kind, r.owner_name) for r in rows if r.kind in ("ReplicaSet", "Job") and r.owner_kind}


def _pod_workload(p, rs: dict) -> tuple[Optional[str], Optional[str]]:
    ok, on = p.owner_kind, p.owner_name
    if ok in ("ReplicaSet", "Job") and (p.namespace, on) in rs:
        return rs[(p.namespace, on)]
    return ok, on


@k8s_router.get("/clusters/{cid}/overview")
async def overview(cid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One cluster at a glance: nodes (ready, not ready, cordoned), pods by phase, crash-looping / pending pods,
    workloads that are not healthy, the pods with most restarts, CPU / memory per namespace (metrics.k8s.io, last
    10 min), the latest Warning events, K8S-* alerts of the last 24 h, node agents. Empty parts say what to enable."""
    c = await _cluster(db, cid)
    rows = await _objs(db, c.id, ("Node", "Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet", "Namespace"))
    nodes = [r for r in rows if r.kind == "Node"]
    pods = [r for r in rows if r.kind == "Pod"]
    rs = _workload_index(rows)
    phases: dict = {}
    problem_pods = []
    for p in pods:
        s = p.summary or {}
        phases[s.get("phase") or "Unknown"] = phases.get(s.get("phase") or "Unknown", 0) + 1
        if s.get("status") not in ("Running", "Completed", "Succeeded") or (s.get("phase") == "Running" and not all(x.get("ready") for x in s.get("containers") or [])):
            if s.get("status") != "Completed":
                problem_pods.append({"namespace": p.namespace, "name": p.name, "status": s.get("status"), "restarts": s.get("restarts"), "node": s.get("node"), "ready": s.get("ready")})
    unhealthy = []
    for w in rows:
        s = w.summary or {}
        if w.kind == "Deployment" and int(s.get("desired") or 0) > int(s.get("available") or 0):
            unhealthy.append({"kind": w.kind, "namespace": w.namespace, "name": w.name, "ready": f"{s.get('available')}/{s.get('desired')}", "why": s.get("available_reason") or s.get("progressing_reason")})
        elif w.kind == "StatefulSet" and int(s.get("desired") or 0) > int(s.get("ready") or 0):
            unhealthy.append({"kind": w.kind, "namespace": w.namespace, "name": w.name, "ready": f"{s.get('ready')}/{s.get('desired')}", "why": None})
        elif w.kind == "DaemonSet" and int(s.get("desired") or 0) > int(s.get("ready") or 0):
            unhealthy.append({"kind": w.kind, "namespace": w.namespace, "name": w.name, "ready": f"{s.get('ready')}/{s.get('desired')}", "why": None})
        elif w.kind == "Job" and s.get("result") == "Failed":
            unhealthy.append({"kind": w.kind, "namespace": w.namespace, "name": w.name, "ready": f"{s.get('failed')} failed", "why": "Failed"})
    top = sorted(pods, key=lambda p: -int((p.summary or {}).get("restarts") or 0))[:10]
    ns_use = await _latest(db, c.id, "namespace", ("cpu_cores", "memory_bytes", "pods_running", "pods_pending", "pods_failed", "restarts"), minutes=10)
    warnings = (await db.execute(select(K8sEvents).where(K8sEvents.cluster_id == c.id, K8sEvents.type == "Warning", K8sEvents.ts >= _now() - timedelta(hours=6))
                                 .order_by(K8sEvents.ts.desc()).limit(30))).scalars().all()
    alerts = (await db.execute(select(SecurityAlerts.rule_id, func.count()).where(SecurityAlerts.agent_name == f"k8s:{c.name}", SecurityAlerts.last_seen >= _now() - timedelta(hours=24))
                               .group_by(SecurityAlerts.rule_id))).all()
    agents = await TP.node_agents(db, c.name)
    ns_rows = sorted(({"namespace": k[0], **v} for k, v in ns_use.items()), key=lambda r: -(r.get("cpu_cores") or 0))
    data = {"cluster": _cluster_out(c), "api": CO.api_enabled(c), "has_inventory": bool(rows),
            "nodes": {"total": len(nodes), "ready": sum(1 for n in nodes if (n.summary or {}).get("ready")),
                      "not_ready": [n.name for n in nodes if not (n.summary or {}).get("ready")],
                      "cordoned": [n.name for n in nodes if (n.summary or {}).get("unschedulable")]},
            "pods": {"total": len(pods), "by_phase": phases, "problems": problem_pods[:25], "problem_count": len(problem_pods)},
            "namespaces": len([r for r in rows if r.kind == "Namespace"]),
            "workloads": {"total": len([r for r in rows if r.kind in N.WORKLOAD_KINDS]), "unhealthy": unhealthy[:25]},
            "top_restarts": [{"namespace": p.namespace, "name": p.name, "restarts": (p.summary or {}).get("restarts"), "status": (p.summary or {}).get("status"),
                              "workload": "/".join(x for x in _pod_workload(p, rs) if x) or None} for p in top if int((p.summary or {}).get("restarts") or 0) > 0],
            "namespace_usage": ns_rows, "metrics_api": (c.state or {}).get("metrics_version"), "metrics_absent": bool((c.state or {}).get("metrics_absent")),
            "warnings": [{"at": _iso(e.ts), "reason": e.reason, "message": e.message, "kind": e.kind, "namespace": e.namespace, "name": e.name, "count": e.count} for e in warnings],
            "alerts": {r: int(n) for r, n in alerts}, "agents": agents}
    if not CO.api_enabled(c):
        ac = await TP.agent_containers(db, c.name)
        data["agent_pods"] = TP.agent_pods(ac["containers"])
        data["agent_note"] = ac["note"]
    return standard_success_response(data=data, message="overview")


@k8s_router.get("/clusters/{cid}/nodes")
async def nodes(cid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Nodes: ready, roles, kubelet version, OS / kernel / runtime, internal IP, allocatable CPU / memory, current
    usage (metrics.k8s.io), pods scheduled, cordoned, pressure conditions, taints, and the node agent
    (<cluster>-<node>) with its last contact. In agent mode the list comes from the node agents."""
    c = await _cluster(db, cid)
    rows = await _objs(db, c.id, ("Node",))
    nd = K8sObjects.summary["node"].astext.label("nd")
    pods = (await db.execute(select(nd, func.count()).where(K8sObjects.cluster_id == c.id, K8sObjects.kind == "Pod",
                                                            K8sObjects.deleted_at.is_(None)).group_by(nd))).all()
    per_node = {n: int(k) for n, k in pods}
    use = await _latest(db, c.id, "node", ("cpu_cores", "memory_bytes", "cpu_percent", "memory_percent"))
    agents = {a["node"]: a for a in await TP.node_agents(db, c.name)}
    out = []
    for r in rows:
        s = r.summary or {}
        u = use.get((None, r.name, None)) or {}
        out.append({"name": r.name, **s, "pods": per_node.get(r.name, 0), "created": _age(r.created), "usage": u, "agent": agents.pop(r.name, None)})
    for node, a in sorted(agents.items()):     # agents whose node the API does not list (agent mode, or not synced yet)
        out.append({"name": node, "ready": None, "roles": [], "pods": None, "usage": {}, "agent": a, "agent_only": True})
    return standard_success_response(data={"nodes": out, "api": CO.api_enabled(c), "metrics_absent": bool((c.state or {}).get("metrics_absent"))}, message="nodes")


def _wl_status(kind: str, s: dict) -> str:
    if kind == "CronJob":
        return "suspended" if s.get("suspend") else "scheduled"
    if kind == "Job":
        return {"Complete": "completed", "Failed": "failed"}.get(s.get("result") or "", "running" if s.get("active") else "pending")
    want = int(s.get("desired") or 0)
    have = int((s.get("available") if kind == "Deployment" else s.get("ready")) or 0)
    if want == 0:
        return "scaled to 0"
    if have >= want:
        return "healthy"
    return "unavailable" if have == 0 else "degraded"


@k8s_router.get("/clusters/{cid}/workloads")
async def workloads(cid: int, kind: Optional[str] = None, namespace: Optional[str] = None, q: Optional[str] = None,
                    db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deployments, StatefulSets, DaemonSets, Jobs and CronJobs: replicas desired / ready / available, images, age,
    restarts and pods (summed over the pods they own, through ReplicaSets / Jobs), a status word (healthy,
    degraded, unavailable, completed, failed, suspended); plus HPAs and PVCs of the same namespace filter."""
    c = await _cluster(db, cid)
    kinds = [kind] if kind in N.WORKLOAD_KINDS else list(N.WORKLOAD_KINDS)
    rows = await _objs(db, c.id, tuple(kinds) + ("Pod", "ReplicaSet", "Job", "HorizontalPodAutoscaler", "PersistentVolumeClaim"), namespace)
    rs = _workload_index(rows)
    agg: dict = {}
    for p in (r for r in rows if r.kind == "Pod"):
        k = _pod_workload(p, rs)
        a = agg.setdefault((p.namespace,) + k, {"pods": 0, "restarts": 0})
        a["pods"] += 1
        a["restarts"] += int((p.summary or {}).get("restarts") or 0)
    ql = (q or "").lower()
    items = []
    for w in rows:
        if w.kind not in kinds:
            continue
        if w.kind == "Job" and w.owner_kind == "CronJob" and kind != "Job":
            continue          # shown under its CronJob
        s = w.summary or {}
        if ql and ql not in w.name.lower() and not any(ql in (i or "").lower() for i in s.get("images") or []):
            continue
        a = agg.get((w.namespace, w.kind, w.name), {"pods": 0, "restarts": 0})
        if w.kind == "CronJob":
            for (ns, k, n), v in agg.items():
                if ns == w.namespace and k == "CronJob" and n == w.name:
                    a = v
        items.append({"kind": w.kind, "namespace": w.namespace, "name": w.name, "summary": s, "status": _wl_status(w.kind, s), "created": _age(w.created),
                      "pods": a["pods"], "restarts": a["restarts"], "labels": w.labels or {}})
    hpas = [{"namespace": r.namespace, "name": r.name, **(r.summary or {})} for r in rows if r.kind == "HorizontalPodAutoscaler"]
    pvcs = [{"namespace": r.namespace, "name": r.name, **(r.summary or {})} for r in rows if r.kind == "PersistentVolumeClaim"]
    return standard_success_response(data={"items": items, "hpas": hpas, "pvcs": pvcs, "api": CO.api_enabled(c)}, message="workloads")


@k8s_router.get("/clusters/{cid}/pods")
async def pods(cid: int, namespace: Optional[str] = None, status: Optional[str] = None, node: Optional[str] = None, workload: Optional[str] = None,
               q: Optional[str] = None, limit: int = Query(500, ge=1, le=5000), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Pods with status (like kubectl), ready containers, restarts, node, pod IP, age, workload, CPU / memory (last
    10 min) and whether a node agent runs on its node. Filters: namespace, status (a status word, a phase, or
    "problem" = not running / completed or not all containers ready), node, workload ("Kind/name"), q (name,
    image, IP). In agent mode the pods come from the node agents' container inventory."""
    c = await _cluster(db, cid)
    if not CO.api_enabled(c):
        ac = await TP.agent_containers(db, c.name, namespace)
        items = TP.agent_pods(ac["containers"])
        if q:
            items = [p for p in items if q.lower() in (p["name"] or "").lower()]
        return standard_success_response(data={"items": items[:limit], "total": len(items), "namespaces": sorted({p["namespace"] for p in items if p["namespace"]}),
                                                "nodes": [], "api": False, "note": ac["note"]}, message="pods (node agents)")
    rows = await _objs(db, c.id, ("Pod", "ReplicaSet", "Job"))
    rs = _workload_index(rows)
    use = await _latest(db, c.id, "pod")
    agents = {a["node"] for a in await TP.node_agents(db, c.name)}
    ql = (q or "").lower()
    sl = (status or "").lower()
    items, all_ns, all_nodes = [], set(), set()
    for p in (r for r in rows if r.kind == "Pod"):
        s = p.summary or {}
        all_ns.add(p.namespace)
        if s.get("node"):
            all_nodes.add(s["node"])
        if namespace and p.namespace != namespace:
            continue
        if node and s.get("node") != node:
            continue
        wk, wn = _pod_workload(p, rs)
        if workload and f"{wk}/{wn}" != workload:
            continue
        if sl:
            if sl == "problem":
                ok = s.get("status") in ("Running", "Completed", "Succeeded") and (s.get("status") != "Running" or all(x.get("ready") for x in s.get("containers") or []))
                if ok:
                    continue
            elif sl not in ((s.get("status") or "").lower(), (s.get("phase") or "").lower()):
                continue
        if ql and ql not in p.name.lower() and ql not in (s.get("pod_ip") or "") and not any(ql in (x.get("image") or "").lower() for x in s.get("containers") or []):
            continue
        u = use.get((p.namespace, p.name, None)) or {}
        items.append({"namespace": p.namespace, "name": p.name, "status": s.get("status"), "phase": s.get("phase"), "ready": s.get("ready"), "restarts": s.get("restarts"),
                      "node": s.get("node"), "pod_ip": s.get("pod_ip"), "created": _age(p.created), "workload": {"kind": wk, "name": wn} if wk else None,
                      "cpu": u.get("cpu_cores"), "memory": u.get("memory_bytes"), "node_agent": s.get("node") in agents, "privileged": s.get("privileged"),
                      "images": [x.get("image") for x in s.get("containers") or []]})
    items.sort(key=lambda x: (x["namespace"] or "", x["name"]))
    return standard_success_response(data={"items": items[:limit], "total": len(items), "namespaces": sorted(n for n in all_ns if n), "nodes": sorted(all_nodes), "api": True},
                                     message="pods")


async def _pod(db: AsyncSession, c: K8sClusters, ns: str, name: str) -> Optional[K8sObjects]:
    return (await db.execute(select(K8sObjects).where(K8sObjects.cluster_id == c.id, K8sObjects.kind == "Pod", K8sObjects.namespace == ns, K8sObjects.name == name)
                             .order_by(K8sObjects.deleted_at.is_(None).desc(), K8sObjects.last_seen.desc()).limit(1))).scalars().first()


def _check_names(ns: str, name: str):
    if not NS_RE.match(ns or "") or not OBJ_RE.match(name or ""):
        raise HTTPException(400, "namespace / name are not Kubernetes names")


@k8s_router.get("/clusters/{cid}/pods/{ns}/{name}")
async def pod_detail(cid: int, ns: str, name: str, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Pod drill-down: status, node, IPs, QoS, owner workload, per container image, state, restarts, last
    termination reason / exit code, requests / limits vs current usage (metrics.k8s.io), the pod's events, related
    K8S-* alerts, the node agent of its node and the link parameters for the Containers page
    (/app/containers?k8s_cluster=&namespace=&pod=)."""
    _check_names(ns, name)
    c = await _cluster(db, cid)
    p = await _pod(db, c, ns, name)
    agents = {a["node"]: a for a in await TP.node_agents(db, c.name)}
    ac = await TP.agent_containers(db, c.name, ns, name)
    if p is None:
        if ac["containers"]:
            return standard_success_response(data={"namespace": ns, "name": name, "api": False, "agent_containers": ac["containers"],
                                                   "containers_link": {"k8s_cluster": c.name, "namespace": ns, "pod": name}, "events": [], "alerts": []}, message="pod (node agent)")
        raise HTTPException(404, "pod not found in the stored inventory (deleted, or not synced yet)")
    s = p.summary or {}
    rows = await _objs(db, c.id, ("ReplicaSet", "Job"), ns)
    wk, wn = _pod_workload(p, _workload_index(rows))
    use = await _latest(db, c.id, "container")
    containers = []
    for ct in s.get("containers") or []:
        u = use.get((ns, name, ct.get("name"))) or {}
        containers.append({**ct, "usage": {"cpu": u.get("cpu_cores"), "memory": u.get("memory_bytes")}})
    evs = (await db.execute(select(K8sEvents).where(K8sEvents.cluster_id == c.id, K8sEvents.namespace == ns, K8sEvents.name == name, K8sEvents.kind == "Pod")
                            .order_by(K8sEvents.ts.desc()).limit(100))).scalars().all()
    al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.agent_name == f"k8s:{c.name}", SecurityAlerts.entity.like(f"{ns}/{name}%"))
                           .order_by(SecurityAlerts.last_seen.desc()).limit(20))).scalars().all()
    return standard_success_response(data={
        "namespace": ns, "name": name, "uid": p.uid, "deleted_at": _iso(p.deleted_at), "created": _age(p.created), "labels": p.labels or {}, **{k: v for k, v in s.items() if k != "containers"},
        "containers": containers, "workload": {"kind": wk, "name": wn} if wk else None, "node_agent": agents.get(s.get("node")),
        "agent_containers": ac["containers"], "agent_note": ac["note"], "api": CO.api_enabled(c), "metrics_absent": bool((c.state or {}).get("metrics_absent")),
        "events": [{"at": _iso(e.ts), "type": e.type, "reason": e.reason, "message": e.message, "count": e.count, "source": e.source} for e in evs],
        "alerts": [{"id": a.id, "rule_id": a.rule_id, "severity": a.severity, "detail": a.detail, "last_seen": _iso(a.last_seen)} for a in al],
        "containers_link": {"k8s_cluster": c.name, "namespace": ns, "pod": name}}, message="pod")


LOG_TS = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))\s(.*)$")


@k8s_router.get("/clusters/{cid}/pods/{ns}/{name}/logs")
async def pod_logs(cid: int, ns: str, name: str, request: Request, container: Optional[str] = None, tail: int = Query(500, ge=1, le=5000),
                   since: Optional[int] = Query(None, ge=1, le=7 * 86400), previous: bool = False, q: Optional[str] = None, download: bool = False,
                   follow: bool = False, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Live container logs from the API server (pods/{name}/log with container, tailLines ≤ 5000, sinceSeconds,
    previous for the last terminated container, timestamps; at most 2 MB). `q` filters lines (regex, or plain text
    when not a valid regex); `download=1` answers text/plain as a file. `follow=1` marks the console's polling (not
    audited each time). Needs API mode — the node agent's container logs are on the Containers page."""
    _check_names(ns, name)
    c = await _cluster(db, cid)
    if not CO.api_enabled(c):
        raise HTTPException(409, "logs through the Kubernetes API need API mode — open the pod's containers on the Containers page for the node agent's logs")
    if container and not OBJ_RE.match(container):
        raise HTTPException(400, "container is not a Kubernetes name")
    try:
        raw = await CO.fetch_logs(c, ns, name, container=container, tail=tail, since=since, previous=previous)
        outcome, err = "success", None
    except K8sError as e:
        outcome, err, raw = "failure", str(e), None
    if not follow or err:
        await audit(db, request, action="k8s.pod.logs", actor=user, target_type="k8s_pod", target_id=f"{c.name}/{ns}/{name}", outcome=outcome,
                    detail={"container": container, "tail": tail, "since": since, "previous": previous, "download": download, "error": err})
    if err:
        code = 403 if "403" in err[:4] else 404 if err.startswith("404") else 400 if err.startswith("400") else 502
        hint = ""
        if previous and code == 400:
            hint = " — the container has not restarted, so there is no previous log"
        raise HTTPException(code, err + hint)
    rx = None
    if q:
        try:
            rx = re.compile(q, re.I)
        except re.error:
            rx = re.compile(re.escape(q), re.I)
    lines = []
    for ln in (raw or "").splitlines():
        m = LOG_TS.match(ln)
        at, msg = (m.group(1), m.group(2)) if m else (None, ln)
        if rx and not rx.search(msg):
            continue
        lines.append({"at": at, "message": msg[:4000]})
    if download:
        body = "\n".join(f"{l['at'] or ''} {l['message']}".strip() for l in lines) + "\n"
        fn = f"{c.name}_{ns}_{name}{'_' + container if container else ''}{'_previous' if previous else ''}.log"
        return PlainTextResponse(body, headers={"Content-Disposition": f'attachment; filename="{fn}"'})
    return standard_success_response(data={"lines": lines, "truncated": len((raw or "").encode()) >= 2 * 1024 * 1024 - 1024, "container": container,
                                           "previous": previous, "fetched_at": _iso(_now())}, message="logs")


@k8s_router.get("/clusters/{cid}/pods/{ns}/{name}/yaml")
async def pod_yaml(cid: int, ns: str, name: str, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The pod as YAML, read-only: fetched live from the API server, managedFields and the last-applied
    annotation removed, env values whose names look secret (password, token, key …) replaced by "(redacted)".
    Without API access the stored summary is shown instead (source = "inventory")."""
    _check_names(ns, name)
    c = await _cluster(db, cid)
    if CO.api_enabled(c):
        try:
            obj = await CO.fetch_object(c, "Pod", ns, name)
            return standard_success_response(data={"yaml": yaml.safe_dump(N.redact(obj), sort_keys=False, default_flow_style=False), "source": "api"}, message="yaml")
        except K8sError as e:
            if not e.not_found:
                raise HTTPException(502 if e.status is None else 403 if e.forbidden else 400, str(e)) from None
    p = await _pod(db, c, ns, name)
    if p is None:
        raise HTTPException(404, "pod not found")
    return standard_success_response(data={"yaml": yaml.safe_dump({"kind": "Pod", "metadata": {"namespace": ns, "name": name, "labels": p.labels or {}}, "summary": p.summary},
                                                                  sort_keys=False), "source": "inventory",
                                           "note": "live object not available — this is the stored summary"}, message="yaml")


@k8s_router.get("/clusters/{cid}/series")
async def series(cid: int, scope: str = Query("cluster", pattern="^(cluster|namespace|node|pod|container)$"), namespace: Optional[str] = None,
                 name: Optional[str] = None, container: Optional[str] = None, metrics: str = "cpu_cores,memory_bytes", hours: float = Query(6, gt=0, le=24 * 31),
                 db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Bucketed series from k8s_metrics for one object (scope + namespace / name / container): the average per
    bucket (1 min ≤ 6 h, 5 min ≤ 48 h, 1 h beyond). Metric names: cpu_cores, memory_bytes, cpu_percent,
    memory_percent, pods_running, pods_pending, pods_failed, pods_crashloop, restarts, nodes_ready, nodes_total."""
    c = await _cluster(db, cid)
    ms = [m for m in metrics.split(",") if m in N.METRICS][:6]
    width = 60 if hours <= 6 else 300 if hours <= 48 else 3600
    b = func.to_timestamp(func.floor(func.extract("epoch", K8sMetrics.ts) / width) * width).label("b")
    conds = [K8sMetrics.cluster_id == c.id, K8sMetrics.scope == scope, K8sMetrics.metric.in_(ms), K8sMetrics.ts >= _now() - timedelta(hours=hours)]
    if scope != "cluster":
        if namespace is not None and scope in ("namespace", "pod", "container"):
            conds.append(K8sMetrics.namespace == namespace)
        if name:
            conds.append(K8sMetrics.name == name)
        if container:
            conds.append(K8sMetrics.container == container)
    rows = (await db.execute(select(b, K8sMetrics.metric, func.avg(K8sMetrics.value)).where(*conds).group_by(b, K8sMetrics.metric).order_by(b))).all()
    buckets = sorted({r[0] for r in rows})
    idx = {t: i for i, t in enumerate(buckets)}
    out = {m: [None] * len(buckets) for m in ms}
    for t, m, v in rows:
        out[m][idx[t]] = round(float(v), 6)
    return standard_success_response(data={"buckets": [t.isoformat() for t in buckets], "series": out, "meta": {m: {"label": N.METRICS[m][0], "unit": N.METRICS[m][1]} for m in ms},
                                           "step_seconds": width, "has_data": bool(rows)}, message="series")


@k8s_router.get("/clusters/{cid}/services")
async def services(cid: int, namespace: Optional[str] = None, q: Optional[str] = None, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Services (type, cluster IP, external IPs / load-balancer addresses, ports, selector, endpoints ready / total
    from EndpointSlices), Ingresses (class, hosts, paths → service:port, TLS hosts, addresses) and NetworkPolicies."""
    c = await _cluster(db, cid)
    rows = await _objs(db, c.id, ("Service", "EndpointSlice", "Ingress", "NetworkPolicy"), namespace)
    eps: dict = {}
    for r in rows:
        if r.kind == "EndpointSlice" and (r.summary or {}).get("service"):
            d = eps.setdefault((r.namespace, r.summary["service"]), {"ready": 0, "total": 0, "pods": []})
            for e in r.summary.get("endpoints") or []:
                d["total"] += 1
                d["ready"] += 1 if e.get("ready") else 0
                if e.get("pod"):
                    d["pods"].append(e["pod"])
    ql = (q or "").lower()
    svc = []
    for r in rows:
        if r.kind != "Service" or (ql and ql not in r.name.lower()):
            continue
        s = r.summary or {}
        e = eps.get((r.namespace, r.name), {"ready": 0, "total": 0, "pods": []})
        svc.append({"namespace": r.namespace, "name": r.name, **s, "endpoints_ready": e["ready"], "endpoints_total": e["total"], "pods": sorted(set(e["pods"]))[:20],
                    "created": _age(r.created)})
    ing = [{"namespace": r.namespace, "name": r.name, **(r.summary or {}), "created": _age(r.created)} for r in rows if r.kind == "Ingress" and (not ql or ql in r.name.lower())]
    nps = [{"namespace": r.namespace, "name": r.name, **(r.summary or {})} for r in rows if r.kind == "NetworkPolicy"]
    return standard_success_response(data={"services": svc, "ingresses": ing, "network_policies": nps, "api": CO.api_enabled(c)}, message="services")


@k8s_router.get("/clusters/{cid}/events")
async def events(cid: int, hours: float = Query(24, gt=0, le=24 * 90), type: Optional[str] = Query(None, pattern="^(Normal|Warning)$"),
                 namespace: Optional[str] = None, kind: Optional[str] = None, name: Optional[str] = None, reason: Optional[str] = None, q: Optional[str] = None,
                 at: Optional[str] = None, limit: int = Query(500, ge=1, le=5000), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Kubernetes events stored by the collector (newest first): time, type, reason, object (kind / namespace /
    name), message, count, source. `at` (ISO) ends the window at that clock value instead of now."""
    c = await _cluster(db, cid)
    end = CO._parse(at) if at else _now()
    if end is None:
        raise HTTPException(400, "at must be an ISO-8601 timestamp")
    conds = [K8sEvents.cluster_id == c.id, K8sEvents.ts >= end - timedelta(hours=hours), K8sEvents.ts <= end]
    for col, v in ((K8sEvents.type, type), (K8sEvents.namespace, namespace), (K8sEvents.kind, kind), (K8sEvents.name, name), (K8sEvents.reason, reason)):
        if v:
            conds.append(col == v)
    if q:
        like = f"%{q}%"
        conds.append(or_(K8sEvents.message.ilike(like), K8sEvents.name.ilike(like), K8sEvents.reason.ilike(like)))
    rows = (await db.execute(select(K8sEvents).where(*conds).order_by(K8sEvents.ts.desc()).limit(limit))).scalars().all()
    reasons = (await db.execute(select(K8sEvents.reason, func.count()).where(K8sEvents.cluster_id == c.id, K8sEvents.ts >= end - timedelta(hours=hours), K8sEvents.ts <= end)
                                .group_by(K8sEvents.reason).order_by(func.count().desc()).limit(20))).all()
    return standard_success_response(data={"events": [{"at": _iso(e.ts), "first": _iso(e.first_ts), "type": e.type, "reason": e.reason, "message": e.message, "kind": e.kind,
                                                       "namespace": e.namespace, "name": e.name, "count": e.count, "source": e.source} for e in rows],
                                           "reasons": [{"reason": r, "count": int(n)} for r, n in reasons], "api": CO.api_enabled(c)}, message="events")


@k8s_router.get("/clusters/{cid}/security")
async def security(cid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Posture findings from the inventory: privileged containers, hostPath mounts, host network / PID, cluster-admin
    bound to non-system subjects, namespaces without NetworkPolicy, containers without memory limit, mutable image
    tags, containers that may run as root. Namespaces in K8S-PRIVILEGED-POD's ignore_namespaces are low severity.
    Also lists the kinds the token may not read (the findings are incomplete without them)."""
    from models.detection_model import DetectionRules
    c = await _cluster(db, cid)
    rows = await _objs(db, c.id, ("Pod", "ClusterRoleBinding", "NetworkPolicy"))
    rule = (await db.execute(select(DetectionRules).where(DetectionRules.rule_id == "K8S-PRIVILEGED-POD"))).scalars().first()
    ign = tuple(((rule.params or {}).get("ignore_namespaces") if rule else None) or ["kube-system"])
    f = N.posture([{"kind": r.kind, "namespace": r.namespace, "name": r.name, "summary": r.summary} for r in rows], ignore_namespaces=ign)
    counts = {"high": 0, "medium": 0, "low": 0}
    for x in f:
        counts[x["severity"]] = counts.get(x["severity"], 0) + 1
    denied = (c.state or {}).get("denied") or []
    return standard_success_response(data={"findings": f, "counts": counts, "ignore_namespaces": list(ign), "denied": denied,
                                           "has_inventory": bool(rows), "api": CO.api_enabled(c)}, message="security")


@k8s_router.get("/clusters/{cid}/servicemap")
async def servicemap(cid: int, at: Optional[str] = None, window: int = Query(5, ge=1, le=60), namespace: Optional[str] = None,
                     tz_offset: int = Query(0, ge=-840, le=840), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The service map at a clock value (`at`, ISO; default 5 min ago) over `window` minutes: Ingress → Service →
    workload from the API inventory (EndpointSlices), plus observed flows between workloads, services, nodes and
    external addresses from the node agents' network events (pod IPs / cluster IPs mapped to workloads). Also the
    flow table, the per-minute activity of the day (for the clock) and the days that have flows."""
    c = await _cluster(db, cid)
    t = CO._parse(at) if at else _now() - timedelta(minutes=5)
    if t is None:
        raise HTTPException(400, "at must be an ISO-8601 timestamp")
    frm = t - timedelta(minutes=window)
    O = K8sObjects
    rows = (await db.execute(select(O).where(O.cluster_id == c.id, O.kind.in_(["Pod", "Service", "EndpointSlice", "Ingress", "ReplicaSet", "Job", "Node"]),
                                             or_(O.deleted_at.is_(None), O.deleted_at >= frm),
                                             or_(O.created.is_(None), O.created <= t + timedelta(minutes=1))))).scalars().all()   # existed in the cluster at the clock time
    idx = TP.index_objects(rows)
    nodes, static = TP.static_edges(rows, idx, namespace)
    agents = await TP.node_agents(db, c.name)
    names = [a["agent_name"] for a in agents]
    fl = await TP.cluster_flows(db, c.name, frm, t, agents=names)
    edges, table = TP.flow_edges(fl["rows"], fl["attributed"], idx, nodes, static, namespace)
    # activity profile of the clock's day (local day via tz_offset minutes)
    from models.event_model import NetworkEvents as E
    local = t + timedelta(minutes=tz_offset)
    day0 = local.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(minutes=tz_offset)
    minute = func.floor((func.extract("epoch", E.timestamp) - day0.timestamp()) / 60).label("m")
    prof = (await db.execute(select(minute, func.count()).where(E.agent_name.in_(names), E.timestamp >= day0, E.timestamp < day0 + timedelta(days=1))
                             .group_by(minute))).all() if agents else []
    days = []
    if agents:
        from sqlalchemy import literal_column
        d = func.date(func.timezone("UTC", E.timestamp) + literal_column(f"interval '{int(tz_offset)} minutes'")).label("d")   # tz_offset is a validated int
        days = [str(x) for (x,) in (await db.execute(select(d).where(E.agent_name.in_(names), E.timestamp >= _now() - timedelta(days=7)).distinct().order_by(d.desc()))).all()]
    note = None
    if not agents:
        note = "No node agent reports for this cluster: the map shows Ingress → Service → workload from the API only. Deploy the node agent DaemonSet (Add / edit cluster → Agent on each node) for observed flows."
    elif not table:
        note = "No flows from the node agents in this window — move the clock or widen the window."
    return standard_success_response(data={"at": t.isoformat(), "window": window, "nodes": list(nodes.values()), "edges": edges, "flows": table[:300], "flow_count": len(table),
                                           "profile": [{"minute": int(m), "flows": int(n)} for m, n in prof if m is not None and 0 <= m < 1440], "days": days,
                                           "agents": len(agents), "agent_columns": fl["agent_columns"], "has_topology": bool(static), "note": note,
                                           "namespaces": sorted({r.namespace for r in rows if r.namespace})}, message="service map")


@k8s_router.get("/clusters/{cid}/agents")
async def cluster_agents(cid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Node agents of the cluster (agents named <cluster>-<nodeName> by the DaemonSet) with status, last contact
    and version, and how many containers each reports (when the Containers area's inventory is present)."""
    c = await _cluster(db, cid)
    ags = await TP.node_agents(db, c.name)
    ac = await TP.agent_containers(db, c.name)
    per: dict = {}
    for x in ac["containers"]:
        per[x.get("agent_name")] = per.get(x.get("agent_name"), 0) + 1
    for a in ags:
        a["containers"] = per.get(a["agent_name"]) if ac["available"] else None
    return standard_success_response(data={"agents": ags, "container_inventory": ac["available"], "note": ac["note"], "mode": c.mode,
                                           "daemonset_url": f"/api/v1/containers/k8s/daemonset.yaml?cluster={c.name}"}, message="node agents")


# ── actions ──────────────────────────────────────────────────────────────────
class ActionIn(BaseModel):
    action: str = Field(pattern="^(delete_pod|rollout_restart|scale|cordon|uncordon)$")
    kind: Optional[str] = Field(None, pattern="^(Pod|Deployment|StatefulSet|DaemonSet|Node)$")
    namespace: Optional[str] = Field(None, max_length=63)
    name: str = Field(min_length=1, max_length=253)
    replicas: Optional[int] = Field(None, ge=0, le=500)
    confirm: str = Field(min_length=1, max_length=253)          # the object name, typed back by the in-page confirmation


@k8s_router.post("/clusters/{cid}/actions")
async def action(cid: int, body: ActionIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Runs one operator action against the cluster: delete_pod (its controller recreates it = restart),
    rollout_restart (Deployment / StatefulSet / DaemonSet), scale (Deployment / StatefulSet, replicas 0–500),
    cordon / uncordon (Node). `confirm` must repeat the object name (the console's in-page confirmation). Needs
    an admin or analyst with write access to Kubernetes, API mode, and the operator ClusterRole on the cluster's
    service account (a 403 from the cluster says so). Audited with the outcome; the next pass refreshes the inventory."""
    _responder(user)
    c = await _cluster(db, cid)
    if not CO.api_enabled(c):
        raise HTTPException(409, "actions go through the Kubernetes API — this cluster is in agent mode")
    if body.confirm != body.name:
        raise HTTPException(400, "confirm with the object's name")
    if body.action in ("cordon", "uncordon"):
        if not OBJ_RE.match(body.name):
            raise HTTPException(400, "not a node name")
        kind = "Node"
    else:
        _check_names(body.namespace or "", body.name)
        kind = "Pod" if body.action == "delete_pod" else body.kind
    if body.action == "scale" and body.replicas is None:
        raise HTTPException(400, "replicas is required for scale")
    target = f"{c.name}/{body.namespace + '/' if body.namespace and kind != 'Node' else ''}{kind}/{body.name}"
    try:
        r = await CO.do_action(c, body.action, kind=kind, namespace=body.namespace, name=body.name, replicas=body.replicas)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None
    except K8sError as e:
        await audit(db, request, action=f"k8s.action.{body.action}", actor=user, target_type="k8s_object", target_id=target, outcome="failure",
                    detail={"replicas": body.replicas, "error": str(e)})
        if e.forbidden:
            raise HTTPException(403, f"the cluster refused it: {e.message or '403 Forbidden'} — bind the guardlynx-operator ClusterRole (Help) to the service account") from None
        raise HTTPException(404 if e.not_found else 502, str(e)) from None
    st = dict(c.state or {})
    st["last"] = {**(st.get("last") or {}), "inventory": None}       # refresh at the next pass
    c.state = st
    await audit(db, request, action=f"k8s.action.{body.action}", actor=user, target_type="k8s_object", target_id=target, outcome="success",
                detail={"replicas": body.replicas, "result": r.get("done")}, commit=False)
    await db.commit()
    return standard_success_response(data=r, message=r.get("done") or "done")
