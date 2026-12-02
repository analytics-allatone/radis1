"""A fake Kubernetes API server for the k8s tests (httpx.MockTransport) — shapes as in the Kubernetes API reference:

  * GET /version; list collections with limit / continue (metadata.continue, metadata.resourceVersion constant across
    chunks); an expired continue token answers 410 Gone {kind: Status, reason: Expired, code: 410}
  * GET …?watch=1&resourceVersion=N&allowWatchBookmarks=true&timeoutSeconds=T → JSON lines {type, object}; a too-old
    resourceVersion → an ERROR event whose object is a Status with code 410 (or HTTP 410 when `watch_http_gone`)
  * 401 for a wrong bearer token, 403 Status per resource in `forbidden`
  * POST /apis/authorization.k8s.io/v1/selfsubjectaccessreviews | selfsubjectrulesreviews
  * metrics.k8s.io discovery + NodeMetrics / PodMetrics (absent until `metrics = True`)
  * pods/{name}/log (container, tailLines, sinceSeconds, previous, timestamps, limitBytes)
  * DELETE pod, PATCH deployments (strategic merge) / scale (merge-patch) / nodes — only with `operator = True`
No real cluster is involved.
"""
from __future__ import annotations

import json
from typing import Optional
from urllib.parse import parse_qs

import httpx

TOKEN = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZha2UifQ.fake-service-account-token.sig1234"
T0 = "2026-11-07T09:00:00Z"


def status(code: int, reason: str, message: str) -> dict:
    return {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure", "message": message, "reason": reason, "code": code}


def meta(name, ns=None, uid=None, rv="1", labels=None, owner=None, created=T0, **extra):
    m = {"name": name, "uid": uid or f"uid-{ns or 'cluster'}-{name}", "resourceVersion": str(rv), "creationTimestamp": created, "labels": labels or {}}
    if ns:
        m["namespace"] = ns
    if owner:
        m["ownerReferences"] = [{"apiVersion": "apps/v1", "kind": owner[0], "name": owner[1], "uid": f"uid-{ns}-{owner[1]}", "controller": True}]
    m.update(extra)
    return m


def node(name, ready=True, ip="10.0.0.11", since="2026-11-07T08:00:00Z", unschedulable=False):
    return {"metadata": meta(name, labels={"node-role.kubernetes.io/worker": ""} if name != "cp-1" else {"node-role.kubernetes.io/control-plane": ""}),
            "spec": {"unschedulable": unschedulable, "providerID": f"oci://{name}"},
            "status": {"conditions": [{"type": "MemoryPressure", "status": "False"}, {"type": "Ready", "status": "True" if ready else "Unknown",
                                                                                      "lastTransitionTime": since, "reason": "KubeletReady" if ready else "NodeStatusUnknown"}],
                       "addresses": [{"type": "InternalIP", "address": ip}, {"type": "Hostname", "address": name}],
                       "capacity": {"cpu": "4", "memory": "16374584Ki", "pods": "110"}, "allocatable": {"cpu": "3920m", "memory": "15225208Ki", "pods": "110"},
                       "nodeInfo": {"kubeletVersion": "v1.31.4", "osImage": "Oracle Linux Server 8.10", "kernelVersion": "5.15.0-300.163.18.el8uek.x86_64",
                                    "containerRuntimeVersion": "cri-o://1.31.3", "architecture": "amd64"}}}


def container_status(name, image, ready=True, restarts=0, state=None, last=None):
    return {"name": name, "image": image, "imageID": f"{image}@sha256:abc", "ready": ready, "restartCount": restarts, "started": ready,
            "state": state or {"running": {"startedAt": T0}}, "lastState": last or {}}


def pod(ns, name, node_name, ip, owner=None, containers=None, phase="Running", privileged=False, hostpath=None, env=None, rv="1", host_network=False):
    containers = containers or [("app", "registry.example.com/shop/web:1.4.2", {})]
    spec_c, stat_c = [], []
    for cname, image, st in containers:
        c = {"name": cname, "image": image, "ports": [{"containerPort": 8080, "protocol": "TCP"}],
             "resources": {"requests": {"cpu": "250m", "memory": "256Mi"}, "limits": {"cpu": "1", "memory": "512Mi"}}}
        if privileged:
            c["securityContext"] = {"privileged": True}
        if env:
            c["env"] = env
        spec_c.append(c)
        stat_c.append(container_status(cname, image, **st))
    spec = {"nodeName": node_name, "containers": spec_c, "serviceAccountName": "default", "hostNetwork": host_network}
    if hostpath:
        spec["volumes"] = [{"name": "host", "hostPath": {"path": hostpath, "type": "Directory"}}]
    return {"metadata": meta(name, ns, rv=rv, owner=owner, labels={"app": name.rsplit("-", 2)[0]},
                             annotations={"kubectl.kubernetes.io/last-applied-configuration": "{\"secret\":\"x\"}"},
                             managedFields=[{"manager": "kubectl", "operation": "Update"}]),
            "spec": spec, "status": {"phase": phase, "podIP": ip, "podIPs": [{"ip": ip}], "hostIP": "10.0.0.11", "qosClass": "Burstable", "startTime": T0,
                                     "containerStatuses": stat_c, "conditions": [{"type": "Ready", "status": "True" if all(s.get("ready", True) for _, _, s in containers) else "False"}]}}


def deployment(ns, name, desired, available, ready=None, rv="1", available_status=None, since="2026-11-07T08:00:00Z"):
    ready = available if ready is None else ready
    av = available_status or ("True" if available >= desired else "False")
    return {"metadata": meta(name, ns, rv=rv, generation=3), "spec": {"replicas": desired, "selector": {"matchLabels": {"app": name}}, "strategy": {"type": "RollingUpdate"},
                                                                      "template": {"spec": {"containers": [{"name": "app", "image": f"registry.example.com/shop/{name}:1.4.2"}]}}},
            "status": {"replicas": desired, "readyReplicas": ready, "availableReplicas": available, "updatedReplicas": desired,
                       "unavailableReplicas": max(0, desired - available), "observedGeneration": 3,
                       "conditions": [{"type": "Available", "status": av, "lastTransitionTime": since, "reason": "MinimumReplicasAvailable" if av == "True" else "MinimumReplicasUnavailable"},
                                      {"type": "Progressing", "status": "True", "reason": "NewReplicaSetAvailable"}]}}


def replicaset(ns, name, deploy):
    return {"metadata": meta(name, ns, owner=("Deployment", deploy)), "spec": {"replicas": 2, "template": {"spec": {"containers": []}}}, "status": {"replicas": 2, "readyReplicas": 2}}


def service(ns, name, cluster_ip, selector, typ="ClusterIP", lb=None):
    st = {"loadBalancer": {"ingress": [{"ip": lb}]}} if lb else {}
    return {"metadata": meta(name, ns), "spec": {"type": typ, "clusterIP": cluster_ip, "clusterIPs": [cluster_ip], "selector": selector,
                                                 "ports": [{"port": 80, "targetPort": 8080, "protocol": "TCP", "name": "http"}]}, "status": st}


def endpointslice(ns, svc, endpoints):
    return {"metadata": meta(f"{svc}-abcde", ns, labels={"kubernetes.io/service-name": svc}), "addressType": "IPv4",
            "endpoints": [{"addresses": [ip], "conditions": {"ready": ready}, "targetRef": {"kind": "Pod", "name": p, "namespace": ns}, "nodeName": "worker-1"} for ip, p, ready in endpoints],
            "ports": [{"port": 8080, "protocol": "TCP", "name": "http"}]}


def ingress(ns, name, host, svc):
    return {"metadata": meta(name, ns), "spec": {"ingressClassName": "nginx", "rules": [{"host": host, "http": {"paths": [{"path": "/", "pathType": "Prefix",
                                                                                                                        "backend": {"service": {"name": svc, "port": {"number": 80}}}}]}}],
                                                 "tls": [{"hosts": [host], "secretName": "shop-tls"}]},
            "status": {"loadBalancer": {"ingress": [{"ip": "203.0.113.10"}]}}}


def crb(name, role, subjects):
    return {"metadata": meta(name), "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role}, "subjects": subjects}


def event(ns, uid, reason, message, kind, name, typ="Warning", count=1, last=None, rv="10"):
    from datetime import datetime, timedelta, timezone
    last = last or (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"metadata": {"name": f"{name}.{uid}", "namespace": ns, "uid": uid, "resourceVersion": str(rv)}, "involvedObject": {"kind": kind, "namespace": ns, "name": name},
            "reason": reason, "message": message, "type": typ, "count": count, "firstTimestamp": "2026-11-07T09:00:00Z", "lastTimestamp": last,
            "source": {"component": "kubelet", "host": "worker-1"}}


PATHS = {
    "/api/v1/nodes": "Node", "/api/v1/namespaces": "Namespace", "/api/v1/pods": "Pod", "/api/v1/services": "Service",
    "/apis/discovery.k8s.io/v1/endpointslices": "EndpointSlice", "/apis/apps/v1/deployments": "Deployment", "/apis/apps/v1/replicasets": "ReplicaSet",
    "/apis/apps/v1/statefulsets": "StatefulSet", "/apis/apps/v1/daemonsets": "DaemonSet", "/apis/batch/v1/jobs": "Job", "/apis/batch/v1/cronjobs": "CronJob",
    "/apis/networking.k8s.io/v1/ingresses": "Ingress", "/apis/networking.k8s.io/v1/networkpolicies": "NetworkPolicy",
    "/apis/autoscaling/v2/horizontalpodautoscalers": "HorizontalPodAutoscaler", "/api/v1/persistentvolumeclaims": "PersistentVolumeClaim",
    "/api/v1/persistentvolumes": "PersistentVolume", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings": "ClusterRoleBinding",
}
RES = {v: k.rsplit("/", 1)[1] for k, v in PATHS.items()}


class FakeK8s:
    def __init__(self):
        self.objects: dict[str, list] = {k: [] for k in PATHS.values()}
        self.forbidden: set[str] = set()                  # resource names answering 403
        self.page_limit_override: Optional[int] = None
        self.expire_continue_once = False
        self.metrics = False
        self.operator = False
        self.allowed_checks: Optional[set] = None         # {(verb, resource, subresource)} for SSAR; None = read set
        self.rv = 100
        self.event_journal: list[tuple[int, dict]] = []   # (rv, Event object)
        self.events: list[dict] = []
        self.oldest_watch_rv = 0
        self.watch_http_gone = False
        self.calls: list[tuple[str, str]] = []
        self.logs: dict[tuple, str] = {}
        self.patches: list[tuple[str, str, dict]] = []
        self.deleted: list[str] = []
        self.node_metrics: list = []
        self.pod_metrics: list = []
        self.down = False

    # ── helpers for tests ──
    def add_event(self, ev: dict):
        self.rv += 1
        ev = json.loads(json.dumps(ev))
        ev["metadata"]["resourceVersion"] = str(self.rv)
        self.events = [e for e in self.events if e["metadata"]["uid"] != ev["metadata"]["uid"]] + [ev]
        self.event_journal.append((self.rv, ev))

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    # ── handler ──
    def _json(self, code, body):
        return httpx.Response(code, json=body)

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        q = {k: v[0] for k, v in parse_qs(request.url.query.decode() if isinstance(request.url.query, bytes) else request.url.query).items()}
        self.calls.append((request.method, path + ("?watch" if q.get("watch") else "")))
        if self.down:
            raise httpx.ConnectError("connection refused", request=request)
        if request.headers.get("authorization") != f"Bearer {TOKEN}":
            return self._json(401, status(401, "Unauthorized", "Unauthorized"))
        if path == "/version":
            return self._json(200, {"major": "1", "minor": "31", "gitVersion": "v1.31.4", "platform": "linux/amd64"})
        if path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews" and request.method == "POST":
            attrs = json.loads(request.content)["spec"]["resourceAttributes"]
            key = (attrs["verb"], attrs["resource"], attrs.get("subresource"))
            if self.allowed_checks is not None:
                ok = key in self.allowed_checks
            else:
                ok = attrs["resource"] != "secrets" and attrs["verb"] in ("get", "list", "watch") and attrs["resource"] not in self.forbidden
                if attrs["verb"] in ("delete", "patch"):
                    ok = self.operator
            return self._json(201, {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview", "spec": {"resourceAttributes": attrs},
                                    "status": {"allowed": ok, "reason": "RBAC: allowed by ClusterRoleBinding \"guardlynx-readonly\"" if ok else ""}})
        if path == "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews" and request.method == "POST":
            ns = json.loads(request.content)["spec"]["namespace"]
            return self._json(201, {"kind": "SelfSubjectRulesReview", "spec": {"namespace": ns},
                                    "status": {"resourceRules": [{"verbs": ["get", "list", "watch"], "apiGroups": [""], "resources": ["pods", "nodes", "events"]},
                                                                 {"verbs": ["create"], "apiGroups": ["authorization.k8s.io"], "resources": ["selfsubjectaccessreviews", "selfsubjectrulesreviews"]}],
                                               "nonResourceRules": [{"verbs": ["get"], "nonResourceURLs": ["/version"]}], "incomplete": False}})
        if path == "/apis/metrics.k8s.io":
            if not self.metrics:
                return self._json(404, status(404, "NotFound", "the server could not find the requested resource"))
            return self._json(200, {"kind": "APIGroup", "name": "metrics.k8s.io", "versions": [{"groupVersion": "metrics.k8s.io/v1beta1", "version": "v1beta1"}],
                                    "preferredVersion": {"groupVersion": "metrics.k8s.io/v1beta1", "version": "v1beta1"}})
        if path.startswith("/apis/metrics.k8s.io/v1beta1/"):
            if not self.metrics:
                return self._json(404, status(404, "NotFound", "not found"))
            if path.endswith("/nodes"):
                return self._json(200, {"kind": "NodeMetricsList", "items": self.node_metrics})
            return self._json(200, {"kind": "PodMetricsList", "items": self.pod_metrics})
        # pod log
        if path.endswith("/log") and "/pods/" in path:
            if "pods" in self.forbidden or "pods/log" in self.forbidden:
                return self._json(403, status(403, "Forbidden", 'pods "x" is forbidden: User "system:serviceaccount:guardlynx:guardlynx-reader" cannot get resource "pods/log"'))
            parts = path.split("/")
            ns, name = parts[4], parts[6]
            key = (ns, name, q.get("container"), q.get("previous") == "true")
            if key not in self.logs:
                if q.get("previous") == "true":
                    return self._json(400, status(400, "BadRequest", f'previous terminated container "{q.get("container")}" in pod "{name}" not found'))
                return self._json(404, status(404, "NotFound", f'pods "{name}" not found'))
            lines = self.logs[key].splitlines()
            if q.get("tailLines"):
                lines = lines[-int(q["tailLines"]):]
            if q.get("timestamps") != "true":
                lines = [l.split(" ", 1)[1] for l in lines]
            body = ("\n".join(lines) + "\n").encode()[: int(q.get("limitBytes") or 10 ** 9)]
            return httpx.Response(200, content=body, headers={"content-type": "text/plain"})
        # writes
        if request.method in ("DELETE", "PATCH"):
            if not self.operator:
                verb = "delete" if request.method == "DELETE" else "patch"
                return self._json(403, status(403, "Forbidden", f'User "system:serviceaccount:guardlynx:guardlynx-reader" cannot {verb} resource at {path}'))
            if request.method == "DELETE":
                self.deleted.append(path)
                return self._json(200, {"kind": "Pod", "metadata": {"name": path.rsplit("/", 1)[1]}})
            body = json.loads(request.content)
            self.patches.append((path, request.headers.get("content-type"), body))
            if path.endswith("/scale"):
                return self._json(200, {"kind": "Scale", "spec": {"replicas": body["spec"]["replicas"]}, "status": {"replicas": 2}})
            return self._json(200, {"kind": "Patched", "metadata": {"name": path.rsplit("/", 1)[1]}})
        # single object GET (pod YAML)
        parts = path.split("/")
        if request.method == "GET" and "/namespaces/" in path and len(parts) == 7 and parts[5] == "pods":
            ns, name = parts[4], parts[6]
            for p in self.objects["Pod"]:
                if p["metadata"]["namespace"] == ns and p["metadata"]["name"] == name:
                    return self._json(200, {"apiVersion": "v1", "kind": "Pod", **p})
            return self._json(404, status(404, "NotFound", f'pods "{name}" not found'))
        # events (list / watch)
        base = path
        ns = None
        if "/namespaces/" in path and len(parts) >= 6:
            ns = parts[parts.index("namespaces") + 1]
            base = "/".join(parts[:parts.index("namespaces")] + parts[parts.index("namespaces") + 2:])
        if base == "/api/v1/events":
            if "events" in self.forbidden:
                return self._json(403, status(403, "Forbidden", "cannot list events"))
            if q.get("watch"):
                rv = int(q.get("resourceVersion") or 0)
                if self.watch_http_gone and rv < self.oldest_watch_rv:
                    return self._json(410, status(410, "Expired", "too old resource version"))
                if rv < self.oldest_watch_rv:
                    body = json.dumps({"type": "ERROR", "object": status(410, "Expired", f"too old resource version: {rv} ({self.oldest_watch_rv})")}) + "\n"
                    return httpx.Response(200, content=body.encode())
                lines = [json.dumps({"type": "ADDED", "object": e}) for r, e in self.event_journal if r > rv]
                lines.append(json.dumps({"type": "BOOKMARK", "object": {"kind": "Event", "metadata": {"resourceVersion": str(self.rv)}}}))
                return httpx.Response(200, content=("\n".join(lines) + "\n").encode())
            items = [e for e in self.events if ns is None or e["metadata"]["namespace"] == ns]
            return self._json(200, {"kind": "EventList", "metadata": {"resourceVersion": str(self.rv)}, "items": items})
        kind = PATHS.get(base)
        if kind is None:
            return self._json(404, status(404, "NotFound", "the server could not find the requested resource"))
        if RES[kind] in self.forbidden:
            return self._json(403, status(403, "Forbidden", f'{RES[kind]} is forbidden: User "system:serviceaccount:guardlynx:guardlynx-reader" cannot list resource "{RES[kind]}" at the cluster scope'))
        items = [o for o in self.objects[kind] if ns is None or o["metadata"].get("namespace") == ns]
        limit = int(self.page_limit_override or q.get("limit") or 500)
        start = 0
        if q.get("continue"):
            if self.expire_continue_once:
                self.expire_continue_once = False
                return self._json(410, status(410, "Expired", "The provided continue parameter is too old to display a consistent list result."))
            start = int(q["continue"].split(":")[1])
        chunk = items[start:start + limit]
        m = {"resourceVersion": str(self.rv)}
        if start + limit < len(items):
            m["continue"] = f"c:{start + limit}"
            m["remainingItemCount"] = len(items) - start - limit
        return self._json(200, {"kind": f"{kind}List", "apiVersion": "v1", "metadata": m, "items": chunk})


def kubeconfig(server="https://k8s.example.internal:6443", token=TOKEN, exec_plugin=False, client_cert=None, ca_pem=None, file_ref=False) -> str:
    import base64
    import yaml
    user: dict = {}
    if exec_plugin:
        user["exec"] = {"apiVersion": "client.authentication.k8s.io/v1beta1", "command": "aws", "args": ["eks", "get-token", "--cluster-name", "prod"]}
    elif client_cert:
        user["client-certificate-data"] = base64.b64encode(client_cert[0].encode()).decode()
        user["client-key-data"] = base64.b64encode(client_cert[1].encode()).decode()
    elif file_ref:
        user["client-certificate"] = "/home/admin/.minikube/profiles/minikube/client.crt"
        user["client-key"] = "/home/admin/.minikube/profiles/minikube/client.key"
    else:
        user["token"] = token
    cluster = {"server": server}
    if ca_pem:
        cluster["certificate-authority-data"] = base64.b64encode(ca_pem.encode()).decode()
    return yaml.safe_dump({"apiVersion": "v1", "kind": "Config", "current-context": "prod",
                           "clusters": [{"name": "prod-cluster", "cluster": cluster}, {"name": "dev-cluster", "cluster": {"server": "https://dev:6443"}}],
                           "users": [{"name": "prod-user", "user": user}, {"name": "dev-user", "user": {"exec": {"command": "gke-gcloud-auth-plugin", "apiVersion": "client.authentication.k8s.io/v1beta1"}}}],
                           "contexts": [{"name": "prod", "context": {"cluster": "prod-cluster", "user": "prod-user", "namespace": "shop"}},
                                        {"name": "dev", "context": {"cluster": "dev-cluster", "user": "dev-user"}}]})


def shop_cluster(f: FakeK8s) -> FakeK8s:
    """A small cluster: 2 nodes (one NotReady), a healthy deployment, a crash-looping one, an OOMKilled container, a
    privileged DaemonSet pod with hostPath in kube-system and one in 'shop', a cluster-admin binding to a user."""
    from datetime import datetime, timedelta, timezone
    recent = (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    O = f.objects
    O["Node"] = [node("worker-1", True, "10.0.0.11"), node("worker-2", False, "10.0.0.12", since="2026-11-07T08:00:00Z")]
    O["Namespace"] = [{"metadata": meta(n), "status": {"phase": "Active"}} for n in ("default", "kube-system", "shop")]
    O["Deployment"] = [deployment("shop", "web", 2, 2), deployment("shop", "cart", 2, 0)]
    O["ReplicaSet"] = [replicaset("shop", "web-6d4cf56db6", "web"), replicaset("shop", "cart-7f9b8c6d5", "cart")]
    O["Pod"] = [
        pod("shop", "web-6d4cf56db6-abcde", "worker-1", "10.244.1.10", owner=("ReplicaSet", "web-6d4cf56db6"),
            env=[{"name": "DB_PASSWORD", "value": "hunter2"}, {"name": "LOG_LEVEL", "value": "info"}]),
        pod("shop", "web-6d4cf56db6-fghij", "worker-1", "10.244.1.11", owner=("ReplicaSet", "web-6d4cf56db6")),
        pod("shop", "cart-7f9b8c6d5-zzzzz", "worker-1", "10.244.1.20", owner=("ReplicaSet", "cart-7f9b8c6d5"),
            containers=[("app", "registry.example.com/shop/cart:latest", {"ready": False, "restarts": 7,
                                                                          "state": {"waiting": {"reason": "CrashLoopBackOff", "message": "back-off 5m0s restarting failed container"}},
                                                                          "last": {"terminated": {"reason": "Error", "exitCode": 1, "finishedAt": "2026-11-07T09:20:00Z"}}})]),
        pod("shop", "report-0", "worker-1", "10.244.1.30", owner=("StatefulSet", "report"),
            containers=[("app", "registry.example.com/shop/report:2.0", {"restarts": 1, "last": {"terminated": {"reason": "OOMKilled", "exitCode": 137, "finishedAt": recent}}})]),
        pod("kube-system", "node-exporter-x1", "worker-1", "10.0.0.11", owner=("DaemonSet", "node-exporter"), privileged=True, hostpath="/proc", host_network=True),
        pod("shop", "debug-shell", "worker-1", "10.244.1.40", privileged=True, hostpath="/var/run/containerd"),
    ]
    O["Service"] = [service("shop", "web", "10.96.0.10", {"app": "web"}), service("shop", "cart", "10.96.0.20", {"app": "cart"})]
    O["EndpointSlice"] = [endpointslice("shop", "web", [("10.244.1.10", "web-6d4cf56db6-abcde", True), ("10.244.1.11", "web-6d4cf56db6-fghij", True)]),
                          endpointslice("shop", "cart", [("10.244.1.20", "cart-7f9b8c6d5-zzzzz", False)])]
    O["Ingress"] = [ingress("shop", "shop", "shop.example.com", "web")]
    O["ClusterRoleBinding"] = [crb("cluster-admin", "cluster-admin", [{"kind": "Group", "name": "system:masters", "apiGroup": "rbac.authorization.k8s.io"}]),
                               crb("vendor-admin", "cluster-admin", [{"kind": "User", "name": "vendor@example.com", "apiGroup": "rbac.authorization.k8s.io"}])]
    f.events = []
    f.add_event(event("shop", "ev-1", "BackOff", "Back-off restarting failed container app in pod cart-7f9b8c6d5-zzzzz", "Pod", "cart-7f9b8c6d5-zzzzz", count=5))
    f.add_event(event("shop", "ev-2", "Scheduled", "Successfully assigned shop/web-6d4cf56db6-abcde to worker-1", "Pod", "web-6d4cf56db6-abcde", typ="Normal"))
    f.logs[("shop", "web-6d4cf56db6-abcde", "app", False)] = "\n".join(
        f"2026-11-07T09:{i:02d}:00.123456789Z GET /api/cart 200 {i}ms" if i % 10 else f"2026-11-07T09:{i:02d}:00.000000001Z ERROR db timeout after 30s" for i in range(60))
    f.logs[("shop", "cart-7f9b8c6d5-zzzzz", "app", True)] = "2026-11-07T09:19:59.000000000Z panic: cannot connect to redis:6379"
    return f
