"""v9.4 Kubernetes — pure parts, no database:

    cd src && set -a && . ../../k8s.env && set +a && python -m pytest tests/test_k8s_unit.py -q

* quantities, pod status like kubectl, per-kind summaries, posture findings, YAML redaction
* kubeconfig: contexts, token / client-certificate contexts, exec / auth-provider / file references refused
* the API client against tests/fake_k8s.py: paging with continue, 410 Expired continue → one restart, 401, 403 per
  resource, watch (events after rv, BOOKMARK, ERROR 410 and HTTP 410 → gone), metrics.k8s.io absent, pod logs
* TLS against a real local HTTPS server: the cluster CA is the trust anchor, a wrong / missing CA fails with a clear
  message, insecure mode, client certificates (mTLS) loaded from PEM
* manifests: valid YAML, read-only role never reads Secrets, ASCII and shell-labelled commands
* service map building blocks
No real cluster is reached (kind / k3s are not available in the sandbox).
"""
import asyncio
import datetime as dt
import http.server
import json
import os
import ssl
import sys
import tempfile
import threading
from types import SimpleNamespace

import httpx
import pytest
import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from k8s import normalize as N, kubeconfig as KC, manifests as MF, topology as TP  # noqa: E402
from k8s.client import K8sClient, K8sError, ssl_context  # noqa: E402
from tests import fake_k8s as F  # noqa: E402


def run(c):
    return asyncio.run(c)


# ── normalisation ────────────────────────────────────────────────────────────
def test_quantities():
    assert N.quantity("250m") == 0.25
    assert N.quantity("1") == 1.0
    assert abs(N.quantity("123456789n") - 0.123456789) < 1e-12
    assert N.quantity("128Mi") == 128 * 1024 ** 2
    assert N.quantity("16374584Ki") == 16374584 * 1024
    assert N.quantity("1G") == 1e9 and N.quantity("2.5Gi") == 2.5 * 1024 ** 3
    assert N.quantity("1e3") == 1000.0
    assert N.quantity("abc") is None and N.quantity(None) is None
    assert N.ts("2026-11-07T09:00:00.123456789Z").microsecond == 123456


def test_pod_status_like_kubectl():
    f = F.shop_cluster(F.FakeK8s())
    pods = {p["metadata"]["name"]: p for p in f.objects["Pod"]}
    assert N.pod_status(pods["cart-7f9b8c6d5-zzzzz"]) == "CrashLoopBackOff"
    assert N.pod_status(pods["web-6d4cf56db6-abcde"]) == "Running"
    p = json.loads(json.dumps(pods["web-6d4cf56db6-abcde"]))
    p["metadata"]["deletionTimestamp"] = "2026-11-07T10:00:00Z"
    assert N.pod_status(p) == "Terminating"
    p = json.loads(json.dumps(pods["web-6d4cf56db6-abcde"]))
    p["status"]["initContainerStatuses"] = [{"name": "migrate", "state": {"waiting": {"reason": "ImagePullBackOff"}}}]
    assert N.pod_status(p) == "Init:ImagePullBackOff"
    p = json.loads(json.dumps(pods["web-6d4cf56db6-abcde"]))
    p["status"]["phase"] = "Succeeded"
    p["status"]["containerStatuses"][0]["state"] = {"terminated": {"reason": "Completed", "exitCode": 0}}
    assert N.pod_status(p) == "Completed"
    p["status"]["containerStatuses"][0]["state"] = {"terminated": {"reason": "OOMKilled", "exitCode": 137}}
    assert N.pod_status(p) == "OOMKilled"


def test_summaries():
    f = F.shop_cluster(F.FakeK8s())
    n = N.summarize("Node", f.objects["Node"][1])
    assert n["ready"] is False and n["ready_status"] == "Unknown" and n["internal_ip"] == "10.0.0.12" and n["roles"] == ["worker"]
    assert n["cpu_allocatable"] == 3.92 and n["kubelet"] == "v1.31.4" and n["runtime"].startswith("cri-o")
    cart = next(p for p in f.objects["Pod"] if p["metadata"]["name"].startswith("cart"))
    s = N.summarize("Pod", cart)
    c = s["containers"][0]
    assert s["status"] == "CrashLoopBackOff" and s["restarts"] == 7 and s["ready"] == "0/1" and s["owner"] == {"kind": "ReplicaSet", "name": "cart-7f9b8c6d5"}
    assert c["reason"] == "CrashLoopBackOff" and c["last_reason"] == "Error" and c["last_exit_code"] == 1
    assert c["resources"]["limits"] == {"cpu": 1.0, "memory": 512 * 1024 ** 2} and c["resources"]["requests"]["cpu"] == 0.25
    assert "env" not in json.dumps(s) and "hunter2" not in json.dumps(N.summarize("Pod", f.objects["Pod"][0]))
    d = N.summarize("Deployment", f.objects["Deployment"][1])
    assert d["desired"] == 2 and d["available"] == 0 and d["available_status"] == "False" and d["images"] == ["registry.example.com/shop/cart:1.4.2"]
    es = N.summarize("EndpointSlice", f.objects["EndpointSlice"][0])
    assert es["service"] == "web" and [e["pod"] for e in es["endpoints"]] == ["web-6d4cf56db6-abcde", "web-6d4cf56db6-fghij"]
    ing = N.summarize("Ingress", f.objects["Ingress"][0])
    assert ing["rules"][0] == {"host": "shop.example.com", "paths": [{"path": "/", "service": "web", "port": 80}]} and ing["tls_hosts"] == ["shop.example.com"]
    assert N.summarize("ClusterRoleBinding", f.objects["ClusterRoleBinding"][1])["subjects"][0]["name"] == "vendor@example.com"


def test_posture_findings():
    f = F.shop_cluster(F.FakeK8s())
    objs = [{"kind": k, "namespace": o["metadata"].get("namespace") if k in N.NAMESPACED else None, "name": o["metadata"]["name"], "summary": N.summarize(k, o)}
            for k in ("Pod", "ClusterRoleBinding", "NetworkPolicy") for o in f.objects[k]]
    found = N.posture(objs)
    by = {(x["id"]): x for x in found}
    assert by["priv:shop/debug-shell"]["rule"] == "K8S-PRIVILEGED-POD" and by["priv:shop/debug-shell"]["severity"] == "high"
    assert by["hostpath:shop/debug-shell"]["rule"] == "K8S-HOSTPATH-MOUNT" and "/var/run/containerd" in by["hostpath:shop/debug-shell"]["detail"]
    assert by["priv:kube-system/node-exporter-x1"]["rule"] is None and by["priv:kube-system/node-exporter-x1"]["severity"] == "low"
    assert by["crb:vendor-admin"]["rule"] == "K8S-CLUSTER-ADMIN-BINDING" and "crb:cluster-admin" not in by     # system:masters is expected
    assert "nonetpol:shop" in by and "latest:shop/cart-7f9b8c6d5-zzzzz" in by
    assert found[0]["severity"] == "high"


def test_redaction_of_yaml_view():
    f = F.shop_cluster(F.FakeK8s())
    r = N.redact(f.objects["Pod"][0])
    txt = yaml.safe_dump(r)
    assert "hunter2" not in txt and "managedFields" not in txt and "(redacted)" in txt and "LOG_LEVEL" in txt and "value: info" in txt
    assert r["metadata"]["annotations"]["kubectl.kubernetes.io/last-applied-configuration"] == "(redacted)"
    assert N.redact({"kind": "ConfigMap", "data": {"a": "secret-ish"}})["data"] == {"a": "(redacted)"}


# ── kubeconfig ───────────────────────────────────────────────────────────────
def _ca_and_leaf(cn="127.0.0.1", client=False):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    import ipaddress
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kubernetes")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(1)
          .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(ca_key, hashes.SHA256()))

    def leaf(name, server=True):
        k = ec.generate_private_key(ec.SECP256R1())
        b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])).issuer_name(ca_name).public_key(k.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30)))
        if server:
            b = b.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.DNSName("localhost")]), critical=False)
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        else:
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        c = b.sign(ca_key, hashes.SHA256())
        return c.public_bytes(serialization.Encoding.PEM).decode(), k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                                    serialization.NoEncryption()).decode()
    return ca.public_bytes(serialization.Encoding.PEM).decode(), leaf("apiserver"), leaf("system:serviceaccount:guardlynx:reader", server=False)


def test_kubeconfig_contexts_and_extract():
    ca, _, (ccert, ckey) = _ca_and_leaf()
    txt = F.kubeconfig(ca_pem=ca)
    c = KC.contexts(txt)
    assert c["current"] == "prod"
    prod, dev = c["contexts"]
    assert prod["supported"] and prod["auth"] == "token" and prod["server"] == "https://k8s.example.internal:6443" and prod["namespace"] == "shop"
    assert not dev["supported"] and dev["auth"] == "exec" and "gke-gcloud-auth-plugin" in dev["problem"] and "service account" in dev["problem"]
    assert F.TOKEN not in json.dumps(c)            # nothing secret in the context list
    x = KC.extract(txt)
    assert x["token"] == F.TOKEN and "BEGIN CERTIFICATE" in x["ca_pem"] and x["verify_tls"] and x["context"] == "prod"
    with pytest.raises(KC.KubeconfigError, match="exec / auth-provider plugin"):
        KC.extract(txt, "dev")
    with pytest.raises(KC.KubeconfigError, match="aws"):
        KC.extract(F.kubeconfig(exec_plugin=True))
    x = KC.extract(F.kubeconfig(client_cert=(ccert, ckey), ca_pem=ca))
    assert x["auth"] == "client-cert" and "PRIVATE KEY" in x["client_key_pem"]
    with pytest.raises(KC.KubeconfigError, match="--flatten"):
        KC.extract(F.kubeconfig(file_ref=True))
    with pytest.raises(KC.KubeconfigError, match="not valid YAML|not a kubeconfig"):
        KC.contexts("clusters: [")
    with pytest.raises(KC.KubeconfigError, match="https://"):
        KC.extract(F.kubeconfig(server="http://10.0.0.1:8080"))
    with pytest.raises(KC.KubeconfigError, match="not in the kubeconfig"):
        KC.extract(txt, "nope")


# ── client against the fake ──────────────────────────────────────────────────
def _client(f, token=F.TOKEN):
    return K8sClient("https://k8s.example.internal:6443", token=token, transport=f.transport())


def test_list_paging_continue_and_410_restart():
    f = F.shop_cluster(F.FakeK8s())
    f.page_limit_override = 2

    async def go():
        async with _client(f) as c:
            items, rv, notes = await c.list_all("/api/v1/pods", limit=2)
            assert len(items) == 6 and rv == str(f.rv) and notes == []
            assert sum(1 for m, p in f.calls if p == "/api/v1/pods") == 3
            f.expire_continue_once = True
            items, rv, notes = await c.list_all("/api/v1/pods", limit=2)
            assert len(items) == 6 and "410 Gone" in notes[0]
    run(go())


def test_auth_forbidden_and_unreachable():
    f = F.shop_cluster(F.FakeK8s())
    f.forbidden = {"clusterrolebindings"}

    async def go():
        async with _client(f, token="wrong") as c:
            with pytest.raises(K8sError) as e:
                await c.version()
            assert e.value.auth and "401" in str(e.value)
        async with _client(f) as c:
            with pytest.raises(K8sError) as e:
                await c.list_all("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", resource="clusterrolebindings")
            assert e.value.forbidden and "cannot list resource" in str(e.value)
            f.down = True
            with pytest.raises(K8sError) as e:
                await c.version()
            assert e.value.status is None and "unreachable" in str(e.value)
    run(go())


def test_watch_events_bookmark_and_gone():
    f = F.shop_cluster(F.FakeK8s())

    async def go():
        async with _client(f) as c:
            start = f.rv
            f.add_event(F.event("shop", "ev-3", "Killing", "Stopping container app", "Pod", "web-6d4cf56db6-fghij", typ="Normal"))
            evs, last = await c.watch("/api/v1/events", str(start), 1)
            assert [e["object"]["metadata"]["uid"] for e in evs] == ["ev-3"] and last == str(f.rv)
            evs, last2 = await c.watch("/api/v1/events", last, 1)
            assert evs == [] and last2 == str(f.rv)                      # only the BOOKMARK
            f.oldest_watch_rv = f.rv + 1
            with pytest.raises(K8sError) as e:
                await c.watch("/api/v1/events", last, 1)
            assert e.value.gone and "too old" in e.value.message
            f.watch_http_gone = True
            with pytest.raises(K8sError) as e:
                await c.watch("/api/v1/events", last, 1)
            assert e.value.gone
    run(go())


def test_metrics_discovery_reviews_and_logs():
    f = F.shop_cluster(F.FakeK8s())

    async def go():
        async with _client(f) as c:
            assert await c.metrics_version() is None
            f.metrics = True
            assert await c.metrics_version() == "metrics.k8s.io/v1beta1"
            assert (await c.access_review("list", "pods"))["allowed"] is True
            assert (await c.access_review("list", "secrets"))["allowed"] is False
            assert (await c.access_review("delete", "pods"))["allowed"] is False
            rr = await c.rules_review("default")
            assert rr["incomplete"] is False and rr["resourceRules"][0]["verbs"] == ["get", "list", "watch"]
            txt = await c.pod_log("shop", "web-6d4cf56db6-abcde", container="app", tail_lines=5)
            assert len(txt.strip().splitlines()) == 5 and txt.startswith("2026-11-07T09:55")
            q = next(p for m, p in f.calls if p.endswith("/log"))
            assert q == "/api/v1/namespaces/shop/pods/web-6d4cf56db6-abcde/log"
            with pytest.raises(K8sError) as e:
                await c.pod_log("shop", "web-6d4cf56db6-abcde", container="app", previous=True)
            assert e.value.status == 400 and "previous terminated container" in e.value.message
            assert "panic" in await c.pod_log("shop", "cart-7f9b8c6d5-zzzzz", container="app", previous=True)
    run(go())


# ── TLS against a real local HTTPS server ────────────────────────────────────
class _H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = json.dumps({"major": "1", "minor": "31", "gitVersion": "v1.31.4", "client": bool(self.connection.getpeercert())}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _serve(ca, cert, key, require_client=False):
    d = tempfile.mkdtemp()
    cf, kf, caf = (os.path.join(d, n) for n in ("c.pem", "k.pem", "ca.pem"))
    for p, v in ((cf, cert), (kf, key), (caf, ca)):
        open(p, "w").write(v)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cf, kf)
    if require_client:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(caf)
    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_tls_trusts_only_the_cluster_ca():
    ca, (scert, skey), (ccert, ckey) = _ca_and_leaf()
    other_ca, _, _ = _ca_and_leaf()
    srv = _serve(ca, scert, skey)
    url = f"https://127.0.0.1:{srv.server_address[1]}"

    async def go():
        async with K8sClient(url, token="t", ca_pem=ca) as c:
            assert (await c.version())["gitVersion"] == "v1.31.4"
        for bad in (other_ca, None):
            async with K8sClient(url, token="t", ca_pem=bad) as c:
                with pytest.raises(K8sError) as e:
                    await c.version()
                assert e.value.reason == "TLS" and "not signed by the CA bundle" in str(e.value)
        async with K8sClient(url, token="t", verify_tls=False) as c:
            assert (await c.version())["gitVersion"] == "v1.31.4"
    try:
        run(go())
    finally:
        srv.shutdown()
    with pytest.raises(K8sError, match="not a valid PEM"):
        ssl_context("-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n")
    with pytest.raises(K8sError, match="https://"):
        K8sClient("http://127.0.0.1:8080")


def test_tls_client_certificate_from_kubeconfig():
    ca, (scert, skey), (ccert, ckey) = _ca_and_leaf()
    srv = _serve(ca, scert, skey, require_client=True)
    url = f"https://127.0.0.1:{srv.server_address[1]}"
    x = KC.extract(F.kubeconfig(server=url, client_cert=(ccert, ckey), ca_pem=ca))

    async def go():
        async with K8sClient(x["server"], ca_pem=x["ca_pem"], client_cert_pem=x["client_cert_pem"], client_key_pem=x["client_key_pem"]) as c:
            assert (await c.version())["client"] is True
        async with K8sClient(url, ca_pem=ca) as c:                        # no client certificate → handshake refused
            with pytest.raises(K8sError):
                await c.version()
    try:
        run(go())
    finally:
        srv.shutdown()
    with pytest.raises(K8sError, match="client certificate"):
        ssl_context(ca, True, ccert, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")


# ── manifests ────────────────────────────────────────────────────────────────
def test_manifests_are_valid_and_read_only():
    docs = list(yaml.safe_load_all(MF.readonly_yaml()))
    kinds = [d["kind"] for d in docs]
    assert kinds == ["Namespace", "ServiceAccount", "ClusterRole", "ClusterRoleBinding", "Secret"]
    role = docs[2]
    verbs = {v for r in role["rules"] for v in r["verbs"]}
    assert verbs <= {"get", "list", "watch"}
    res = {(g, x) for r in role["rules"] for g in r["apiGroups"] for x in r["resources"]}
    for need in [("", "pods"), ("", "pods/log"), ("", "nodes"), ("", "events"), ("discovery.k8s.io", "endpointslices"), ("apps", "deployments"),
                 ("batch", "cronjobs"), ("networking.k8s.io", "networkpolicies"), ("autoscaling", "horizontalpodautoscalers"), ("", "persistentvolumes"),
                 ("metrics.k8s.io", "pods"), ("rbac.authorization.k8s.io", "clusterrolebindings")]:
        assert need in res, need
    assert not any(x == "secrets" for _, x in res)
    assert docs[4]["type"] == "kubernetes.io/service-account-token" and docs[4]["metadata"]["annotations"]["kubernetes.io/service-account.name"] == MF.SA
    op = list(yaml.safe_load_all(MF.operator_yaml()))
    rules = {(g, x): set(r["verbs"]) for r in op[0]["rules"] for g in r["apiGroups"] for x in r["resources"]}
    assert "delete" in rules[("", "pods")] and "patch" in rules[("apps", "deployments/scale")] and "patch" in rules[("", "nodes")]
    for c in MF.setup_commands():
        assert all(ord(ch) < 128 for ch in c["command"] + c["label"] + c["what"]), c
        assert c["label"].startswith(("Linux - bash", "Windows - PowerShell")) and c["shell"] in ("bash", "powershell")
        assert c["command"].count("'") % 2 == 0 and c["command"].count("(") == c["command"].count(")")
    h = MF.help_payload()
    assert {p["id"] for p in h["providers"]} == {"oke", "eks", "aks", "gke", "self"} and "not supported" in h["exec_note"]
    assert all(all(ord(ch) < 128 for ch in p["note"] + p["kubeconfig"]) for p in h["providers"])


# ── collector / service map helpers ──────────────────────────────────────────
def test_rollups_and_due_feeds():
    from k8s import collector as CO
    f = F.shop_cluster(F.FakeK8s())
    at = dt.datetime.now(dt.timezone.utc)
    rows = CO.rollups(7, f.objects, at)
    get = lambda scope, ns, m: next(r["value"] for r in rows if r["scope"] == scope and r["namespace"] == ns and r["metric"] == m)  # noqa: E731
    assert get("namespace", "shop", "pods_running") == 5 and get("namespace", "shop", "pods_crashloop") == 1 and get("namespace", "shop", "restarts") == 8
    assert get("cluster", None, "nodes_total") == 2 and get("cluster", None, "nodes_ready") == 1
    cl = SimpleNamespace(state={"last": {"inventory": at.isoformat(), "metrics": (at - dt.timedelta(seconds=90)).isoformat()}})
    assert CO.due_feeds(cl, at) == {"events", "metrics"}
    assert CO.due_feeds(SimpleNamespace(state={}), at) == {"events", "inventory", "metrics"}


def test_service_map_pieces():
    f = F.shop_cluster(F.FakeK8s())
    rows = []
    for k in ("Pod", "Service", "EndpointSlice", "Ingress", "ReplicaSet", "Node"):
        for o in f.objects[k]:
            ok, on = N.owner_of(o["metadata"])
            rows.append(SimpleNamespace(kind=k, namespace=o["metadata"].get("namespace") if k in N.NAMESPACED else None, name=o["metadata"]["name"],
                                        summary=N.summarize(k, o), owner_kind=ok, owner_name=on))
    idx = TP.index_objects(rows)
    assert idx["pod_wl"][("shop", "web-6d4cf56db6-abcde")] == "wl:shop/Deployment/web"
    assert idx["ip_map"]["10.96.0.10"] == "svc:shop/web" and idx["ip_map"]["10.244.1.20"] == "wl:shop/Deployment/cart"
    assert "10.0.0.11" in idx["ip_map"] and idx["ip_map"]["10.0.0.11"] == "node:worker-1"      # hostNetwork pods do not claim the node IP
    nodes, static = TP.static_edges(rows, idx)
    pairs = {(e["source"], e["target"], e["class"]) for e in static}
    assert ("ing:shop/shop", "svc:shop/web", "ingress") in pairs and ("svc:shop/web", "wl:shop/Deployment/web", "endpoints") in pairs
    web = next(e for e in static if e["target"] == "wl:shop/Deployment/web")
    assert web["endpoints"] == 2 and web["ready"] == 2
    t = dt.datetime.now(dt.timezone.utc)
    fr = lambda s, sp, d, dp, b: SimpleNamespace(timestamp=t, agent_name="prod-worker-1", network_src_ip=s, network_src_port=sp, network_dst_ip=d, network_dst_port=dp,  # noqa: E731
                                                 network_transport="tcp", network_bytes_sent=b, network_bytes_recv=0, process_name="java")
    flows = [fr("10.244.1.10", 40000, "10.96.0.20", 80, 1000), fr("10.244.1.20", 40001, "52.95.110.1", 443, 5000), fr("10.244.1.10", 40002, "10.244.1.20", 8080, 300),
             fr("192.0.2.1", 1, "198.51.100.2", 2, 99)]
    edges, table = TP.flow_edges(flows, {}, idx, nodes, static)
    classes = {(e["source"], e["target"]): e["class"] for e in edges}
    assert classes[("wl:shop/Deployment/web", "svc:shop/cart")] == "to_service"
    assert classes[("wl:shop/Deployment/cart", "ext:52.95.110.1")] == "egress"
    assert classes[("wl:shop/Deployment/web", "wl:shop/Deployment/cart")] == "pod_to_pod"
    assert len(table) == 3 and nodes["ext:52.95.110.1"]["bytes"] == 5000          # host traffic unrelated to the cluster dropped
