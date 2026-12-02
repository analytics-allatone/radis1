"""v9.5 WAF nodes on AWS / Azure / Google Cloud (cloud/multicloud.py), DNS failover decisions, LB pair
rendering: request shapes against fakes (httpx.MockTransport, no real cloud call), validated with the
real `nginx -t` where nginx is installed.

    cd src && python -m pytest tests/test_waf_multicloud.py -q
"""
import asyncio
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import parse_qs

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cloud import multicloud as MC  # noqa: E402
from waf_engine import dns_failover as DF  # noqa: E402
from waf_engine import gateway_render as G  # noqa: E402

AWS_T = {"region": "ap-south-1", "image_id": "ami-0abc", "instance_type": "t3.medium", "subnet_id": "subnet-1",
         "security_group_ids": "sg-1, sg-2", "assign_public_ip": True, "target_group_arns": [
             "arn:aws:elasticloadbalancing:ap-south-1:123:targetgroup/waf-80/aa", "arn:aws:elasticloadbalancing:ap-south-1:123:targetgroup/waf-443/bb"]}
AZ_T = {"subscription_id": "11111111-2222-3333-4444-555555555555", "resource_group": "waf-rg", "location": "centralindia",
        "vm_size": "Standard_B2s", "subnet_id": "/subscriptions/1/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/v/subnets/s",
        "image": "Canonical:ubuntu-24_04-lts:server:latest", "admin_username": "glxadmin", "ssh_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0 me",
        "public_ip": True, "backend_pool_ids": "/subscriptions/1/resourceGroups/net/providers/Microsoft.Network/loadBalancers/lb/backendAddressPools/waf"}
GCP_T = {"project": "bank-waf", "zone": "asia-south1-a", "machine_type": "e2-standard-2",
         "subnetwork": "projects/bank-waf/regions/asia-south1/subnetworks/waf", "image": "projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64",
         "external_ip": True, "network_tags": "waf", "instance_group": "waf-nodes"}
UD = "#!/bin/bash\nGL_URL='https://glx.bank.in'\nGL_CODE='gbc_x'\necho hi\n"


# ── templates ────────────────────────────────────────────────────────────────
def test_templates_validate_and_normalise():
    a = MC.validate_template("aws", AWS_T)
    assert a["security_group_ids"] == ["sg-1", "sg-2"] and a["assign_public_ip"] is True and a["target_type"] == "instance"
    assert MC.has_lb("aws", a)
    with pytest.raises(MC.TemplateError, match="instance_type is required"):
        MC.validate_template("aws", {**AWS_T, "instance_type": ""})
    with pytest.raises(MC.TemplateError, match="root_device"):
        MC.validate_template("aws", {**AWS_T, "volume_gb": 30})
    with pytest.raises(MC.TemplateError, match="region"):
        MC.validate_template("aws", {**AWS_T, "region": "mumbai"})
    z = MC.validate_template("azure", AZ_T)
    assert z["backend_pool_ids"] and z["public_ip"]
    with pytest.raises(MC.TemplateError, match="publisher:offer:sku:version"):
        MC.validate_template("azure", {**AZ_T, "image": "ubuntu"})
    with pytest.raises(MC.TemplateError, match="OpenSSH public key"):
        MC.validate_template("azure", {**AZ_T, "ssh_public_key": "not a key"})
    with pytest.raises(MC.TemplateError, match="admin_username"):
        MC.validate_template("azure", {**AZ_T, "admin_username": "root"})
    g = MC.validate_template("gcp", GCP_T)
    assert g["network_tags"] == ["waf"] and MC.has_lb("gcp", g)
    with pytest.raises(MC.TemplateError, match="instance_group"):
        MC.validate_template("gcp", {**GCP_T, "instance_group": "Bad Name"})
    with pytest.raises(MC.TemplateError, match="provider"):
        MC.validate_template("oci", {})
    assert MC.vm_name("gcp", "Bank WAF-03", 17) == "bank-waf-03-17" and MC.vm_name("gcp", "9x", 2).startswith("glx-")


# ── AWS ──────────────────────────────────────────────────────────────────────
class FakeAwsNodes:
    def __init__(self):
        self.calls = []
        self.polls = 0

    def handler(self, req: httpx.Request) -> httpx.Response:
        assert req.headers["authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIATEST/")
        svc = req.url.host.split(".")[0]
        form = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
        self.calls.append((svc, form))
        a = form["Action"]
        if a == "RunInstances":
            return httpx.Response(200, text="<RunInstancesResponse xmlns='http://ec2.amazonaws.com/doc/2016-11-15/'><instancesSet><item>"
                                             "<instanceId>i-0abc</instanceId><instanceState><name>pending</name></instanceState></item>"
                                             "</instancesSet></RunInstancesResponse>")
        if a == "DescribeInstances":
            self.polls += 1
            st = "pending" if self.polls < 2 else "running"
            return httpx.Response(200, text=f"<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-0abc</instanceId>"
                                             f"<instanceState><name>{st}</name></instanceState><privateIpAddress>10.1.0.5</privateIpAddress>"
                                             f"<ipAddress>3.3.3.3</ipAddress></item></instancesSet></item></reservationSet></DescribeInstancesResponse>")
        if a in ("RegisterTargets", "DeregisterTargets", "TerminateInstances"):
            return httpx.Response(200, text=f"<{a}Response/>")
        if a == "DescribeSubnets":
            return httpx.Response(200, text="<DescribeSubnetsResponse><subnetSet><item><subnetId>subnet-1</subnetId></item></subnetSet></DescribeSubnetsResponse>")
        if a == "DescribeImages":
            return httpx.Response(200, text="<DescribeImagesResponse><imagesSet/></DescribeImagesResponse>")
        return httpx.Response(400, text=f"<Response><Errors><Error><Code>InvalidAction</Code><Message>{a}</Message></Error></Errors></Response>")


def _aws_client(fake):
    from cloudmon import aws
    return aws.AwsClient(aws.AwsCredentials("AKIATEST", "secret"), transport=httpx.MockTransport(fake.handler))


def test_aws_launch_describe_lb_terminate_and_preflight():
    fake = FakeAwsNodes()
    t = MC.validate_template("aws", AWS_T)

    async def go():
        c = _aws_client(fake)
        try:
            r = await MC.launch(c, "aws", t, "bank-waf-03", UD, 7, 1, {"guardlynx-node": "7"})
            assert r == {"id": "i-0abc", "state": "PROVISIONING", "extra": {}}
            svc, run = fake.calls[-1]
            assert svc == "ec2" and run["ImageId"] == "ami-0abc" and run["InstanceType"] == "t3.medium" and run["ClientToken"] == "guardlynx-node-7-1"
            assert base64.b64decode(run["UserData"]).decode() == UD
            # public IP: the subnet / groups go on the primary network interface, not the top level
            assert run["NetworkInterface.1.AssociatePublicIpAddress"] == "true" and run["NetworkInterface.1.SecurityGroupId.2"] == "sg-2"
            assert "SubnetId" not in run and run["TagSpecification.1.Tag.1.Key"] == "Name" and run["TagSpecification.1.Tag.2.Value"] == "7"
            assert (await MC.describe(c, "aws", t, "i-0abc", {}))["state"] == "PROVISIONING"
            d = await MC.describe(c, "aws", t, "i-0abc", {})
            assert d == {"state": "RUNNING", "private_ip": "10.1.0.5", "public_ip": "3.3.3.3"}
            notes = await MC.lb_set(c, "aws", t, "i-0abc", "10.1.0.5", {}, True)
            regs = [f for s, f in fake.calls if f["Action"] == "RegisterTargets"]
            assert [x["Targets.member.1.Id"] for x in regs] == ["i-0abc", "i-0abc"] and len(notes) == 2
            assert fake.calls[-1][0] == "elasticloadbalancing" and regs[0]["Version"] == "2015-12-01"
            ip_t = {**t, "target_type": "ip"}
            await MC.lb_set(c, "aws", ip_t, "i-0abc", "10.1.0.5", {}, False)
            assert fake.calls[-1][1]["Action"] == "DeregisterTargets" and fake.calls[-1][1]["Targets.member.1.Id"] == "10.1.0.5"
            assert "terminated" in (await MC.terminate(c, "aws", t, "i-0abc", {}))[0]
            checks = await MC.preflight(c, "aws", t)
            assert [x["level"] for x in checks] == ["ok", "error"] and "ami-0abc not found" in checks[1]["message"]
            priv = await MC.launch(c, "aws", {**t, "assign_public_ip": False, "key_name": "ops", "volume_gb": 40, "root_device": "/dev/xvda"},
                                   "n", UD, 8, 2, {})
            assert priv["id"] == "i-0abc"
            p2 = fake.calls[-1][1]
            assert p2["SubnetId"] == "subnet-1" and p2["SecurityGroupId.1"] == "sg-1" and p2["KeyName"] == "ops"
            assert p2["BlockDeviceMapping.1.Ebs.VolumeSize"] == "40" and "NetworkInterface.1.SubnetId" not in p2
        finally:
            await c.aclose()
    asyncio.run(go())


# ── Azure ────────────────────────────────────────────────────────────────────
class FakeAzureNodes:
    def __init__(self):
        self.calls = []
        self.nic = None

    def handler(self, req: httpx.Request) -> httpx.Response:
        if req.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tokA", "expires_in": 3600, "token_type": "Bearer"})
        assert req.headers["authorization"] == "Bearer tokA"
        body = json.loads(req.content) if req.content else None
        self.calls.append((req.method, req.url.path, dict(req.url.params), body))
        p = req.url.path
        if "networkInterfaces" in p:
            if req.method == "PUT":
                self.nic = body
                self.nic["properties"]["ipConfigurations"][0]["properties"]["privateIPAddress"] = "10.2.0.4"
                return httpx.Response(200, json={**self.nic, "id": p})
            if req.method == "GET":
                return httpx.Response(200, json={**self.nic, "id": p})
            if req.method == "DELETE":
                return httpx.Response(404, json={"error": {"code": "NotFound", "message": "gone with the VM"}})
        if "publicIPAddresses" in p:
            if req.method == "GET":
                return httpx.Response(200, json={"properties": {"ipAddress": "20.1.1.1"}})
            return httpx.Response(200 if req.method == "PUT" else 202, json=body or {})
        if "virtualMachines" in p:
            if req.method == "PUT":
                return httpx.Response(201, json={"id": p, "properties": {"provisioningState": "Creating"}})
            if req.method == "GET":
                return httpx.Response(200, json={"properties": {"provisioningState": "Succeeded", "instanceView": {
                    "statuses": [{"code": "ProvisioningState/succeeded"}, {"code": "PowerState/running"}]}}})
            if req.method == "DELETE":
                return httpx.Response(202)
        return httpx.Response(404, json={"error": {"code": "NotFound", "message": p}})


def test_azure_nic_vm_pool_membership_and_delete():
    from cloudmon import azure
    fake = FakeAzureNodes()
    t = MC.validate_template("azure", AZ_T)

    async def go():
        async with azure.AzureClient("tenant", "client", "secret", transport=httpx.MockTransport(fake.handler)) as c:
            r = await MC.launch(c, "azure", t, "bank-waf-03", UD, 9, 1, {"guardlynx-node": "9"})
            puts = [(p, b) for m, p, q, b in fake.calls if m == "PUT"]
            assert [p.rsplit("/", 2)[-2] for p, _ in puts] == ["publicIPAddresses", "networkInterfaces", "virtualMachines"]
            nic = puts[1][1]["properties"]["ipConfigurations"][0]["properties"]
            assert nic["subnet"]["id"] == t["subnet_id"] and nic["publicIPAddress"]["id"].endswith("/bank-waf-03-pip")
            assert "loadBalancerBackendAddressPools" not in nic          # joins the pool only once it serves
            vm = puts[2][1]["properties"]
            assert vm["storageProfile"]["imageReference"] == {"publisher": "Canonical", "offer": "ubuntu-24_04-lts", "sku": "server", "version": "latest"}
            assert base64.b64decode(vm["osProfile"]["customData"]).decode() == UD
            assert vm["osProfile"]["linuxConfiguration"]["disablePasswordAuthentication"] is True
            assert vm["networkProfile"]["networkInterfaces"][0]["properties"]["deleteOption"] == "Delete"
            assert all(q.get("api-version") == "2023-09-01" for m, p, q, b in fake.calls)
            d = await MC.describe(c, "azure", t, r["id"], r["extra"])
            assert d == {"state": "RUNNING", "private_ip": "10.2.0.4", "public_ip": "20.1.1.1"}
            await MC.lb_set(c, "azure", t, r["id"], "10.2.0.4", r["extra"], True)
            ipc = fake.nic["properties"]["ipConfigurations"][0]["properties"]
            assert [x["id"] for x in ipc["loadBalancerBackendAddressPools"]] == t["backend_pool_ids"]
            await MC.lb_set(c, "azure", t, r["id"], "10.2.0.4", r["extra"], False)
            assert fake.nic["properties"]["ipConfigurations"][0]["properties"]["loadBalancerBackendAddressPools"] == []
            notes = await MC.terminate(c, "azure", t, r["id"], r["extra"])
            assert notes[0].startswith("VM deleted") and "public IP deleted" in notes
    asyncio.run(go())


# ── Google Cloud ─────────────────────────────────────────────────────────────
def test_gcp_insert_startup_guard_and_instance_group():
    from cloudmon import gcp
    from tests.fake_clouds import gcp_service_account
    calls = []

    def handler(req):
        if req.url.host == "oauth2.googleapis.com":
            return httpx.Response(200, json={"access_token": "ya29.x", "expires_in": 3600})
        body = json.loads(req.content) if req.content else None
        calls.append((req.method, req.url.path, dict(req.url.params), body))
        if req.method == "GET" and req.url.path.endswith("/instances/bank-waf-03-11"):
            return httpx.Response(200, json={"status": "RUNNING", "selfLink": "https://compute.googleapis.com/compute/v1/x/instances/bank-waf-03-11",
                                             "networkInterfaces": [{"networkIP": "10.3.0.7", "accessConfigs": [{"natIP": "34.1.1.1"}]}]})
        if req.url.path.endswith("/addInstances") and len([c for c in calls if c[1].endswith("/addInstances")]) > 1:
            return httpx.Response(400, json={"error": {"code": 400, "message": "memberAlreadyExists", "errors": [{"reason": "memberAlreadyExists"}]}})
        return httpx.Response(200, json={"kind": "compute#operation", "status": "RUNNING"})
    t = MC.validate_template("gcp", GCP_T)

    async def go():
        async with gcp.GcpClient(gcp_service_account(), transport=httpx.MockTransport(handler)) as c:
            name = MC.vm_name("gcp", "bank-waf-03", 11)
            r = await MC.launch(c, "gcp", t, name, UD, 11, 1, {"guardlynx-node": "11", "Guardlynx-Group": "Bank WAF"})
            m, p, q, b = calls[-1]
            assert m == "POST" and p.endswith("/zones/asia-south1-a/instances") and q["requestId"]
            assert b["machineType"] == "zones/asia-south1-a/machineTypes/e2-standard-2" and b["tags"] == {"items": ["waf"]}
            assert b["networkInterfaces"][0]["accessConfigs"][0]["type"] == "ONE_TO_ONE_NAT"
            script = b["metadata"]["items"][0]["value"]
            assert script.startswith("#!/bin/bash\n") and "[ -f /var/lib/guardlynx-bootstrap.done ] && exit 0" in script and "GL_CODE='gbc_x'" in script
            assert b["labels"] == {"guardlynx-node": "11", "guardlynx-group": "bank-waf"}
            # same node + attempt → same requestId (idempotent insert)
            await MC.launch(c, "gcp", t, name, UD, 11, 1, {})
            assert calls[-1][2]["requestId"] == q["requestId"]
            d = await MC.describe(c, "gcp", t, r["id"], {})
            assert d["state"] == "RUNNING" and d["private_ip"] == "10.3.0.7" and d["public_ip"] == "34.1.1.1"
            await MC.lb_set(c, "gcp", t, r["id"], d["private_ip"], {"self_link": d["self_link"]}, True)
            assert calls[-1][1].endswith("/instanceGroups/waf-nodes/addInstances") and calls[-1][3] == {"instances": [{"instance": d["self_link"]}]}
            await MC.lb_set(c, "gcp", t, r["id"], d["private_ip"], {"self_link": d["self_link"]}, True)     # already a member: fine
            await MC.lb_set(c, "gcp", t, r["id"], d["private_ip"], {"self_link": d["self_link"]}, False)
            assert calls[-1][1].endswith("/removeInstances")
            assert "deleted" in (await MC.terminate(c, "gcp", t, r["id"], {}))[0]
    asyncio.run(go())


# ── DNS failover decisions ───────────────────────────────────────────────────
def _m(i, ok, ips=None):
    return {"id": i, "name": f"n{i}", "ips": ips or [f"1.1.1.{i}"], "healthy": ok, "why": "healthy" if ok else "not reporting"}


def test_dns_failover_damping_readd_and_never_empty():
    s = {"enabled": True, "ttl": 60, "fail_checks": 2, "ok_checks": 2}
    st = DF.decide([_m(1, True), _m(2, True)], {}, s)
    assert st["addresses"] == ["1.1.1.1", "1.1.1.2"] and not st["changed"]
    st = DF.decide([_m(1, True), _m(2, False)], st, s)              # 1st bad check: stays
    assert st["addresses"] == ["1.1.1.1", "1.1.1.2"] and not st["removed"]
    st = DF.decide([_m(1, True), _m(2, False)], st, s)              # 2nd: removed
    assert st["addresses"] == ["1.1.1.1"] and st["removed"] == ["n2 (not reporting)"] and st["changed"]
    st = DF.decide([_m(1, True), _m(2, True)], st, s)               # 1 good check: not yet back
    assert st["addresses"] == ["1.1.1.1"]
    st = DF.decide([_m(1, True), _m(2, True)], st, s)
    assert st["addresses"] == ["1.1.1.1", "1.1.1.2"] and st["added"] == ["n2"]
    for _ in range(3):
        st = DF.decide([_m(1, False), _m(2, False)], st, s)
    assert st["addresses"] == ["1.1.1.1", "1.1.1.2"] and st["held"] and not st["removed"]   # never empty


# ── LB pair rendering ────────────────────────────────────────────────────────
def test_pp_lines_and_lb_render():
    st = {"proxy_protocol": {"from": ["10.0.0.11", "10.0.0.12", "10.0.0.100", "x; evil"], "http": 8080, "https": 8443}}
    assert G.pp_lines(st, False) == ["    listen 8080 proxy_protocol;", "    set_real_ip_from 10.0.0.11;", "    set_real_ip_from 10.0.0.12;",
                                     "    set_real_ip_from 10.0.0.100;", "    real_ip_header proxy_protocol;"]
    assert G.pp_lines({"proxy_protocol": {"from": []}}, True) == [] and G.pp_lines({}, False) == []
    b = G.render_lb({"group": "bank", "upstreams": [{"name": "w1", "ip": "10.0.0.5"}, {"name": "w2", "ip": "10.0.0.6"}]})
    conf = b["files"]["stream/lb.conf"]
    assert "server 10.0.0.5:8443 max_fails=2 fail_timeout=10s;" in conf and conf.count("proxy_protocol on;") == 2
    assert "hash $remote_addr consistent;" in conf and not b["warnings"]
    empty = G.render_lb({"group": "bank", "upstreams": []})
    assert "server 127.0.0.1:9 down;" in empty["files"]["stream/lb.conf"] and empty["warnings"]
    assert G.render_lb({"group": "bank", "upstreams": [{"name": "w1", "ip": "10.0.0.5"}]})["version"] != b["version"]


def _nginx_stream_ok():
    return bool(shutil.which("nginx")) and os.path.exists("/usr/lib/nginx/modules/ngx_stream_module.so")


@pytest.mark.skipif(not _nginx_stream_ok(), reason="nginx with the stream module not installed")
def test_real_nginx_accepts_the_lb_config():
    d = tempfile.mkdtemp(prefix="lbtest-")
    try:
        os.makedirs(os.path.join(d, "stream"))
        b = G.render_lb({"group": "bank", "upstreams": [{"name": "w1", "ip": "10.0.0.5"}]})
        with open(os.path.join(d, "stream", "lb.conf"), "w") as f:
            f.write(b["files"]["stream/lb.conf"])
        with open(os.path.join(d, "nginx.conf"), "w") as f:
            f.write(f"load_module /usr/lib/nginx/modules/ngx_stream_module.so;\npid {d}/n.pid;\nerror_log {d}/e.log;\n"
                    f"events {{ worker_connections 64; }}\nstream {{ include {d}/stream/*.conf; }}\n")
        r = subprocess.run(["nginx", "-t", "-c", os.path.join(d, "nginx.conf")], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_real_nginx_accepts_proxy_protocol_sites():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from nginx_harness import nginx_available, nginx_test
    if not nginx_available():
        pytest.skip("nginx with ModSecurity + CRS not installed")
    pool = {"id": 1, "name": "default", "servers": [{"host": "127.0.0.1", "port": 8099, "scheme": "http"}]}
    sites = [{"id": 5, "name": "a", "hostname": "netbanking.bank.in", "mode": "enforce", "tls": False, "rules": [], "pools": [pool],
              "routes": [], "default_pool_id": 1, "cert": None, "redirects": [], "acme": {}}]
    out = G.render({"sites": sites, "blocklist": [], "settings": {"node_local": True, "geo_dims": True,
                                                                  "proxy_protocol": {"from": ["10.0.0.11", "10.0.0.100"], "http": 8080, "https": 8443}}})
    site = out["files"]["sites/site-5.conf"]
    assert "listen 8080 proxy_protocol;" in site and "real_ip_header proxy_protocol;" in site
    assert "listen 8443 ssl proxy_protocol default_server;" in out["files"]["http.conf"]
    rc, msg = nginx_test(out["files"])
    assert rc == 0, msg


def test_bootstrap_args_role_and_proxy_protocol():
    from cloud import bootstrap as BS
    assert BS.safe_args(["--role", "lb", "--proxy-protocol", "--open-firewall"]) == ["--role", "lb", "--proxy-protocol", "--open-firewall"]
    with pytest.raises(ValueError, match="--role must be waf or lb"):
        BS.safe_args(["--role", "root"])
