"""v9.6.6 - WAF gateway nodes on Linode (Akamai Cloud): template validation, the request shapes of
create / describe / NodeBalancer membership / delete and the preflight, against a fake Linode API
(httpx.MockTransport - no real Linode call), plus the API offering Linode next to AWS / Azure / Google Cloud.

    cd src && python -m pytest tests/test_waf_linode966.py -q
"""
import asyncio
import base64
import json
import os
import sys

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cloud import multicloud as MC  # noqa: E402
from cloudmon.base import CloudError  # noqa: E402

T = {"region": "in-maa", "type": "g6-standard-2", "image": "linode/ubuntu24.04", "ssh_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0 ops",
     "firewall_id": "9911", "nodebalancer_id": "5501", "config_ids": "71, 72"}
UD = "#!/bin/bash\nGL_URL='https://glx.bank.in'\nGL_CODE='gbc_x'\necho hi\n"


def test_template():
    t = MC.validate_template("linode", T)
    assert t["config_ids"] == ["71", "72"] and t["private_ip"] is True and MC.has_lb("linode", t)      # a NodeBalancer needs the private address
    plain = MC.validate_template("linode", {"region": "ap-west", "type": "g6-standard-2", "image": "linode/rocky9"})
    assert plain["private_ip"] is False and not MC.has_lb("linode", plain) and plain["ssh_public_key"] is None
    for bad, word in (({**T, "region": ""}, "region is required"), ({**T, "region": "Chennai"}, "region must be a Linode region id"),
                      ({**T, "image": "ubuntu"}, "image must look like"), ({**T, "firewall_id": "fw-1"}, "firewall_id must be the numeric id"),
                      ({**T, "config_ids": "http"}, "config_ids must be numeric"), ({**T, "config_ids": ""}, "go together"),
                      ({**T, "nodebalancer_id": ""}, "go together"), ({**T, "ssh_public_key": "my key"}, "OpenSSH public key")):
        with pytest.raises(MC.TemplateError, match=word):
            MC.validate_template("linode", bad)
    assert "linode" in MC.PROVIDERS and MC.LABEL["linode"] == "Linode (Akamai Cloud)"
    # a label Linode accepts: 3-64 of letters, digits, - _ . without doubled separators, unique per node
    assert MC.vm_name("linode", "Bank WAF__node..1", 12) == "Bank-WAF_node.1-12"
    assert len(MC.vm_name("linode", "x" * 90, 3)) <= 64
    assert MC.linode_ips(["172.105.40.7", "192.168.140.22"]) == ("192.168.140.22", "172.105.40.7")
    assert MC.linode_ips(["172.105.40.7"]) == (None, "172.105.40.7")


def _fake():
    st = {"calls": [], "linodes": {}, "nodes": {"71": [], "72": []}, "next": 4000}

    def handler(req):
        body = json.loads(req.content) if req.content else None
        p = req.url.path[len("/v4"):]
        st["calls"].append((req.method, p, body, req.headers.get("x-filter")))
        assert req.headers["authorization"] == "Bearer tok-123"
        if req.method == "GET" and p == "/linode/instances":
            want = json.loads(req.headers["x-filter"])["label"]
            return httpx.Response(200, json={"data": [v for v in st["linodes"].values() if v["label"] == want]})
        if req.method == "POST" and p == "/linode/instances":
            if st.get("deny"):
                return httpx.Response(401, json={"errors": [{"reason": "Your OAuth token is not authorized to use this endpoint: missing scope linodes:read_write"}]})
            st["next"] += 1
            st["linodes"][str(st["next"])] = {"id": st["next"], "label": body["label"], "status": "provisioning", "ipv4": []}
            return httpx.Response(200, json=st["linodes"][str(st["next"])])
        if p.startswith("/linode/instances/"):
            i = p.rsplit("/", 1)[1]
            if i not in st["linodes"]:
                return httpx.Response(404, json={"errors": [{"reason": "Not found"}]})
            if req.method == "DELETE":
                del st["linodes"][i]
                return httpx.Response(200, json={})
            return httpx.Response(200, json=st["linodes"][i])
        if p == "/regions/in-maa":
            return httpx.Response(200, json={"id": "in-maa", "capabilities": ["Linodes", "NodeBalancers", "Metadata", "Cloud Firewall"]})
        if p == "/regions/us-old":
            return httpx.Response(200, json={"id": "us-old", "capabilities": ["Linodes"]})
        if p.startswith("/linode/types/"):
            return httpx.Response(200, json={"id": p.rsplit("/", 1)[1]})
        if p == "/images/linode/ubuntu24.04":
            return httpx.Response(200, json={"id": "linode/ubuntu24.04", "capabilities": ["cloud-init"]})
        if p == "/images/linode/slackware15.0":
            return httpx.Response(200, json={"id": "linode/slackware15.0", "capabilities": []})
        if p == "/nodebalancers/5501":
            return httpx.Response(200, json={"id": 5501, "label": "waf-nb", "region": st.get("nb_region", "in-maa")})
        if p in ("/nodebalancers/5501/configs/71", "/nodebalancers/5501/configs/72"):
            return httpx.Response(200, json={"id": int(p[-2:]), "port": 80 if p.endswith("71") else 443, "protocol": "tcp"})
        if p.startswith("/nodebalancers/5501/configs/") and "/nodes" in p:
            cfg = p.split("/")[4]
            if req.method == "GET":
                return httpx.Response(200, json={"data": st["nodes"][cfg]})
            if req.method == "POST":
                st["nodes"][cfg].append({"id": 900 + len(st["nodes"][cfg]), **body})
                return httpx.Response(200, json=st["nodes"][cfg][-1])
            st["nodes"][cfg] = [n for n in st["nodes"][cfg] if str(n["id"]) != p.rsplit("/", 1)[1]]
            return httpx.Response(200, json={})
        return httpx.Response(404, json={"errors": [{"reason": "Not found"}]})
    return st, httpx.MockTransport(handler)


def test_create_describe_nodebalancer_delete_and_preflight():
    from cloudmon import linode
    st, tr = _fake()
    t = MC.validate_template("linode", T)

    async def go():
        async with linode.LinodeClient("tok-123", transport=tr) as c:
            name = MC.vm_name("linode", "bank-waf-03", 11)
            r = await MC.launch(c, "linode", t, name, UD, 11, 1, {"guardlynx-node": "11", "guardlynx-group": "Bank WAF"})
            m, p, b, _ = st["calls"][-1]
            assert (m, p) == ("POST", "/linode/instances") and r == {"id": "4001", "state": "PROVISIONING", "extra": {}}
            assert b["label"] == "bank-waf-03-11" and b["region"] == "in-maa" and b["type"] == "g6-standard-2" and b["image"] == "linode/ubuntu24.04"
            assert base64.b64decode(b["metadata"]["user_data"]).decode() == UD                 # the bootstrap, as cloud-init user data
            assert b["authorized_keys"] == [T["ssh_public_key"]] and b["firewall_id"] == 9911 and b["private_ip"] is True and b["booted"] is True
            assert len(b["root_pass"]) >= 40 and b["tags"] == ["guardlynx", "guardlynx-group:Bank-WAF", "guardlynx-node:11"]
            pw = b["root_pass"]
            # a retry of the same node finds the Linode by its label instead of creating a second one
            again = await MC.launch(c, "linode", t, name, UD, 11, 2, {})
            assert again["id"] == "4001" and [x[:2] for x in st["calls"]].count(("POST", "/linode/instances")) == 1
            assert pw not in json.dumps(again) and pw not in json.dumps(r)                      # the root password is never kept

            d = await MC.describe(c, "linode", t, "4001", {})
            assert d == {"state": "PROVISIONING", "private_ip": None, "public_ip": None}
            st["linodes"]["4001"].update(status="running", ipv4=["172.105.40.7", "192.168.140.22"])
            d = await MC.describe(c, "linode", t, "4001", {})
            assert d == {"state": "RUNNING", "private_ip": "192.168.140.22", "public_ip": "172.105.40.7"}

            notes = await MC.lb_set(c, "linode", t, "4001", d["private_ip"], {}, True)
            assert notes == ["added to NodeBalancer 5501 port 80 as 192.168.140.22:80", "added to NodeBalancer 5501 port 443 as 192.168.140.22:443"]
            assert st["nodes"]["72"][0] == {"id": 900, "address": "192.168.140.22:443", "label": "glx-4001", "weight": 100, "mode": "accept"}
            assert "already a node" in (await MC.lb_set(c, "linode", t, "4001", d["private_ip"], {}, True))[0] and len(st["nodes"]["71"]) == 1
            notes = await MC.lb_set(c, "linode", t, "4001", d["private_ip"], {}, False)
            assert notes == ["removed from NodeBalancer 5501 port 80", "removed from NodeBalancer 5501 port 443"] and st["nodes"] == {"71": [], "72": []}
            with pytest.raises(CloudError, match="no private IPv4"):
                await MC.lb_set(c, "linode", t, "4001", None, {}, True)

            assert (await MC.terminate(c, "linode", t, "4001", {})) == ["Linode 4001 deleted (its disks with it)"]
            assert (await MC.terminate(c, "linode", t, "4001", {})) == ["the Linode no longer exists"]
            assert (await MC.describe(c, "linode", t, "4001", {}))["state"] == "TERMINATED"

            # without a NodeBalancer the node's address is its public one
            plain = MC.validate_template("linode", {"region": "in-maa", "type": "g6-standard-2", "image": "linode/ubuntu24.04"})
            r2 = await MC.launch(c, "linode", plain, "solo-1", UD, 12, 1, {})
            assert "authorized_keys" not in st["calls"][-1][2] and "firewall_id" not in st["calls"][-1][2] and st["calls"][-1][2]["private_ip"] is False
            st["linodes"][r2["id"]].update(status="running", ipv4=["172.105.40.9"])
            assert (await MC.describe(c, "linode", plain, r2["id"], {})) == {"state": "RUNNING", "private_ip": "172.105.40.9", "public_ip": "172.105.40.9"}
            assert await MC.lb_set(c, "linode", plain, r2["id"], "172.105.40.9", {}, True) == []

            # preflight: region has Metadata, image has cloud-init, NodeBalancer in the same region, configs listed
            ck = await MC.preflight(c, "linode", t)
            msgs = " | ".join(f"{x['level']}:{x['message']}" for x in ck)
            assert "ok:region in-maa has the Metadata service" in msgs and "ok:image linode/ubuntu24.04 supports cloud-init" in msgs
            assert "ok:NodeBalancer 5501 (waf-nb) is in in-maa" in msgs and "ok:NodeBalancer config 72: port 443 tcp" in msgs
            assert not [x for x in ck if x["level"] == "error"] and "Linodes: Read/Write and NodeBalancers: Read/Write" in msgs
            bad = await MC.preflight(c, "linode", {**t, "region": "us-old", "image": "linode/slackware15.0"})
            errs = [x["message"] for x in bad if x["level"] == "error"]
            assert any("has no Metadata service" in e for e in errs) and any("does not support cloud-init" in e for e in errs) and any("both must be in one region" in e for e in errs)
            ck = await MC.preflight(c, "linode", plain)
            assert any(x["level"] == "warn" and "nodebalancer_id and config_ids" in x["message"] for x in ck)

            # a read-only token: the error names the scopes to add
            st["deny"] = True
            with pytest.raises(CloudError) as e:
                await MC.launch(c, "linode", t, "denied-1", UD, 13, 1, {})
            assert e.value.permission and "Linodes: Read/Write and NodeBalancers: Read/Write" in str(e.value)
    asyncio.run(go())


@pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_api_offers_linode():
    import uuid

    async def go():
        from sqlalchemy import delete
        from main import app
        from auth.jwt_auth import create_access_token
        from db.db import create_db_and_tables, get_async_session
        from models.cloudmon_model import CloudMonAccounts
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': f'it-{tag}@bank.in', 'role': 'super_admin'})}"}
        async with get_async_session() as db:
            a = CloudMonAccounts(provider="linode", name=f"linode-{tag}")
            db.add(a); await db.commit()
            aid = a.id
        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1") as c:
                d = (await c.get("/waf/frontdoor/options", headers=H)).json()["data"]
                assert "linode" in d["providers"] and d["provider_labels"]["linode"] == "Linode (Akamai Cloud)"
                assert [f["key"] for f in d["fields"]["linode"] if f["required"]] == ["region", "type", "image"]
                assert {"nodebalancer_id", "config_ids", "firewall_id", "ssh_public_key"} <= {f["key"] for f in d["fields"]["linode"]}
                assert any(x["id"] == aid and x["provider"] == "linode" for x in d["accounts"])
        finally:
            async with get_async_session() as db:
                await db.execute(delete(CloudMonAccounts).where(CloudMonAccounts.id == aid))
                await db.commit()
    asyncio.run(go())
