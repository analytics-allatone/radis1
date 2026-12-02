"""v9.7.2 - Linode in WAF -> Enable HA without typing ids: live lists from the account, and the NodeBalancer
created by RADIS (TCP 80 / 443 with PROXY protocol, so the gateways still see the visitor's address).

    cd src && WAF_IT_DB=1 python -m pytest tests/test_waf_linode972.py -q

Linode is a stand-in that answers the documented API v4 paths; no call reached the real Linode API.
"""
import asyncio
import json
import os
import sys
import uuid

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cloud import multicloud as MC          # noqa: E402

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ9nB1yQwq8kq0e7fJ6mV1mUu9m2m9Yh0Wm0b6z1cQeX ops@bank"
T = {"region": "in-maa", "type": "g6-standard-2", "image": "linode/ubuntu24.04", "create_nodebalancer": True}


def fake(fail_config_port=None, old_api=False, deny=()):
    st = {"calls": [], "nbs": {}, "nodes": {}, "deleted": [], "next": 7000}

    def page(rows):
        return httpx.Response(200, json={"data": rows, "page": 1, "pages": 1, "results": len(rows)})

    def handler(req):
        body = json.loads(req.content) if req.content else None
        p = req.url.path[len("/v4"):]
        st["calls"].append((req.method, p, body))
        assert req.headers["authorization"] == "Bearer tok-123"
        if any(p.startswith(d) for d in deny):
            return httpx.Response(403, json={"errors": [{"reason": "Unauthorized"}]})
        if req.method == "GET" and p == "/regions":
            return page([{"id": "us-old", "label": "Dallas, TX", "country": "us", "capabilities": ["Linodes"], "status": "ok"},
                         {"id": "in-maa", "label": "Chennai, IN", "country": "in", "capabilities": ["Linodes", "NodeBalancers", "Metadata"], "status": "ok"}])
        if req.method == "GET" and p == "/linode/types":
            return page([{"id": "g6-nanode-1", "label": "Nanode 1GB", "vcpus": 1, "memory": 1024, "class": "nanode", "price": {"monthly": 5}},
                         {"id": "g6-standard-4", "label": "Linode 8GB", "vcpus": 4, "memory": 8192, "class": "standard", "price": {"monthly": 48}},
                         {"id": "g6-standard-2", "label": "Linode 4GB", "vcpus": 2, "memory": 4096, "class": "standard", "price": {"monthly": 24}},
                         {"id": "g1-gpu-rtx6000-1", "label": "GPU", "vcpus": 8, "memory": 32768, "class": "gpu", "price": {"monthly": 1000}}])
        if req.method == "GET" and p == "/images":
            return page([{"id": "linode/ubuntu24.04", "label": "Ubuntu 24.04 LTS", "is_public": True, "capabilities": ["cloud-init"], "status": "available"},
                         {"id": "linode/slackware15.0", "label": "Slackware 15.0", "is_public": True, "capabilities": [], "status": "available"},
                         {"id": "linode/ubuntu20.04", "label": "Ubuntu 20.04", "is_public": True, "capabilities": ["cloud-init"], "deprecated": True}])
        if req.method == "GET" and p == "/networking/firewalls":
            return page([{"id": 9911, "label": "waf-fw", "status": "enabled"}])
        if req.method == "GET" and p == "/profile/sshkeys":
            return page([{"id": 1, "label": "ops", "ssh_key": KEY}])
        if req.method == "GET" and p == "/nodebalancers":
            return page([{"id": int(i), **v} for i, v in st["nbs"].items()])
        if req.method == "POST" and p == "/nodebalancers":
            if old_api and "backend_connectivity" in body:
                return httpx.Response(400, json={"errors": [{"field": "backend_connectivity", "reason": "backend_connectivity is not a valid field"}]})
            st["next"] += 1
            st["nbs"][str(st["next"])] = {"label": body["label"], "region": body["region"], "ipv4": "172.105.50.9", "hostname": "nb-172-105-50-9.in-maa.nodebalancer.linode.com",
                                         "configs": {}, "body": body}
            return httpx.Response(200, json={"id": st["next"], **{k: v for k, v in st["nbs"][str(st["next"])].items() if k not in ("configs", "body")}})
        parts = p.strip("/").split("/")
        if parts[0] == "nodebalancers" and len(parts) >= 2 and parts[1] in st["nbs"]:
            nb = st["nbs"][parts[1]]
            if len(parts) == 2 and req.method == "DELETE":
                st["deleted"].append(parts[1])
                del st["nbs"][parts[1]]
                return httpx.Response(200, json={})
            if len(parts) == 3 and parts[2] == "configs":
                if req.method == "GET":
                    return page([{"id": int(k), **v} for k, v in nb["configs"].items()])
                if body["port"] == fail_config_port:
                    return httpx.Response(400, json={"errors": [{"field": "port", "reason": "port is already in use"}]})
                st["next"] += 1
                nb["configs"][str(st["next"])] = body
                return httpx.Response(200, json={"id": st["next"], **body})
            if len(parts) == 4 and parts[2] == "configs":
                return httpx.Response(200, json={"id": int(parts[3]), **nb["configs"][parts[3]]})
            if len(parts) >= 5 and parts[4] == "nodes":
                lst = st["nodes"].setdefault(parts[3], [])
                if req.method == "GET":
                    return page(lst)
                lst.append({"id": 900 + len(lst), **body})
                return httpx.Response(200, json=lst[-1])
        return httpx.Response(404, json={"errors": [{"reason": "Not found"}]})
    return st, httpx.MockTransport(handler)


def test_template_and_labels():
    t = MC.validate_template("linode", T)
    assert t["create_nodebalancer"] is True and t["private_ip"] is True and t["proxy_protocol"] is False and not MC.has_lb("linode", t)
    t2 = MC.validate_template("linode", {**T, "nodebalancer_id": "5501", "config_ids": "71,72"})
    assert t2["create_nodebalancer"] is False and MC.has_lb("linode", t2)                      # one that exists is used, none is created
    assert MC.validate_template("linode", {**T, "create_nodebalancer": False, "proxy_protocol": True})["proxy_protocol"] is False
    assert MC.linode_label("Bank WAF / prod__1") == "glx-Bank-WAF-prod-1" and len(MC.linode_label("x" * 80)) <= 32 and MC.linode_label("") == "glx"


def test_live_lists_only_usable_choices():
    from cloudmon import linode
    st, tr = fake(deny=("/networking/firewalls",))

    async def go():
        async with linode.LinodeClient("tok-123", transport=tr) as c:
            await MC.linode_create_nodebalancer(c, MC.validate_template("linode", T), "old")
            return await MC.linode_options(c)
    o = asyncio.run(go())
    assert [r["id"] for r in o["regions"]] == ["in-maa", "us-old"] and o["regions"][0]["metadata"] is True and o["regions"][1]["metadata"] is False
    assert [t["id"] for t in o["types"]] == ["g6-standard-2", "g6-standard-4"]                 # 2 vCPU / 4 GB and up, cheapest first; no GPU, no nanode
    assert [i["id"] for i in o["images"]] == ["linode/ubuntu24.04"]                            # cloud-init, not deprecated
    assert o["ssh_keys"] == [{"label": "ops", "ssh_key": KEY}]
    assert o["firewalls"] == [] and "Unauthorized" in o["errors"]["firewalls"]                 # one refused list does not hide the others
    nb = o["nodebalancers"][0]
    assert nb["label"] == "glx-old" and nb["region"] == "in-maa" and sorted(x["port"] for x in nb["configs"]) == [80, 443]


def test_nodebalancer_is_created_with_proxy_protocol_and_cleaned_up_on_failure():
    from cloudmon import linode
    t = MC.validate_template("linode", {**T, "firewall_id": "9911"})

    async def make(**kw):
        st, tr = fake(**kw)
        async with linode.LinodeClient("tok-123", transport=tr) as c:
            try:
                return st, await MC.linode_create_nodebalancer(c, t, "Bank WAF"), c
            except MC.CloudError as e:
                return st, e, c
    st, nb, _ = asyncio.run(make())
    made = st["nbs"][nb["nodebalancer_id"]]
    assert made["body"] == {"region": "in-maa", "label": "glx-Bank-WAF", "client_conn_throttle": 0, "backend_connectivity": "legacy", "firewall_id": 9911}
    assert len(nb["config_ids"]) == 2 and nb["ipv4"] == "172.105.50.9"
    for cid, port in zip(nb["config_ids"], (80, 443)):
        cfg = made["configs"][cid]
        assert cfg["port"] == port and cfg["protocol"] == "tcp" and cfg["proxy_protocol"] == "v1" and cfg["check"] == "connection"
    st, e, _ = asyncio.run(make(fail_config_port=443))                                         # half-made: removed again, the reason is Linode's
    assert isinstance(e, MC.CloudError) and "already in use" in str(e) and st["nbs"] == {} and len(st["deleted"]) == 1
    st, nb, _ = asyncio.run(make(old_api=True))                                                # an API that does not know backend_connectivity
    assert "backend_connectivity" not in st["nbs"][nb["nodebalancer_id"]]["body"]


def test_nodes_join_on_the_proxy_protocol_ports():
    from cloudmon import linode
    st, tr = fake()

    async def go():
        async with linode.LinodeClient("tok-123", transport=tr) as c:
            t = MC.validate_template("linode", T)
            nb = await MC.linode_create_nodebalancer(c, t, "g")
            t = {**t, "nodebalancer_id": nb["nodebalancer_id"], "config_ids": nb["config_ids"], "proxy_protocol": True}
            notes = await MC.lb_set(c, "linode", t, "4001", "192.168.140.22", {}, True)
            return nb, notes
    nb, notes = asyncio.run(go())
    assert [n["address"] for cid in nb["config_ids"] for n in st["nodes"][cid]] == ["192.168.140.22:8080", "192.168.140.22:8443"]
    assert "port 80 as 192.168.140.22:8080" in notes[0] and "port 443 as 192.168.140.22:8443" in notes[1]

    class G:
        front_door = "cloud_lb"
        cloud = {"provider": "linode", "template": {"proxy_protocol": True, "nodebalancer_id": "7001"}}
    assert MC.group_proxy_protocol(G) == {"from": ["192.168.255.0/24"], "http": 8080, "https": 8443}
    G.cloud = {"provider": "linode", "template": {"nodebalancer_id": "5501"}}                    # the customer's own NodeBalancer: unchanged
    assert MC.group_proxy_protocol(G) is None
    from waf_engine.gateway_render import pp_lines
    assert pp_lines({"proxy_protocol": {"from": ["192.168.255.0/24"], "http": 8080, "https": 8443}}, True) == [
        "    listen 8443 ssl proxy_protocol;", "    set_real_ip_from 192.168.255.0/24;", "    real_ip_header proxy_protocol;"]


@pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_api_lists_and_enable_ha_creates_the_nodebalancer():
    st, tr = fake()

    async def go():
        from sqlalchemy import delete, select
        from main import app
        from auth.jwt_auth import create_access_token
        from db.db import create_db_and_tables, get_async_session
        from models.cloudmon_model import CloudMonAccounts
        from models.waf_gateway_model import WafGatewayGroups
        from utils.crypto import encrypt
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': f'it-{tag}@bank.in', 'role': 'super_admin'})}"}
        V = {"Authorization": f"Bearer {create_access_token({'id': 2, 'email': f'v-{tag}@bank.in', 'role': 'analyst'})}"}
        async with get_async_session() as db:
            a = CloudMonAccounts(provider="linode", name=f"linode-{tag}", credentials_enc=encrypt(json.dumps({"token": "tok-123"})))
            b = CloudMonAccounts(provider="aws", name=f"aws-{tag}", credentials_enc=encrypt(json.dumps({"access_key_id": "A", "secret_access_key": "B"})))
            db.add_all([a, b]); await db.commit()
            aid, bid = a.id, b.id
        MC.TRANSPORT["linode"] = tr
        names = (f"ha-{tag}", f"bad-{tag}")
        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1") as c:
                r = await c.get("/waf/frontdoor/cloud-options", headers=H, params={"account_id": aid})
                d = r.json()["data"]
                assert r.status_code == 200 and d["supported"] and d["regions"][0]["id"] == "in-maa" and d["ssh_keys"][0]["label"] == "ops", r.text
                assert "tok-123" not in r.text
                assert (await c.get("/waf/frontdoor/cloud-options", headers=H, params={"account_id": bid})).json()["data"] == {"provider": "aws", "supported": False}
                assert (await c.get("/waf/frontdoor/cloud-options", headers=V, params={"account_id": aid})).status_code == 403
                assert (await c.get("/waf/frontdoor/cloud-options", headers=H, params={"account_id": 987654321})).status_code == 404
                opts = (await c.get("/waf/frontdoor/options", headers=H)).json()["data"]["fields"]["linode"]
                assert "create_nodebalancer" in [f["key"] for f in opts]

                cloud = {"provider": "linode", "account_id": aid, "template": {**T, "ssh_public_key": KEY}, "control_url": "https://guardlynx.bank.in"}
                # a request that fails after the NodeBalancer was made removes it again
                r = await c.post("/waf/frontdoor/enable-ha", headers=H, json={"name": names[1], "front_door": "cloud_lb", "cloud": cloud, "count": 0,
                                                                              "lb_nodes": True})
                assert r.status_code == 400 and st["nbs"] == {}, r.text
                r = await c.post("/waf/frontdoor/enable-ha", headers=H, json={"name": names[0], "front_door": "cloud_lb", "cloud": cloud, "count": 0})
                assert r.status_code == 201, r.text
                assert "NodeBalancer glx-ha-" in r.text and "172.105.50.9" in r.text
                async with get_async_session() as db:
                    g = (await db.execute(select(WafGatewayGroups).where(WafGatewayGroups.name == names[0]))).scalars().one()
                    gid, t = g.id, g.cloud["template"]
                    assert t["nodebalancer_id"] in st["nbs"] and len(t["config_ids"]) == 2 and t["proxy_protocol"] is True and t["create_nodebalancer"] is False
                    assert g.cloud["nodebalancer"]["created_by_guardlynx"] is True and g.cloud["nodebalancer"]["ipv4"] == "172.105.50.9"
                    assert MC.group_proxy_protocol(g) is not None
                # saving the tab again keeps it: no second NodeBalancer, PROXY protocol stays
                r = await c.put(f"/waf/frontdoor/groups/{gid}", headers=H, json={"front_door": "cloud_lb", "cloud": {**cloud, "template": {**t, "type": "g6-standard-4"}}})
                assert r.status_code == 200 and len(st["nbs"]) == 1, r.text
                async with get_async_session() as db:
                    g = await db.get(WafGatewayGroups, gid)
                    assert g.cloud["template"]["proxy_protocol"] is True and g.cloud["template"]["type"] == "g6-standard-4" and g.cloud["nodebalancer"]["id"] == t["nodebalancer_id"]
                # pointing the group at another (the customer's own) NodeBalancer drops PROXY protocol
                r = await c.put(f"/waf/frontdoor/groups/{gid}", headers=H, json={"front_door": "cloud_lb",
                                "cloud": {**cloud, "template": {**t, "nodebalancer_id": "5501", "config_ids": ["71", "72"], "proxy_protocol": True}}})
                assert r.status_code == 200, r.text
                async with get_async_session() as db:
                    g = await db.get(WafGatewayGroups, gid)
                    assert g.cloud["template"]["proxy_protocol"] is False and "nodebalancer" not in g.cloud
        finally:
            MC.TRANSPORT.pop("linode", None)
            async with get_async_session() as db:
                await db.execute(delete(WafGatewayGroups).where(WafGatewayGroups.name.in_(names)))
                await db.execute(delete(CloudMonAccounts).where(CloudMonAccounts.id.in_((aid, bid))))
                await db.commit()
    asyncio.run(go())
