"""v9.29.0 - a URL list blocks at both levels: on the agents (wildcard hosts, whole host for a path) and in the
cloud (the security rule is written with the list).

    cd src && python -m pytest tests/test_traffic_lists9290.py -q
"""
import asyncio
import os
import sys
import types

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)

from response import traffic_lists as T  # noqa: E402
from response import endpoint_block as EB  # noqa: E402
from cloudmon.base import CloudError  # noqa: E402

POLICY = "ocid1.networkfirewallpolicy.oc1.ap-mumbai-1.aaaaexample"


def L(id=1, name="Blocked sites", kind="url", address_type=None, action="deny", entries=(), direction="outbound", scope="all", agent_paths=True):
    return types.SimpleNamespace(id=id, name=name, kind=kind, address_type=address_type, action=action, entries=list(entries), enabled=True,
                                 direction=direction, scope=scope, scope_groups=[], scope_agents=[], description=None, cloud=[], agent_paths=agent_paths,
                                 created_by=None, updated_by=None, created_at=None, updated_at=None)


def test_every_url_entry_is_enforced_on_agents():
    row = L(entries=["www.example.com", "*.ads.example", "example.com/downloads/^", "*.cdn.example/video/*", "www.^.example", "EXAMPLE.org:8443/admin"])
    plan = {p["entry"]: p for p in T.agent_plan(row)}
    assert (plan["www.example.com"]["agent"], plan["www.example.com"]["note"]) == ("domain", None)
    assert (plan["*.ads.example"]["agent"], plan["*.ads.example"]["value"]) == ("pattern", "*.ads.example")
    assert "DNS cache" in plan["*.ads.example"]["note"]
    assert (plan["example.com/downloads/^"]["agent"], plan["example.com/downloads/^"]["value"]) == ("domain", "example.com")
    assert "whole host example.com" in plan["example.com/downloads/^"]["note"]                     # wider than written: said
    assert (plan["*.cdn.example/video/*"]["agent"], plan["*.cdn.example/video/*"]["value"]) == ("pattern", "*.cdn.example")
    assert "whole host" in plan["*.cdn.example/video/*"]["note"]
    assert plan["www.^.example"]["agent"] == "pattern"
    assert (plan["EXAMPLE.org:8443/admin"]["agent"], plan["EXAMPLE.org:8443/admin"]["value"]) == ("domain", "example.org")
    assert T.plan_counts(row) == {"entries": 6, "on_agents": 6, "cloud_only": 0, "whole_host": 3, "wildcards": 3}


def test_whole_host_can_be_switched_off_per_list():
    row = L(entries=["example.com/downloads/^", "*.cdn.example/video/*", "*.ads.example"], agent_paths=False)
    plan = {p["entry"]: p for p in T.agent_plan(row)}
    assert plan["example.com/downloads/^"]["agent"] is None and plan["*.cdn.example/video/*"]["agent"] is None
    assert plan["*.ads.example"]["agent"] == "pattern"                                                # a wildcard without a path is not widened


def test_patterns_reach_the_agent_and_are_part_of_the_hash():
    lists = [L(1, entries=["*.ads.example", "tracker.example.net", "example.com/x"]), L(2, name="in", entries=["*.ads.example"], direction="inbound"),
             L(3, name="ok", action="allow", entries=["*.partner.example"]), L(4, name="deny2", entries=["*.partner.example"])]
    eff = asyncio.run(EB.effective_list(None, "web-01", rows=[], agents=[{"agent_name": "web-01", "group": None}], software=[], lists=lists))
    assert eff["patterns"] == [{"pattern": "*.ads.example", "direction": "both"}]                    # outbound + inbound; the allowed wildcard is exempt
    assert eff["domains"] == [{"domain": "example.com", "direction": "outbound"}, {"domain": "tracker.example.net", "direction": "outbound"}]
    assert eff["hash"] == EB.list_hash(eff["entries"], [], eff["domains"], eff["patterns"])
    assert eff["hash"] != EB.list_hash(eff["entries"], [], eff["domains"])
    plain = asyncio.run(EB.effective_list(None, "web-01", rows=[], agents=[{"agent_name": "web-01", "group": None}], software=[], lists=[L(entries=["a.example.com"])]))
    assert "patterns" not in plain and plain["hash"] == EB.list_hash([], [], plain["domains"])        # 9.28.0 hashes are unchanged


# ── the security rule in Oracle Cloud ────────────────────────────────────────
class Oci:
    def __init__(self, rules=(), existing=(), fail=None):
        self.rules, self.existing, self.fail, self.calls = list(rules), set(existing), fail or {}, []

    async def call(self, service, method, path, body=None, op="", **kw):
        self.calls.append((method, path, body))
        if method in self.fail:
            raise self.fail[method]
        if method == "GET" and path.rsplit("/", 1)[-1] not in self.existing:
            raise CloudError("oci", 404, "NotAuthorizedOrNotFound", "resource not found", operation=op)
        return {}, {}

    async def list_all(self, service, path, params, op, max_pages=20):
        self.calls.append(("LIST", path, params))
        return self.rules


def test_rule_names_fit_oracle():
    assert T.rule_name(L(name="Blocked sites")) == "radis-Blocked-sites"
    assert T.rule_name(L(name="a_b-c 9")) == "radis-a_b-c-9"
    assert len(T.rule_name(L(name="A" * 28))) <= 63


def test_rule_bodies():
    assert T.rule_body(L()) == {"condition": {"sourceAddress": [], "destinationAddress": [], "application": [], "service": [], "url": ["Blocked sites"]},
                                "action": "DROP", "description": "RADIS traffic list 'Blocked sites' (denied)"}
    out = T.rule_body(L(name="nets", kind="address", address_type="IP", direction="outbound"))
    assert out["condition"]["destinationAddress"] == ["nets"] and out["condition"]["sourceAddress"] == [] and out["condition"]["url"] == []
    assert T.rule_body(L(name="nets", kind="address", address_type="IP", direction="inbound"))["condition"]["sourceAddress"] == ["nets"]
    assert T.rule_body(L(name="ok", action="allow"))["action"] == "ALLOW"


def test_a_new_rule_is_placed_first():
    c = Oci(rules=[{"name": "allow-web", "priorityOrder": 2}, {"name": "allow-dns", "priorityOrder": 1}])
    res = asyncio.run(T.cloud_rule(c, L(), POLICY))
    assert res == {"ok": True, "action": "created", "name": "radis-Blocked-sites", "error": None, "status": None, "note": None}
    (m1, p1, _), (m2, p2, _), (m3, p3, b3) = c.calls
    assert (m1, p1) == ("GET", f"/networkFirewallPolicies/{POLICY}/securityRules/radis-Blocked-sites")
    assert (m2, p2) == ("LIST", f"/networkFirewallPolicies/{POLICY}/securityRules")
    assert (m3, p3) == ("POST", f"/networkFirewallPolicies/{POLICY}/securityRules")
    assert b3["name"] == "radis-Blocked-sites" and b3["action"] == "DROP" and b3["condition"]["url"] == ["Blocked sites"]
    assert b3["position"] == {"beforeRule": "allow-dns"}                                              # before the policy's first rule
    empty = Oci()
    asyncio.run(T.cloud_rule(empty, L(), POLICY))
    assert "position" not in empty.calls[-1][2]                                                       # an empty policy: no neighbour to name


def test_an_existing_rule_is_updated_in_place_and_keeps_its_position():
    c = Oci(existing={"radis-Blocked-sites"})
    res = asyncio.run(T.cloud_rule(c, L(action="allow"), POLICY))
    assert (res["ok"], res["action"]) == (True, "updated")
    assert [m for m, _, _ in c.calls] == ["GET", "PUT"]
    assert c.calls[1][2]["action"] == "ALLOW" and "position" not in c.calls[1][2] and "name" not in c.calls[1][2]


def test_rule_failure_and_both_directions_are_said():
    c = Oci(fail={"POST": CloudError("oci", 400, "InvalidParameter", "url list Blocked sites not found", operation="create security rule")})
    res = asyncio.run(T.cloud_rule(c, L(), POLICY))
    assert res["ok"] is False and res["status"] == 400 and "not found" in res["error"]
    res = asyncio.run(T.cloud_rule(Oci(), L(name="nets", kind="address", address_type="IP", direction="both"), POLICY))
    assert res["ok"] and "second rule" in res["note"]


def test_request_models():
    from api.v1.response_api import TrafficCloudPushIn, TrafficListIn
    assert TrafficCloudPushIn(account_id=1, policy_id=POLICY).with_rule is True
    assert TrafficListIn(name="ok name", kind="url", entries="x.test").agent_paths is True
    from models.response_model import TrafficLists
    assert "agent_paths" in TrafficLists.__table__.columns
