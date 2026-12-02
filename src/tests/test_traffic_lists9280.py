"""v9.28.0 - URL lists and address lists (response/traffic_lists.py).

    cd src && python -m pytest tests/test_traffic_lists9280.py -q

Oracle Cloud is a recording stand-in that answers like the Network Firewall API; nothing leaves the machine.
"""
import asyncio
import os
import sys
import types

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)

from response import traffic_lists as T  # noqa: E402
from response import endpoint_block as EB  # noqa: E402
from cloudmon.base import CloudError  # noqa: E402

POLICY = "ocid1.networkfirewallpolicy.oc1.ap-mumbai-1.aaaaexample"


def L(id=1, name="blocked-sites", kind="url", address_type=None, action="deny", entries=(), enabled=True, direction="outbound", scope="all",
      groups=(), agents=(), description=None):
    return types.SimpleNamespace(id=id, name=name, kind=kind, address_type=address_type, action=action, entries=list(entries), enabled=enabled,
                                 direction=direction, scope=scope, scope_groups=list(groups), scope_agents=list(agents), description=description,
                                 cloud=[], created_by=None, updated_by=None, created_at=None, updated_at=None)


# ── names ────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("name", ["ab", "Blocked sites", "deny_list-2", "A" * 28])
def test_names_accepted(name):
    assert T.check_name(name) == name


@pytest.mark.parametrize("name", ["a", "1list", "-x", "list-", "bad--name", "x" * 29, "naïve", "a/b", ""])
def test_names_refused(name):
    with pytest.raises(T.ListError):
        T.check_name(name)


# ── URL entries ──────────────────────────────────────────────────────────────
def test_urls_one_per_line_wildcards_and_duplicates():
    got = T.check_entries("url", None, "www.example.com\n\n*.example.org\nexample.com/downloads/^\r\nwww.example.com\n  spaced.example.net  \n")
    assert got == ["www.example.com", "*.example.org", "example.com/downloads/^", "spaced.example.net"]


@pytest.mark.parametrize("bad,word", [("https://www.example.com", "protocol"), ("http://x.test/a", "protocol"), ("ftp://x.test", "protocol"),
                                      ("two words.com", "blanks"), ("exa<mple>.com", "not allowed"), ("*", "host name"), ("/only/path", "host name")])
def test_bad_urls_name_the_line(bad, word):
    with pytest.raises(T.ListError) as e:
        T.check_entries("url", None, "good.example.com\n" + bad)
    assert e.value.line == 2 and "Line 2" in str(e.value) and word in str(e.value)


def test_url_list_limits():
    T.check_entries("url", None, "\n".join(f"h{i}.example.com" for i in range(1000)))
    with pytest.raises(T.ListError, match="at most 1,000 URLs; this one has 1,001"):
        T.check_entries("url", None, "\n".join(f"h{i}.example.com" for i in range(1001)))
    with pytest.raises(T.ListError, match="empty"):
        T.check_entries("url", None, "\n \n")
    full = [L(id=i, entries=["x"] * 1000) for i in range(1, 25)]                       # 24,000 URLs in 24 lists
    T.check_totals(full, "url", None, 1000)                                             # exactly 25,000
    with pytest.raises(T.ListError, match="25,000 URLs; with this list there would be 25,001"):
        T.check_totals(full, "url", None, 1001)
    T.check_totals(full, "url", None, 1001, skip_id=3)                                  # editing one of them does not count it twice
    many = [L(id=i, entries=["x"]) for i in range(1, 1001)]
    with pytest.raises(T.ListError, match="already 1,000 URL lists"):
        T.check_totals(many, "url", None, 1)
    T.check_totals(many, "url", None, 1, skip_id=7)


# ── address entries ──────────────────────────────────────────────────────────
def test_ip_lists():
    got = T.check_entries("address", "IP", "203.0.113.7\n203.0.113.0/24\n2001:DB8::1\n2001:db8::/32\n203.0.113.7")
    assert got == ["203.0.113.7", "203.0.113.0/24", "2001:db8::1", "2001:db8::/32"]
    with pytest.raises(T.ListError, match="did you mean 203.0.113.0/24"):
        T.check_entries("address", "IP", "203.0.113.9/24")
    with pytest.raises(T.ListError, match="Line 1.*not an IPv4"):
        T.check_entries("address", "IP", "300.1.1.1")


def test_fqdn_lists_and_no_mixing():
    assert T.check_entries("address", "FQDN", "Updates.Example.com.\napi.example.co.in") == ["updates.example.com", "api.example.co.in"]
    for bad, word in (("*.example.com", "no wildcard"), ("example.com/path", "host name only"), ("localhost", "fully qualified"), ("10.1.2.3", "IP address")):
        with pytest.raises(T.ListError, match=word):
            T.check_entries("address", "FQDN", bad)
    with pytest.raises(T.ListError, match="never both.*FQDN address list") as e:
        T.check_entries("address", "IP", "10.0.0.1\nupdates.example.com")
    assert e.value.line == 2
    with pytest.raises(T.ListError, match="never both.*an IP address list"):
        T.check_entries("address", "FQDN", "updates.example.com\n10.0.0.1")
    with pytest.raises(T.ListError, match="either IP .* or FQDN"):
        T.check_entries("address", None, "10.0.0.1")


def test_address_totals():
    ips = [L(id=i, kind="address", address_type="IP", entries=["x"] * 1000) for i in range(1, 21)]         # 20,000
    with pytest.raises(T.ListError, match="20,000 entries"):
        T.check_totals(ips, "address", "IP", 1)
    T.check_totals(ips, "address", "FQDN", 1000)                                        # the FQDN budget is separate
    fq = [L(id=i, kind="address", address_type="FQDN", entries=["x"] * 1000) for i in range(1, 3)]
    with pytest.raises(T.ListError, match="2,000 entries"):
        T.check_totals(fq, "address", "FQDN", 1)


# ── what agents can enforce ──────────────────────────────────────────────────
def test_agent_plan_without_whole_host_leaves_paths_to_the_cloud():
    row = L(entries=["www.example.com", "example.org/", "example.com/downloads/^", "example.com:8443/x"])
    row.agent_paths = False
    plan = {p["entry"]: p for p in T.agent_plan(row)}
    assert plan["www.example.com"]["agent"] == "domain" and plan["www.example.com"]["value"] == "www.example.com"
    assert plan["example.org/"]["agent"] == "domain"
    assert plan["example.com/downloads/^"]["agent"] is None and "path" in plan["example.com/downloads/^"]["why"]
    assert plan["example.com:8443/x"]["agent"] is None
    c = T.plan_counts(row)
    assert (c["entries"], c["on_agents"], c["cloud_only"]) == (4, 2, 2)
    c = T.plan_counts(L(kind="address", address_type="IP", entries=["10.0.0.0/8"]))
    assert (c["entries"], c["on_agents"], c["cloud_only"]) == (1, 1, 0)


def test_compile_scope_direction_and_merge_with_the_ip_blocklist():
    rows = [L(1, kind="address", address_type="IP", entries=["203.0.113.7", "198.51.100.0/24"], direction="outbound"),
            L(2, name="grp", kind="address", address_type="IP", entries=["192.0.2.9"], scope="groups", groups=["dmz"], direction="both"),
            L(3, name="one", kind="address", address_type="FQDN", entries=["bad.example.com"], scope="agents", agents=["web-01"]),
            L(4, name="off", kind="address", address_type="IP", entries=["192.0.2.200"], enabled=False),
            L(5, name="cloud", kind="address", address_type="IP", entries=["192.0.2.201"], scope="none"),
            L(6, name="urls", entries=["tracker.example.net", "*.ads.example"], direction="outbound")]
    base = [{"ip": "203.0.113.7", "direction": "inbound"}, {"ip": "10.9.9.9", "direction": "both"}]
    c = T.compile_for_agent(rows, "web-01", "dmz", base)
    assert c["entries"] == [{"ip": "10.9.9.9", "direction": "both"}, {"ip": "192.0.2.9", "direction": "both"},
                            {"ip": "198.51.100.0/24", "direction": "outbound"}, {"ip": "203.0.113.7", "direction": "both"}]   # inbound + outbound = both
    assert c["domains"] == [{"domain": "bad.example.com", "direction": "outbound"}, {"domain": "tracker.example.net", "direction": "outbound"}]
    other = T.compile_for_agent(rows, "db-02", "internal", base)
    assert [e["ip"] for e in other["entries"]] == ["10.9.9.9", "198.51.100.0/24", "203.0.113.7"]
    assert other["domains"] == [{"domain": "tracker.example.net", "direction": "outbound"}]


def test_allow_lists_exempt_and_conflicts_are_reported():
    rows = [L(1, kind="address", address_type="IP", entries=["203.0.113.0/24", "198.51.100.7", "192.0.2.0/24"]),
            L(2, name="partners", kind="address", address_type="IP", action="allow", entries=["198.51.100.7", "203.0.113.0/24", "192.0.2.50"]),
            L(3, name="fq", kind="address", address_type="FQDN", entries=["cdn.example.com", "bad.example.com"]),
            L(4, name="okfq", kind="address", address_type="FQDN", action="allow", entries=["cdn.example.com"])]
    c = T.compile_for_agent(rows, "a", None, [{"ip": "198.51.100.7", "direction": "both"}])
    assert [e["ip"] for e in c["entries"]] == ["192.0.2.0/24"]                         # the two exempted are gone, also from the IP blocklist
    assert c["conflicts"] == [{"allow": "192.0.2.50/32", "inside": "192.0.2.0/24"}]   # cannot punch a hole: said, not hidden
    assert c["domains"] == [{"domain": "bad.example.com", "direction": "outbound"}]
    assert "cdn.example.com" in c["allowed"]


def test_effective_list_and_hash():
    agents = [{"agent_name": "web-01", "group": "dmz"}]
    none = asyncio.run(EB.effective_list(None, "web-01", rows=[], agents=agents, software=[], lists=[]))
    assert "domains" not in none and none["hash"] == EB.list_hash([], [])              # nothing changes without lists
    lists = [L(1, kind="address", address_type="IP", entries=["203.0.113.7"]), L(2, name="u", entries=["tracker.example.net"])]
    eff = asyncio.run(EB.effective_list(None, "web-01", rows=[], agents=agents, software=[], lists=lists))
    assert eff["entries"] == [{"ip": "203.0.113.7", "direction": "outbound"}]
    assert eff["domains"] == [{"domain": "tracker.example.net", "direction": "outbound"}]
    assert eff["hash"] != EB.list_hash(eff["entries"], [])                             # the domains are part of the hash
    assert eff["hash"] == EB.list_hash(eff["entries"], [], eff["domains"])


def test_agent_report_keeps_domains():
    st = types.SimpleNamespace(applied_hash=None, applied_at=None, reported_at=None, domains=None)
    EB._apply_report(st, {"hash": "abc", "domains": {"tracker.example.net": {"addresses": ["198.51.100.4"], "error": None}}})
    assert st.domains == {"tracker.example.net": {"addresses": ["198.51.100.4"], "error": None}}


# ── Oracle Cloud ─────────────────────────────────────────────────────────────
def test_export_is_oracles_import_file():
    rows = [L(1, name="b-list", entries=["www.example.com", "*.example.org"]), L(2, name="a-list", entries=["x.test"]),
            L(3, name="ips", kind="address", address_type="IP", entries=["203.0.113.0/24"]),
            L(4, name="hosts", kind="address", address_type="FQDN", entries=["myhostname.oraclevcn.com"])]
    assert T.export(rows, "url") == [{"name": "a-list", "urls": [{"type": "SIMPLE", "pattern": "x.test"}]},
                                     {"name": "b-list", "urls": [{"type": "SIMPLE", "pattern": "www.example.com"}, {"type": "SIMPLE", "pattern": "*.example.org"}]}]
    assert T.export(rows, "address") == [{"name": "hosts", "type": "FQDN", "addresses": ["myhostname.oraclevcn.com"]},
                                         {"name": "ips", "type": "IP", "addresses": ["203.0.113.0/24"]}]
    assert T.export(rows, "address", "IP") == [{"name": "ips", "type": "IP", "addresses": ["203.0.113.0/24"]}]


class Oci:
    """Answers like the Network Firewall API for the calls cloud_push makes."""

    def __init__(self, existing=(), fail=None):
        self.existing, self.fail, self.calls = set(existing), fail, []

    async def call(self, service, method, path, body=None, op="", **kw):
        self.calls.append((service, method, path, body))
        if self.fail and method in self.fail:
            raise self.fail[method]
        if method == "GET":
            if path.rsplit("/", 1)[-1].replace("%20", " ") not in self.existing:
                raise CloudError("oci", 404, "NotAuthorizedOrNotFound", "resource not found", operation=op)
            return {"name": "x"}, {}
        return {}, {}

    async def list_all(self, service, path, params, op, max_pages=20):
        self.calls.append((service, "LIST", path, params))
        if path == "/networkFirewallPolicies":
            return [{"id": POLICY, "displayName": "prod-policy", "lifecycleState": "ACTIVE"}, {"id": POLICY + "2", "displayName": "draft", "lifecycleState": "ACTIVE"},
                    {"id": POLICY + "3", "displayName": "gone", "lifecycleState": "DELETED"}]
        return [{"id": "fw1", "displayName": "edge-fw", "networkFirewallPolicyId": POLICY, "lifecycleState": "ACTIVE"}]


def test_push_creates_a_url_list():
    c = Oci()
    res = asyncio.run(T.cloud_push(c, L(name="Blocked sites", entries=["www.example.com", "*.example.org"], description="from RADIS"), POLICY))
    assert res == {"ok": True, "action": "created", "error": None, "status": None, "entries": 2}
    (s1, m1, p1, _), (s2, m2, p2, b2) = c.calls
    assert (s1, m1, p1) == ("network_firewall", "GET", f"/networkFirewallPolicies/{POLICY}/urlLists/Blocked%20sites")
    assert (s2, m2, p2) == ("network_firewall", "POST", f"/networkFirewallPolicies/{POLICY}/urlLists")
    assert b2 == {"name": "Blocked sites", "urls": [{"type": "SIMPLE", "pattern": "www.example.com"}, {"type": "SIMPLE", "pattern": "*.example.org"}],
                  "description": "from RADIS"}


def test_push_updates_an_address_list_that_is_there():
    c = Oci(existing={"ips"})
    res = asyncio.run(T.cloud_push(c, L(name="ips", kind="address", address_type="IP", entries=["203.0.113.0/24"]), POLICY))
    assert (res["ok"], res["action"]) == (True, "updated")
    _, (s, m, p, b) = c.calls
    assert (m, p, b) == ("PUT", f"/networkFirewallPolicies/{POLICY}/addressLists/ips", {"addresses": ["203.0.113.0/24"]})   # the name and type are not sent again
    assert len(c.calls) == 2                                                             # nothing else in the policy is touched


def test_oracles_refusal_is_passed_on_with_what_to_do():
    c = Oci(fail={"POST": CloudError("oci", 409, "IncorrectState", "Policy is attached to a firewall and cannot be modified", operation="create URL list x")})
    res = asyncio.run(T.cloud_push(c, L(entries=["x.test"]), POLICY))
    assert res["ok"] is False and res["status"] == 409 and res["action"] is None
    assert "attached to a firewall" in res["error"] and "clone" in res["error"]
    c = Oci(fail={"GET": CloudError("oci", 401, "NotAuthenticated", "The required information to complete authentication was not provided", operation="get")})
    res = asyncio.run(T.cloud_push(c, L(entries=["x.test"]), POLICY))
    assert res["ok"] is False and res["status"] == 401 and len(c.calls) == 1            # no write after a failed read


def test_policies_say_which_are_in_use():
    pols = asyncio.run(T.cloud_policies(Oci(), "ocid1.compartment.oc1..x"))
    assert pols == [{"id": POLICY, "name": "prod-policy", "state": "ACTIVE", "in_use_by": ["edge-fw"]},
                    {"id": POLICY + "2", "name": "draft", "state": "ACTIVE", "in_use_by": []}]


def test_endpoint_is_registered_for_the_network_firewall_service():
    from cloudmon import ocimon
    assert ocimon.EXTRA_SERVICES["network_firewall"] == "https://network-firewall.{region}.oci.oraclecloud.com/20230501"


def test_push_history_keeps_one_entry_per_policy():
    row = L()
    T.remember_push(row, {"account_id": 1, "policy_id": "p1", "ok": False})
    T.remember_push(row, {"account_id": 1, "policy_id": "p2", "ok": True})
    T.remember_push(row, {"account_id": 1, "policy_id": "p1", "ok": True})
    assert [(h["policy_id"], h["ok"]) for h in row.cloud] == [("p2", True), ("p1", True)]


def test_json_shape_and_access_control():
    row = L(entries=["www.example.com", "*.example.net"], scope="groups", groups=["dmz"])
    j = T.to_json(row, full=True)
    assert (j["count"], j["on_agents"], j["cloud_only"], j["scope_label"]) == (2, 2, 0, "Groups: dmz")
    assert j["plan"] == [] and [p["entry"] for p in j["notes"]] == ["*.example.net"]
    assert T.scope_label(L(scope="none")) == "Not on agents (cloud only)"
    from auth import rbac
    for path in ("/response/traffic-lists", "/response/traffic-lists/7", "/response/traffic-lists/7/cloud-push", "/response/traffic-lists/export"):
        assert rbac.module_for(path) == (True, "xdr-lists"), path
    assert rbac.INHERIT["xdr-lists"] == "xdr-blocking"                       # a role saved before 9.28.0 keeps its Blocking level
    from pydantic import ValidationError
    from api.v1.response_api import TrafficCloudPushIn, TrafficListIn
    with pytest.raises(ValidationError):
        TrafficCloudPushIn(account_id=1, policy_id="ocid1.instance.oc1..notapolicy")
    with pytest.raises(ValidationError):
        TrafficListIn(name="ok name", kind="dns", entries="x")
    assert TrafficListIn(name="ok name", kind="url", entries="x.test").scope == "all"
