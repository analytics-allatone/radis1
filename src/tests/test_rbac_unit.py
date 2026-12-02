"""v9.3 RBAC — permission resolution, path → module mapping, scope filtering (no database)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import Column, Integer, MetaData, String, Table, select  # noqa: E402
from sqlalchemy.dialects import postgresql  # noqa: E402

from auth import rbac  # noqa: E402
from auth.rbac import Directory, Principal, _AgentRow  # noqa: E402


def _dir():
    # org 1 = Default, org 2 = Acme; groups 10 (site 100), 11; agents in both orgs
    agents = [_AgentRow(1, "d-a1", 1, 10, None), _AgentRow(2, "d-a2", 1, 11, 100), _AgentRow(3, "d-a3", 1, None, None),
              _AgentRow(4, "acme-b1", 2, None, None)]
    return Directory(1, {1: {"id": 1, "name": "Default", "slug": "default", "is_default": True},
                         2: {"id": 2, "name": "Acme", "slug": "acme", "is_default": False}},
                     agents, {10: 100, 11: None}, {10: 1, 11: 1})


def _p(org=1, kind="all", ids=(), perms=None, is_super=False, d=None):
    d = d or _dir()
    mode, names, others = rbac._agent_filter(d, org, kind, list(ids))
    return Principal(user_id=9, email="u@x", name="U", tier="view_only", role_id=1, role_name="Read-only",
                     builtin_key="read_only", is_super=is_super, home_org_id=org or 1, org_id=org, default_org_id=1,
                     permissions=rbac.normalize_permissions(perms or rbac._BUILTIN["read_only"]["permissions"]),
                     scope_kind=kind, scope_ids=list(ids), agent_mode=mode, agent_names=names, others_have_agents=others)


def test_builtin_roles_and_legacy_mapping():
    keys = {r["key"] for r in rbac.BUILTIN_ROLES}
    assert keys == {"super_admin", "org_admin", "analyst", "operator", "read_only", "auditor"}
    assert rbac.LEGACY_ROLE_MAP == {"super_admin": "super_admin", "admin": "org_admin", "analyst": "analyst",
                                    "view_only": "read_only", "viewer": "read_only"}
    ro = rbac.normalize_permissions(rbac._BUILTIN["read_only"]["permissions"])
    assert "write" not in ro.values() and ro["users"] == ro["activity"] == "none" and ro["events"] == "read"
    aud = rbac.normalize_permissions(rbac._BUILTIN["auditor"]["permissions"])
    assert set(aud.values()) == {"read"}                    # reads everything incl. the audit log
    an = rbac.normalize_permissions(rbac._BUILTIN["analyst"]["permissions"])
    assert an["response"] == "write" and an["users"] == "none" and an["settings"] == "read"
    op = rbac.normalize_permissions(rbac._BUILTIN["operator"]["permissions"])
    assert op["agents"] == "write" and op["response"] == "none" and op["events"] == "read"
    # every module has a level in every built-in role
    for r in rbac.BUILTIN_ROLES:
        assert set(rbac.normalize_permissions(r["permissions"])) == set(rbac.MODULE_IDS)


def test_tier_derivation_and_normalize():
    assert rbac.tier_for({"users": "write"}) == "admin"
    assert rbac.tier_for({"events": "write"}) == "analyst"
    assert rbac.tier_for({"events": "read"}) == "view_only"
    n = rbac.normalize_permissions({"events": "write", "bogus": "write", "waf": "admin"})
    assert n["events"] == "write" and "bogus" not in n and n["waf"] == "none"


def test_claim_ceiling_caps_role():
    full = rbac.normalize_permissions(rbac._BUILTIN["org_admin"]["permissions"])
    assert set(rbac._cap(full, "view_only").values()) == {"read"}
    a = rbac._cap(full, "analyst")
    assert a["users"] == "read" and a["events"] == "write"
    assert rbac._cap(full, "admin") == full
    assert set(rbac._cap(full, None).values()) == {"read"}   # unknown claim → read at most


def test_path_to_module_and_level():
    assert rbac.module_for("/get-agents") == (True, "*")
    assert rbac.module_for("/xdr/connections") == (True, "xdr-map")
    assert rbac.module_for("/xdr/country/CN/block") == (True, "xdr-blocking")
    assert rbac.module_for("/response/kill") == (True, "response")
    assert rbac.module_for("/response/blocking/items") == (True, "xdr-blocking")
    assert rbac.module_for("/response/actions") == (True, ("response", "xdr-blocking"))
    assert rbac.module_for("/waf/sites/3") == (True, "waf")
    assert rbac.module_for("/compliance/routing-rules") == (True, ("compliance", "policies"))
    assert rbac.module_for("/me") == (True, None)
    assert rbac.module_for("/login") == (True, None)
    assert rbac.module_for("/not-mapped")[0] is False
    assert rbac.level_for("GET", "/get-agents") == "read"
    assert rbac.level_for("GET", "/pause-service") == "write"          # GET that changes something
    assert rbac.level_for("POST", "/dashboards/query") == "read"        # POST that only reads
    assert rbac.level_for("DELETE", "/agents/x") == "write"


def test_agent_filter_kinds():
    d = _dir()
    assert rbac._agent_filter(d, None, "all", [])[:2] == ("all", frozenset())                       # super, all orgs
    assert rbac._agent_filter(d, 1, "all", []) == ("not_in", frozenset({"acme-b1"}), True)           # Default org
    assert rbac._agent_filter(d, 2, "all", []) == ("in", frozenset({"acme-b1"}), True)               # tenant
    assert rbac._agent_filter(d, 1, "groups", [10]) == ("in", frozenset({"d-a1"}), True)
    assert rbac._agent_filter(d, 1, "agents", [2, 4]) == ("in", frozenset({"d-a2"}), True)           # acme agent ignored
    assert rbac._agent_filter(d, 1, "sites", [100]) == ("in", frozenset({"d-a1", "d-a2"}), True)     # via group + own
    solo = Directory(1, {1: d.orgs[1]}, [a for a in d.agents if a.org_id == 1], d.group_site, d.group_org)
    assert rbac._agent_filter(solo, 1, "all", [])[:2] == ("all", frozenset())                      # one org: no filter


def test_visibility_and_sql():
    p = _p(1, "groups", [10])
    assert rbac.can_see_agent(p, "d-a1") and not rbac.can_see_agent(p, "d-a2") and not rbac.can_see_agent(p, "acme-b1")
    assert not rbac.can_see_agent(p, None)                  # rows without an agent: whole-org users only
    assert rbac.visible(p, ["d-a1", "d-a2"]) == ["d-a1"]
    t = Table("x", MetaData(), Column("id", Integer), Column("agent_name", String))
    sql = str(rbac.scope_query(select(t), p, t.c.agent_name).compile(dialect=postgresql.dialect(),
                                                                       compile_kwargs={"literal_binds": True}))
    assert "agent_name IN ('d-a1')" in sql
    pd = _p(1)
    assert rbac.can_see_agent(pd, "d-a3") and rbac.can_see_agent(pd, None) and not rbac.can_see_agent(pd, "acme-b1")
    sql = str(rbac.scope_query(select(t), pd, t.c.agent_name).compile(dialect=postgresql.dialect(),
                                                                        compile_kwargs={"literal_binds": True}))
    assert "agent_name IS NULL OR" in sql and "NOT IN ('acme-b1')" in sql
    and_sql, params = rbac.sql_agent_filter(p)
    assert and_sql == " AND agent_name = ANY(:rbac_agents)" and params == {"rbac_agents": ["d-a1"]}
    empty = _p(1, "agents", [99])
    sql = str(rbac.scope_query(select(t), empty, t.c.agent_name).compile(dialect=postgresql.dialect()))
    assert "false" in sql.lower()


def test_denials_and_effective_permissions():
    ro = _p(1)
    assert rbac.denial(ro, "events", "read", "/get-alerts") is None
    msg = rbac.denial(ro, "events", "write", "/detections/rules/1")
    assert msg.startswith("Read-only access")
    assert "no access" in rbac.denial(ro, "users", "read", "/rbac/users")
    # Default org while another organization owns agents: unfiltered agent-data module refused, WAF allowed
    assert "not separated per organization" in rbac.denial(ro, "apm", "read", "/apm/overview")
    assert rbac.denial(ro, "waf", "read", "/waf/sites") is None
    # tenant: everything not covered is refused
    tenant = _p(2)
    assert "Default organization only" in rbac.denial(tenant, "waf", "read", "/waf/sites")
    assert rbac.denial(tenant, "xdr-map", "read", "/xdr/connections") is None
    eff = rbac.effective_permissions(tenant)
    assert eff["waf"] == "none" and eff["agents"] == "read" and eff["xdr-map"] == "read"
    # scoped user: agent-data modules that are not filtered are refused, org-level ones are not
    sc = _p(1, "groups", [10])
    assert "not filtered by agent scope" in rbac.denial(sc, "apm", "read", "/apm/overview")
    assert rbac.effective_permissions(sc)["apm"] == "none"
    # super admin across all organizations: nothing refused
    sup = _p(None, is_super=True)
    assert not sup.limited and rbac.denial(sup, "apm", "write", "/apm/x") is None


def test_named_agent_extraction():
    import asyncio
    from starlette.requests import Request

    def req(path, qs=b"", method="GET", body=b"", ctype=b"application/json"):
        scope = {"type": "http", "method": method, "path": path, "query_string": qs,
                 "headers": [(b"content-type", ctype), (b"content-length", str(len(body)).encode())]}

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}
        return Request(scope, receive)

    run = asyncio.run
    assert run(rbac._named_agents(req("/api/v1/agent-health", b"agent_name=d-a2"), "/agent-health")) == ["d-a2"]
    assert run(rbac._named_agents(req("/api/v1/agents/acme-b1", method="DELETE"), "/agents/acme-b1")) == ["acme-b1"]
    got = run(rbac._named_agents(req("/api/v1/response/kill", method="POST",
                                     body=b'{"agent_name": "x1", "agents": ["x2"]}'), "/response/kill"))
    assert sorted(got) == ["x1", "x2"]
    assert run(rbac._named_agents(req("/api/v1/x", b"agent_names=a,b"), "/x")) == ["a", "b"]


def test_default_org_switch_for_unseparated_modules(monkeypatch):
    ro = _p(1)                                                   # Default org, another org owns agents
    assert ro.limited and rbac.denial(ro, "apm", "read", "/apm/overview")
    monkeypatch.setattr(rbac, "DEFAULT_ORG_SEES_UNSEPARATED", True)
    assert not ro.limited and rbac.denial(ro, "apm", "read", "/apm/overview") is None
    assert _p(2).limited and _p(1, "groups", [10]).limited      # tenants and scoped users stay limited



def test_threat_hunting_inherits_events_in_roles_saved_before_9190():
    """v9.19.0: a stored role without the new module takes its Events level; an explicit value wins."""
    from auth import rbac
    assert rbac.normalize_permissions({"events": "read"})["xdr-hunt"] == "read"
    assert rbac.normalize_permissions({"events": "write", "xdr-hunt": "none"})["xdr-hunt"] == "none"
    assert rbac.normalize_permissions({})["xdr-hunt"] == "none"
    assert all(b["permissions"].get("xdr-hunt") for b in rbac.BUILTIN_ROLES)
