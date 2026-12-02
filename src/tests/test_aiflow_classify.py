"""AI-flow classification of real agent event shapes (v8.8).

    cd src && python -m pytest tests/test_aiflow_classify.py -v
DB part (record_events → ai_flows / dns_observations) runs with COMPLIANCE_IT_DB=1
and DB_* pointing at a scratch database:
    COMPLIANCE_IT_DB=1 DB_NAME=s88_compliance ... python -m pytest tests/test_aiflow_classify.py
"""
import asyncio
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aiflows.classify import classify, match_event          # noqa: E402
from aiflows.resolver import candidate_names, public_ips     # noqa: E402

PROVIDERS = [
    {"name": "Anthropic API", "category": "llm_api", "sanctioned": False, "policy": "monitor",
     "domains": ["api.anthropic.com"], "ip_prefixes": [], "ports": [], "hints": []},
    {"name": "Claude", "category": "ai_assistant", "sanctioned": True, "policy": "allow",
     "domains": ["claude.ai", "claude.com"], "ip_prefixes": [], "ports": [], "hints": []},
    {"name": "Ollama (local)", "category": "local_runtime", "sanctioned": False, "policy": "monitor",
     "domains": ["ollama.com"], "ip_prefixes": [], "ports": [11434], "hints": ["ollama"]},
]
IP_MAP = {"160.79.104.10": [("Anthropic API", "api.anthropic.com"), ("Claude", "claude.ai")]}

# exactly what agent/collectors/network_collector.py sends for an outbound socket
CONNECT = {"category": "network", "action": "connect", "collector": "network_monitor",
           "network_direction": "outbound", "network_transport": "tcp", "network_protocol": "https",
           "network_src_ip": "10.0.0.5", "network_src_port": 51000, "network_dst_ip": "160.79.104.10",
           "network_dst_port": 443, "network_is_private_ip": False, "process_pid": 4242,
           "process_name": "python3", "process_user": "etl"}


def test_v87_bug_ip_only_event_was_never_classified():
    # the v8.7 catalog had domains only; an agent event carries no hostname
    assert match_event(CONNECT, PROVIDERS) is None


def test_connection_matches_server_resolved_ip():
    p, how, host, detail = classify(CONNECT, PROVIDERS, IP_MAP)
    assert (p["name"], how, host) == ("Anthropic API", "ip", "api.anthropic.com")
    assert "160.79.104.10" in detail


def test_shared_ip_browser_prefers_assistant():
    p, how, host, _ = classify({**CONNECT, "process_name": "chrome.exe"}, PROVIDERS, IP_MAP)
    assert p["name"] == "Claude" and host == "claude.ai"


def test_agent_dns_hostname_beats_ip_map():
    p, how, host, _ = classify({**CONNECT, "process_name": "chrome.exe"}, PROVIDERS, IP_MAP, host_hint="api.anthropic.com")
    assert (p["name"], how) == ("Anthropic API", "dns_correlated")


def test_dns_cache_event_matches_by_hostname():
    ev = {"category": "network", "action": "dns_cache", "network_dns_query": "API.Anthropic.com.",
          "network_dns_response": ["160.79.104.10"]}
    p, how, host, _ = classify(ev, PROVIDERS, {})
    assert (p["name"], how, host) == ("Anthropic API", "dns", "api.anthropic.com")


def test_private_ip_never_matches_provider_ip_but_local_port_does():
    sink = {"0.0.0.0": [("Anthropic API", "api.anthropic.com")], "127.0.0.1": [("Anthropic API", "x")]}
    assert classify({**CONNECT, "network_dst_ip": "127.0.0.1", "network_dst_port": 8080}, PROVIDERS, sink) is None
    p, how, *_ = classify({**CONNECT, "network_dst_ip": "127.0.0.1", "network_dst_port": 11434}, PROVIDERS, sink)
    assert (p["name"], how) == ("Ollama (local)", "port")


def test_resolver_helpers():
    assert candidate_names("perplexity.ai") == ["perplexity.ai", "api.perplexity.ai", "www.perplexity.ai"]
    assert candidate_names("api.openai.com") == ["api.openai.com"]
    assert candidate_names("*.svc.pinecone.io") == ["svc.pinecone.io"]
    assert public_ips(["0.0.0.0", "127.0.0.1", "10.1.2.3", "160.79.104.10", "2606:4700::6810:1"]) == \
        ["160.79.104.10", "2606:4700::6810:1"]


@pytest.mark.skipif(os.getenv("COMPLIANCE_IT_DB") != "1", reason="needs a scratch PostgreSQL (COMPLIANCE_IT_DB=1)")
def test_record_events_dns_then_retro_correlation():
    """A connection arrives first (IP unknown to the server), the DNS cache entry
    a minute later: the earlier connection is attributed to the provider."""
    from sqlalchemy import delete, select, insert
    from datetime import datetime, timezone
    from db.db import get_async_session, create_db_and_tables
    from aiflows import classify as C
    from models.aiflow_model import AiFlows, DnsObservations
    from models.event_model import NetworkEvents
    from models.security_alert_model import SecurityAlerts

    agent = "it-aiflow-agent"
    ip = "160.79.104.199"          # public, but not in the server IP map (geo-DNS differs per site)

    async def go():
        from db.db import async_engine
        await async_engine.dispose()       # pooled connections belong to an earlier test's loop
        await create_db_and_tables()
        async with get_async_session() as db:
            for m in (AiFlows, DnsObservations, NetworkEvents, SecurityAlerts):
                await db.execute(delete(m).where(m.agent_name == agent))
            await db.commit()
        C.invalidate_cache()
        conn = {**CONNECT, "network_dst_ip": ip, "process_name": "node", "agent_name": agent,
                "timestamp": datetime.now(timezone.utc)}
        async with get_async_session() as db:      # the ingest bot stored the connection
            await db.execute(insert(NetworkEvents), [{k: v for k, v in conn.items()
                                                      if k in NetworkEvents.__table__.columns.keys()}
                                                     | {"outcome": "success", "severity": "info"}])
            await db.commit()
        assert await C.record_events(agent, [conn]) == 0          # nothing known yet
        dns = {"category": "network", "action": "dns_cache", "network_dns_query": "api.anthropic.com",
               "network_dns_response": [ip], "collector": "dns_cache"}
        touched = await C.record_events(agent, [dns])
        assert touched == 2                                        # the lookup + the earlier connection
        # a later connection to the same IP is named from dns_observations
        assert await C.record_events(agent, [{**conn, "process_name": "python3"}]) == 1
        async with get_async_session() as db:
            flows = {(f.process_name, f.matched_by) for f in (await db.execute(
                select(AiFlows).where(AiFlows.agent_name == agent))).scalars().all()}
            obs = (await db.execute(select(DnsObservations).where(DnsObservations.agent_name == agent))).scalars().all()
            alerts = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.agent_name == agent))).scalars().all()
            for m in (AiFlows, DnsObservations, NetworkEvents, SecurityAlerts):
                await db.execute(delete(m).where(m.agent_name == agent))
            await db.commit()
        assert flows == {("(DNS cache)", "dns"), ("node", "dns_correlated"), ("python3", "dns_correlated")}
        assert [(o.hostname, o.ip) for o in obs] == [("api.anthropic.com", ip)]
        assert len(alerts) == 3 and all(a.rule_id == "AI-SHADOW-ROUTE" for a in alerts)

    asyncio.run(go())


@pytest.mark.skipif(os.getenv("COMPLIANCE_IT_DB") != "1", reason="needs a scratch PostgreSQL (COMPLIANCE_IT_DB=1)")
def test_data_access_and_software_flow_from_observed_connections():
    """A program's connection to a database port shows up in the data-access map
    and the software flow, named by the agent's DNS cache."""
    from sqlalchemy import delete, insert
    from datetime import datetime, timezone
    from db.db import get_async_session, create_db_and_tables, async_engine
    from models.agent_model import Agents
    from models.aiflow_model import DnsObservations
    from models.event_model import NetworkEvents
    from api.v1.aiflows_api import data_access, software_flow

    agent = "it-dataflow-agent"

    async def go():
        await async_engine.dispose()
        await create_db_and_tables()
        now = datetime.now(timezone.utc)
        async with get_async_session() as db:
            for m in (NetworkEvents, DnsObservations, Agents):
                await db.execute(delete(m).where(m.agent_name == agent))
            db.add(Agents(agent_name=agent, status="active", is_active=True))
            db.add(DnsObservations(agent_name=agent, hostname="core-db.bank.example", ip="10.20.0.15", source="dns_cache",
                                   first_seen=now, last_seen=now))
            base = {"agent_name": agent, "outcome": "success", "severity": "info", "collector": "network_monitor",
                    "network_direction": "outbound", "network_dst_ip": "10.20.0.15", "network_dst_port": 5432,
                    "network_is_private_ip": True, "process_name": "java", "timestamp": now}
            await db.execute(insert(NetworkEvents), [{**base, "action": "connect"}, {**base, "action": "connect"},
                                                     {**base, "action": "close"}])
            await db.commit()
        async with get_async_session() as db:
            res = await data_access(hours=1, db=db)
            body = res.model_dump()
            edges = [e for e in body["data"]["edges"] if e["source"] == f"agent:{agent}"]
            sf = await software_flow(agent_name=agent, hours=1, limit_programs=40, db=db)
            sfb = sf.model_dump()
            for m in (NetworkEvents, DnsObservations, Agents):
                await db.execute(delete(m).where(m.agent_name == agent))
            await db.commit()
        assert len(edges) == 1
        e = edges[0]
        assert (e["engine"], e["host"], e["port"], e["hits"], e["processes"], e["observed"]) == \
            ("postgresql", "core-db.bank.example", 5432, 2, ["java"], True)
        ws = sfb["data"]["workstations"][0]
        assert any(n["kind"] == "datastore" and n["label"] == "core-db.bank.example:5432" for n in ws["nodes"])
        assert any(x["source"] == "prog:java" and x["kind"] == "datastore" and x["hits"] == 2 for x in ws["edges"])

    asyncio.run(go())
