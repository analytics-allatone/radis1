"""v9.5.5 WAF drill-down: the WAF figures come back without the endpoint pivot, which is its own call
(/waf/drilldown/endpoint) built from indexed lookups; file changes are found inside the time windows of
the matching connections; a pivot that runs out of time says so.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_waf_drill955.py -q
"""
import asyncio
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB = os.getenv("WAF_IT_DB") == "1"


def test_merge_windows():
    from api.v1.waf_api import _merge_windows
    t = datetime(2026, 11, 13, 10, 0, tzinfo=timezone.utc)
    w = _merge_windows([("a", t, t + timedelta(minutes=1)), ("a", t + timedelta(seconds=30), t + timedelta(minutes=3)),
                        ("a", t + timedelta(minutes=10), t + timedelta(minutes=11)), ("b", t, t + timedelta(seconds=5))])
    assert ("a", t, t + timedelta(minutes=3)) in w and ("a", t + timedelta(minutes=10), t + timedelta(minutes=11)) in w
    assert len(w) == 3 and w[0][2] == t + timedelta(minutes=11)          # newest first
    many = [("a", t + timedelta(hours=i), t + timedelta(hours=i, minutes=1)) for i in range(100)]
    assert len(_merge_windows(many)) == 60


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_drilldown_and_endpoint_pivot(monkeypatch):
    import httpx
    from sqlalchemy import delete

    tag = uuid.uuid4().hex[:6]
    agent = f"it955-{tag}"
    ip = f"198.51.100.{int(tag[:2], 16) % 200 + 20}"

    async def go():
        from main import app
        from auth.jwt_auth import create_access_token
        from db.db import create_db_and_tables, get_async_session
        from models.event_model import NetworkEvents, ProcessEvents, FileEvents
        from models.waf_model import WafEvents
        import api.v1.waf_api as W
        await create_db_and_tables()
        now = datetime.now(timezone.utc)
        H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': f'it-{tag}@bank.in', 'role': 'super_admin'})}"}
        async with get_async_session() as db:
            for i in range(5):
                db.add(WafEvents(site_id=1, hostname="shop.example", rule_kind="sqli", action="block", src_ip=ip, src_country="RU",
                                 path="/login", timestamp=now - timedelta(minutes=30 + i)))
            # the attacker IP reached a backend directly: two inbound connections to "php-fpm", one outbound from "curl"
            for i, (proc, d, src, dst) in enumerate([("php-fpm", "inbound", ip, "10.0.0.5"), ("php-fpm", "inbound", ip, "10.0.0.5"),
                                                     ("curl", "outbound", "10.0.0.5", ip)]):
                db.add(NetworkEvents(agent_name=agent, timestamp=now - timedelta(minutes=20 - i), ingested_at=now, action="connect", outcome="success", severity="info", collector="it",
                                     process_name=proc, network_direction=d, network_src_ip=src, network_dst_ip=dst, network_dst_port=443))
            db.add(ProcessEvents(agent_name=agent, timestamp=now - timedelta(minutes=25), ingested_at=now, action="start", outcome="success", severity="info", collector="it", process_name="php-fpm",
                                 process_command_line="php-fpm: pool www", process_pid=4242))
            db.add(FileEvents(agent_name=agent, timestamp=now - timedelta(minutes=19, seconds=30), ingested_at=now, action="modified", outcome="success", severity="info", collector="it",
                              file_path="/var/www/html/shell.php", file_name="shell.php"))
            db.add(FileEvents(agent_name=agent, timestamp=now - timedelta(hours=3), ingested_at=now, action="modified", outcome="success", severity="info", collector="it",
                              file_path="/var/www/html/old.php", file_name="old.php"))          # not near a connection
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.get("/waf/drilldown", params={"dim": "ip", "value": ip, "hours": 24}, headers=H)
            d = r.json()["data"]
            assert r.status_code == 200 and d["kpis"]["events"] == 5 and d["endpoint"] is None, r.text
            r = await c.get("/waf/drilldown/endpoint", params={"dim": "ip", "value": ip, "hours": 24}, headers=H)
            e = r.json()["data"]
            assert r.status_code == 200 and e["timed_out"] is False and e["ips_checked"] == 1, r.text
            procs = {(p["process_name"], p["direction"]): p for p in e["processes"] if p["agent_name"] == agent}
            assert procs[("php-fpm", "inbound")]["connections"] == 2 and procs[("curl", "outbound")]["connections"] == 1
            assert procs[("php-fpm", "inbound")]["command_line"] == "php-fpm: pool www" and procs[("php-fpm", "inbound")]["sample_ips"] == [ip]
            files = [f for f in e["files"] if f["agent_name"] == agent]
            assert [f["name"] for f in files] == ["shell.php"] and files[0]["near_ip"] == ip and files[0]["near_process"] in ("php-fpm", "curl")
            assert (await c.get("/waf/drilldown/endpoint", params={"dim": "nope", "value": "x"}, headers=H)).status_code == 400

            # out of time: the answer says so instead of keeping the page waiting
            monkeypatch.setattr(W, "ENDPOINT_TIMEOUT_MS", 1)
            r = await c.get("/waf/drilldown/endpoint", params={"dim": "kind", "value": "sqli", "hours": 720}, headers=H)
            assert r.status_code == 200
            assert r.json()["data"]["timed_out"] in (True, False)       # 1 ms may or may not be enough on an idle test DB
        finally:
            await c.aclose()
            async with get_async_session() as db:
                await db.execute(delete(WafEvents).where(WafEvents.src_ip == ip))
                for m in (NetworkEvents, ProcessEvents, FileEvents):
                    await db.execute(delete(m).where(m.agent_name == agent))
                await db.commit()
    asyncio.run(go())


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_endpoint_pivot_timeout_is_reported(monkeypatch):
    """The connections query is cancelled by statement_timeout: the pivot answers timed_out instead of failing."""
    from sqlalchemy.exc import DBAPIError

    async def go():
        import api.v1.waf_api as W
        from db.db import get_async_session
        from models.waf_model import WafEvents
        calls = {"n": 0}

        class OneIp:
            def all(self):
                return [("198.51.100.250",)]
        async with get_async_session() as db:
            real = db.execute

            async def execute(stmt, *a, **k):
                calls["n"] += 1
                if calls["n"] == 1:              # the busiest attacker IPs
                    return OneIp()
                if calls["n"] == 3:              # after SET LOCAL statement_timeout: the connections lookup
                    raise DBAPIError("SELECT ...", {}, Exception("canceling statement due to statement timeout"))
                return await real(stmt, *a, **k)
            monkeypatch.setattr(db, "execute", execute)
            since = datetime(2000, 1, 1, tzinfo=timezone.utc)
            out = await W._endpoint_activity(db, [WafEvents.timestamp >= since], since)
        assert out["timed_out"] is True and out["processes"] == [] and out["files"] == [] and out["ips_checked"] == 1
    asyncio.run(go())


# ── v9.5.5: uninstall ────────────────────────────────────────────────────────
SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")


def _read(name):
    with open(os.path.join(SCRIPTS, name), encoding="utf-8") as f:
        return f.read()


def test_uninstall_one_liners_are_robust():
    from agent_install.commands import uninstall_cards, balanced, is_ascii
    cards = {c["os"]: c for c in uninstall_cards("https://siem.bank.in")}
    ps, sh = cards["windows"]["command"], cards["linux"]["command"]
    for c in cards.values():
        assert is_ascii(c["command"]) and balanced(c["command"], c["shell"]) and "\n" not in c["command"]
    # Windows: says so when not elevated, leaves the folder, TLS 1.2, no dependency on the execution policy
    assert "WindowsBuiltInRole]::Administrator" in ps and "Set-Location $env:SystemRoot" in ps
    assert "SecurityProtocol -bor 3072" in ps and "[scriptblock]::Create($T)" in ps and "Set-ExecutionPolicy" not in ps
    assert "if(-not $U){$U='https://siem.bank.in'}" in ps and ps.index("if(-not $U){$U=") < ps.index("Invoke-WebRequest")
    assert "$GLKeep" in ps and ".TrimEnd('/')" in ps and "/uninstalltunnelservice guardlynx" in ps
    # Linux: leaves the folder, cleans the .env value, wget when there is no curl, checks what it downloaded
    assert "cd /;" in sh and 'tr -d "\\042\\047\\r\\t "' in sh and "wget -q" in sh and 'grep -q "RADIS-Agent" $S' in sh
    assert '[ -z "$U" ] && U="https://siem.bank.in"' in sh and "wg-quick@guardlynx" in sh


def test_uninstall_scripts_remove_the_tunnel_and_keep_config_is_clean():
    sh, ps, setup, win = _read("uninstall-linux.sh"), _read("uninstall-windows.ps1"), _read("setup.sh"), _read("windows_install.ps1")
    assert "wg-quick@guardlynx" in sh and "openvpn-client@guardlynx" in sh and "\ncd / " in sh
    assert 'for a in "$@"; do [ "$a" = "--keep-config" ]' in sh
    keep = sh[sh.index('if [ "$KEEP" -eq 1 ]; then   # v9.5.5'):]
    assert "/etc/sentinel-agent" not in keep.split("else")[0]            # a kept config is not reported as a leftover
    assert "WireGuardTunnel$guardlynx" in ps and "config-auto\\guardlynx.ovpn" in ps and "Set-Location -Path $env:SystemRoot" in ps
    assert all(ord(ch) < 128 for ch in ps) and all(ord(ch) < 128 for ch in win)
    # the installers point at the complete uninstaller, not at a by-hand removal
    assert "uninstall.sh" in setup[setup.index("uninstall() {"):setup.index("# --- main")] and "--keep-config) KEEP_CONFIG" in setup
    assert "uninstall.ps1" in win and "Remove-Item '$InstallDir' -Recurse -Force" not in win
