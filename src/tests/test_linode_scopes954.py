"""v9.5.4 Linode token scopes: Linode answers a valid token that lacks an endpoint's scope with HTTP 401
"Your OAuth token is not authorized to use this endpoint." That is a missing scope, not a bad token: the sync
skips only that part and names the scope to add; Test checks every scope; an invalid token still fails.

    cd src && python -m pytest tests/test_linode_scopes954.py -q
"""
import asyncio
import os
import sys
from datetime import timedelta

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


async def _nosleep(_s):
    return None


def _windows():
    from cloudmon.base import now
    n = now()
    return {"events_since": n - timedelta(hours=2), "events_until": n, "metrics_since": n - timedelta(hours=2)}


def _client(fake, token="lin-token-1234"):
    from cloudmon import linode
    from cloudmon.base import Budget
    return linode.LinodeClient(token, budget=Budget("linode", 300, sleep=_nosleep), transport=fake.transport())


ALL = {"inventory", "metrics", "events", "findings", "cost", "flows"}


def test_missing_scope_is_a_permission_error_naming_the_scope():
    from cloudmon import linode
    from tests import fake_clouds as FC

    async def go():
        fake = FC.FakeLinode()
        fake.missing_scopes = {"/linode/"}
        async with _client(fake) as c:
            with pytest.raises(linode.CloudError) as ei:
                await c.paged("/linode/instances", "list linodes")
        e = ei.value
        assert e.status == 401 and e.permission and not e.auth and e.code == "MissingScope"
        assert e.scope == "linodes:read_only" and e.scope_label == "Linodes"
        assert "list linodes: Linode (Akamai) 401 MissingScope: Your OAuth token is not authorized to use this endpoint - " \
               "the token lacks Linodes: Read Only (linodes:read_only)" == str(e)
        # an invalid token stays an authentication failure
        async with _client(fake, "bad") as c:
            with pytest.raises(linode.CloudError) as ei:
                await c.paged("/linode/instances", "list linodes")
        assert ei.value.auth and not ei.value.permission
    asyncio.run(go())


def test_sync_skips_only_the_parts_whose_scope_is_missing():
    from cloudmon import linode
    from tests import fake_clouds as FC

    async def go():
        fake = FC.FakeLinode()
        fake.missing_scopes = {"/linode/", "/account/events"}
        async with _client(fake) as c:
            col = await linode.collect(c, {}, feeds=ALL, **_windows())
        types = {r.resource_type for r in col.resources}
        assert "instance" not in types and {"volume", "lb", "db", "bucket", "k8s", "sg"} <= types
        assert not col.events and col.costs[0].amount == 184.5                 # account:read_only still there
        assert col.notes[0].startswith("token lacks Linodes: Read Only, Events: Read Only - skipped Linodes, account events.")
        assert "API Tokens" in col.notes[0]
        assert not any(m.resource_type == "instance" for m in col.metrics)

        # the metrics feed alone also needs Linodes
        async with _client(fake) as c:
            with pytest.raises(linode.CloudError) as ei:
                await linode.collect(c, {}, feeds={"metrics"}, **_windows())
        assert ei.value.permission and "can read none of Linodes" in str(ei.value)
    asyncio.run(go())


def test_sync_fails_with_the_full_list_when_nothing_is_readable():
    from cloudmon import linode
    from tests import fake_clouds as FC

    async def go():
        fake = FC.FakeLinode()
        fake.missing_scopes = {"/linode/", "/volumes", "/nodebalancers", "/databases/", "/object-storage/", "/lke/", "/networking/", "/account", "/account/events"}
        async with _client(fake) as c:
            with pytest.raises(linode.CloudError) as ei:
                await linode.collect(c, {}, feeds=ALL, **_windows())
        msg = str(ei.value)
        assert ei.value.permission and not ei.value.auth
        for lb in ("Linodes", "Volumes", "NodeBalancers", "Databases", "Object Storage", "Kubernetes", "Firewalls", "Events", "Account"):
            assert f"{lb}: Read Only" in msg, lb
    asyncio.run(go())


def test_test_lists_each_scope():
    from cloudmon import linode
    from tests import fake_clouds as FC

    async def go():
        fake = FC.FakeLinode()
        async with _client(fake) as c:
            r = await linode.test(c)
        assert r["identity"] == "guardlynx-ro" and r["account"] == "Allatone" and r["missing"] == [] and r["help"] is None
        assert list(r["scopes"]) == [lb for lb, _ in linode.PROBES] and set(r["scopes"].values()) == {"ok"}

        fake.missing_scopes = {"/linode/", "/account", "/account/events"}     # no Linodes, no Account, no Events
        async with _client(fake) as c:
            r = await linode.test(c)
        assert r["missing"] == ["Linodes", "Events", "Account"] and r["account"] is None
        assert r["detail"].startswith("can read Volumes, NodeBalancers") and "missing Linodes: Read Only, Events: Read Only, Account: Read Only" in r["detail"]
        assert "API Tokens" in r["help"]
        assert any("page_size=25" in x for x in fake.log)

        fake.missing_scopes = {"/linode/", "/volumes", "/nodebalancers", "/databases/", "/object-storage/", "/lke/", "/networking/", "/account", "/account/events"}
        async with _client(fake) as c:
            with pytest.raises(linode.CloudError) as ei:
                await linode.test(c)
        assert ei.value.permission and "can read none" in str(ei.value)
        fake.missing_scopes = set()
        async with _client(fake, "bad") as c:
            with pytest.raises(linode.CloudError) as ei:
                await linode.test(c)
        assert ei.value.auth
    asyncio.run(go())


@pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_account_test_and_sync_through_the_api():
    """The reported case: a token without Linodes: Read Only. Test works and lists the missing scopes; Sync works,
    stores what the token can read and says what was skipped, instead of failing with 'list linodes ... 401'."""
    from cloudmon import collector as CO
    from tests import fake_clouds as FC
    from tests.test_cloudmon_providers import Env
    env = Env()
    fake = FC.FakeLinode()
    fake.missing_scopes = {"/linode/", "/account/events"}
    CO.TRANSPORT.update({"linode": fake.transport()}, sleep=_nosleep)

    async def body():
        try:
            await steps()
        finally:
            await env.cleanup()

    async def steps():
        async with env.client() as c:
            r = await c.post("/api/v1/cloudmon/accounts", headers=env.H, json={"provider": "linode", "name": f"it-{env.tag}-lin", "token": "lin-token-1234"})
            assert r.status_code == 201, r.text
            aid = r.json()["data"]["id"]
            env.ids.append(aid)
            r = await c.post(f"/api/v1/cloudmon/accounts/{aid}/test", headers=env.H)
            d = r.json()["data"]
            assert d["ok"] is True and d["last_test_detail"]["missing"] == ["Linodes", "Events"], d
            assert d["last_test_detail"]["scopes"]["Volumes"] == "ok" and "lin-token-1234" not in str(d)     # the secret never comes back
            r = await c.post(f"/api/v1/cloudmon/accounts/{aid}/sync", headers=env.H, json={})
            d = r.json()["data"]
            assert d["result"]["ok"] is True, d["result"]
            assert d["last_summary"]["notes"][0].startswith("token lacks Linodes: Read Only, Events: Read Only - skipped Linodes, account events.")
            assert d["counts"].get("volume") == 2 and not d["counts"].get("instance")
            # every scope missing: the sync fails with the list, flagged as a permission (not credential) problem
            fake.missing_scopes = {"/linode/", "/volumes", "/nodebalancers", "/databases/", "/object-storage/", "/lke/", "/networking/", "/account", "/account/events"}
            r = await c.post(f"/api/v1/cloudmon/accounts/{aid}/sync", headers=env.H, json={})
            d = r.json()["data"]
            assert d["result"]["ok"] is False and "Linodes: Read Only" in d["result"]["error"]
            assert d["last_summary"]["permission_error"] is True and d["last_summary"]["auth_error"] is False
    asyncio.run(body())
