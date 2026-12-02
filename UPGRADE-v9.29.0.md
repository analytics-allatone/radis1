# RADIS 9.29.0 — URL lists block at both levels: on the agents and in the cloud

A **server + console + agent** release. One column is added (`traffic_lists.agent_paths`, created automatically).
Gateways are unchanged. 9.29.0 contains 9.28.0.

In 9.28.0 a URL list was only half enforced: agents skipped every entry with a wildcard or a path, and the push
to Oracle Cloud stored the list without the rule that makes it block. 9.29.0 closes both.

## On the agents: every URL entry is now enforced

| Entry | What the agents do |
|---|---|
| `www.example.com` | Resolve the name, drop its addresses (as in 9.28.0). |
| `example.com/downloads/^` — a URL **with a path** | **Drop the whole host** `example.com`. A host firewall cannot see the path inside HTTPS, so the choice is the whole host or nothing. |
| `*.example.com` — a **wildcard host** | Drop every matching name **this machine looks up**: the agent reads the machine's DNS cache every 20 seconds and blocks the addresses of names that match. |

Three things to know:

- **Whole host is wider than what you wrote.** `example.com/downloads/^` blocks all of `example.com` on the
  agents. The page lists every such entry. It is a setting per list — *On agents, block the whole host for a URL
  with a path* — on by default; switch it off and those entries are left to the cloud firewall.
- **A wildcard needs a readable DNS cache.** Windows has one; Linux has one only with systemd-resolved
  (`resolvectl`). **Oracle Linux / RHEL servers normally have none**: there the wildcard entries are not enforced
  and the agent's row says so. Use full host names for those machines, or the cloud firewall.
- **A wildcard blocks after the first look-up, not before it.** A name is blocked up to 20 seconds after the
  machine first resolves it, so the very first connection can get through. A blocked name stays blocked for 24
  hours after it leaves the cache.

`*` matches one or more characters (any number of labels), `^` exactly one label: `*.example.com` matches
`a.example.com` and `a.b.example.com`, not `example.com` itself.

## In Oracle Cloud: the push writes the blocking rule

**Push to this policy** now also creates or updates the security rule **`radis-<list name>`**:

- **DROP** for a deny list, **ALLOW** for an allow list;
- a URL list is matched as URL; an address list as destination (as source for direction inbound);
- a new rule is placed **first** in the policy, so an earlier allow rule cannot let the traffic through; an
  existing rule is updated where it stands.

The result says separately whether the list and the rule were written. If the rule fails, the page says *the
list does not block yet* with Oracle's reason. The confirmation has a checkbox to push the list without the rule.

Still true:

- Oracle refuses changes to a policy that a firewall is using. Push to a clone, then associate the firewall with
  the clone in the Oracle console. **RADIS does not clone a policy or change a firewall.**
- For an address list with direction *both*, one rule (destination) is written; the note says to add the source
  rule in Oracle.

## Installing

```bash
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.29.0.zip --yes
```

Update the agents to 9.29.0 (Administration → Agent updates). An older agent keeps enforcing addresses and plain
host names; its row says it does not enforce the wildcard entries.

Lists created in 9.28.0 get the whole-host setting **on**: after the update, their URLs with a path start
blocking the whole host on the agents. Open a list and switch the setting off if you do not want that.

## API

- `POST /api/v1/response/traffic-lists` / `PUT …/{id}` — new field `agent_paths` (default true).
- `POST /api/v1/response/traffic-lists/{id}/cloud-push` — new field `with_rule` (default true); the answer has
  `rule {ok, action, name, error, note}`.
- `GET /api/v1/response/traffic-lists/{id}` — `notes` (entries enforced as the whole host), per agent
  `patterns_supported`, and wildcards in `domains` as `{pattern: true, matches: {name: [addresses]}, error}`.

## Tested

- **Live on the build machine** (real RADIS server, broker, the agent's real block enforcer on nftables):
  a list with `files…/downloads/^` put a drop rule for the whole host into the firewall, and a real connection
  to **another path** of that host was dropped (the rule's counter went to 3 packets). The same list's wildcard
  entry was reported by the agent as not enforceable there — the build machine has no DNS cache, like an Oracle
  Linux server.
- Automated: 47 server tests (plan per entry, compile, rule bodies, rule placed first, update in place, failure
  paths against a stand-in for Oracle's API), 12 agent tests for wildcards and host names (pattern matching,
  later look-ups, moved names, expiry, no DNS cache), 8 console tests.

**Not tested:** wildcard blocking on a machine that has a DNS cache (Windows, or Linux with systemd-resolved) —
automated tests only, with a supplied cache; anything against the real Oracle Cloud (no access from the build
machine): the rule's request follows Oracle's SDK example, and the first real push is the first real test.
