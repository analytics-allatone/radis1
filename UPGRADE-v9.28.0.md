# RADIS 9.28.0 — URL lists and address lists, on the agents and in Oracle Cloud

A **server + console + agent** release. One table is added (`traffic_lists`) and one column
(`ip_block_agent_state.domains`); both are created automatically at start. Gateways are unchanged. 9.28.0
contains 9.27.0.

## What is new

**XDR → Traffic lists** (new page): groups of destinations that are **allowed** or **denied**.

| List | Entries, one per line |
|---|---|
| **URL list** | URL patterns **without** `http://` / `https://`. Wildcards `*` and `^`. Example: `www.example.com`, `*.example.org`, `example.com/downloads/^` |
| **Address list (IP)** | IPv4 or IPv6 addresses and CIDR blocks: `203.0.113.7`, `203.0.113.0/24`, `2001:db8::/32` |
| **Address list (FQDN)** | Full host names: `updates.example.com` |

An address list holds IP addresses **or** host names, never both.

### Limits (the same as an Oracle Cloud Network Firewall policy, so every list fits both)

- URL lists: **1,000** lists, **1,000** URLs per list, **25,000** URLs in total.
- Address lists: **1,000** entries per list; **20,000** IP addresses and **2,000** host names in total.
- Names: 2–28 characters, start with a letter; letters, digits, spaces, `-` and `_`.

The page shows how much of each limit is used. A wrong line is refused with its line number and the reason, for
example *Line 2 (https://www.example.com): leave out the protocol*.

### Where a list is enforced

**1. On the RADIS agents** — choose the scope (all agents, agent groups, specific agents, or no agent) and the
direction (outbound, inbound, both). The agents enforce it in their host firewall, through the blocklist they
already have:

| Entry | On agents |
|---|---|
| IP address / CIDR block | Dropped. Works with every agent from 8.8 on. |
| Host name (FQDN list, or a URL that is only a host name) | The agent resolves the name and drops the addresses it gets; it looks the name up again every 10 minutes. **Needs agent 9.28.0.** |
| URL with a wildcard in the host, or with a path | **Not enforced on agents.** A host firewall sees addresses, not the URL inside HTTPS. Only a cloud firewall can. |

The page says per list how many entries the agents can enforce and which ones they cannot, and per agent:
enforced or not, its firewall, and which addresses it resolved for each host name.

Two things to know:

- **Blocking a host name blocks its addresses.** Other sites on the same address (shared hosting, a CDN) are
  dropped too.
- **An allow list on agents is an exemption**, not "deny everything else": its entries are taken out of what the
  deny lists and the IP blocklist drop. An allowed address that lies inside a wider denied block stays dropped —
  the agents' rules can only drop.

**2. In Oracle Cloud Network Firewall** — open a list, choose an Oracle Cloud account (Administration → Cloud)
and a firewall policy, and press **Push to this policy**. RADIS creates the list in that policy under the same
name, or replaces its entries when it is there.

- RADIS writes **the list only**: no security rule, no clone, no change to a firewall. In Oracle a list takes
  effect once a **security rule of the policy uses it** — add that rule in the Oracle console.
- **Oracle does not accept changes to a policy that a firewall is using.** The page marks such policies; Oracle's
  refusal is shown as it is. Clone the policy in the Oracle console, push to the clone, then associate the
  firewall with the clone.
- **Host-name (FQDN) address lists** need a service request to Oracle before a policy accepts them.
- Deleting a list in RADIS does not delete it in Oracle; the answer names the policies it is still in.
- The Oracle user of the account needs permission to manage network firewall policies in that compartment.

**Export** downloads all URL lists, IP lists or FQDN lists as the JSON file Oracle's *Import firewall policy
components* accepts — for use without giving RADIS write access.

## Installing

```bash
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.28.0.zip --yes
```

Update the agents to 9.28.0 (Administration → Agent updates) for host names; an older agent enforces the
addresses of a list and is marked "older than 9.28.0" for its host names.

## API

- `GET /api/v1/response/traffic-lists` · `GET /api/v1/response/traffic-lists/{id}`
- `POST /api/v1/response/traffic-lists` · `PUT …/{id}` · `DELETE …/{id}`
- `GET /api/v1/response/traffic-lists/export?kind=url|address&address_type=IP|FQDN`
- `GET /api/v1/response/traffic-lists/cloud/accounts` · `GET …/cloud/policies?account_id=`
- `POST /api/v1/response/traffic-lists/{id}/cloud-push` — `{account_id, policy_id}` (admin only)

Access: the new permission **Traffic lists**; a role saved before 9.28.0 gets the level it has for Blocking. Every change is in the audit log (`traffic_list.create / update / delete /
cloud_push`).

## Tested

- **Live on the build machine**, through the browser and the API, against a real RADIS server, broker and the
  agent's real block enforcer driving the machine's own firewall (nftables):
  - an IP list put drop rules for an IPv4 address, an IPv4 block and an IPv6 block into the firewall;
  - a URL list with a plain host name: the agent resolved the name, the firewall dropped a real connection
    attempt to it (the rule's packet counter went from 0 to 3), and the page showed the resolved address;
  - the same list's wildcard and path entries were shown as "only a cloud firewall can";
  - an allow list took its address out of the firewall;
  - mixed IP / host name input and a URL with `https://` were refused with the line number;
  - deleting the lists removed every rule; the export file had Oracle's format.
- Automated: 38 server tests (limits at their exact edges, per-agent compile, export, the push against a
  stand-in that answers like Oracle's API), 6 agent tests, 5 console tests.

**Not tested:** anything against the real Oracle Cloud — the build machine cannot reach it and has no account.
The push uses the request bodies of Oracle's SDK examples and the paths of its 20230501 API; the first real
push is the first real test. Windows agents (same enforcer, Windows Firewall backend) were not run. The
10-minute re-resolution was tested with a stand-in clock only.

## Not in this release (from the same request, next)

1. Database execution plans: all child cursors, best plan, time per execution, stale statistics with
   **Gather statistics**.
2. A **Blocked** menu under Access control showing every block with its scope.
3. Restrictions at Oracle Cloud tenancy / compartment level (CIDR and domain rules to Oracle Cloud; software and
   process rules stay on the agents).
