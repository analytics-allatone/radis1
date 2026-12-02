# GuardLynx 9.5.4 — Linode accounts: a token without a scope no longer stops the sync

9.5.4 fixes **Cloud monitoring → Linode (Akamai)** failing with

```
list linodes: Linode (Akamai) 401 HTTP401: Your OAuth token is not authorized to use this endpoint
```

It changes only the **server**: agents stay on 9.5.2, WAF gateways on 9.5.0. No database change. 9.5.4 contains 9.5.3.

## What was wrong

Linode answers a **valid token that lacks the scope an endpoint needs** with HTTP **401** and *"Your OAuth token is not
authorized to use this endpoint."* (not 403, as most clouds do). GuardLynx read every 401 as "bad token" and stopped the
whole sync at the first call that needed a missing scope. The Linodes list is the first call, so a token without
**Linodes: Read Only** got nothing at all — not even the volumes, databases or firewalls it could read. **Test** did
not show it either, because Test only called `/profile` (which any token can read), and it also failed when the
token had no **Account** scope.

## Now

* A missing scope is recognised (`MissingScope`) and named: *"the token lacks Linodes: Read Only (linodes:read_only)"*.
* **Sync** skips only the parts whose scope is missing and stores the rest. The account card's first note says
  which scopes are missing, which parts were skipped and how to make a new token. Only when the token can read none
  of the asked parts does the sync fail — with the full list of scopes to add.
* **Test** checks each scope with one small call (Linodes, Volumes, NodeBalancers, Databases, Object Storage,
  Kubernetes, Firewalls, Events, Account). A valid token passes; the missing scopes are shown on the card in
  orange. An invalid or expired token (Linode says "Invalid Token") still fails, as before.
* The Add-account form says how to create the token.

## Fix your token (no upgrade needed for this part)

The token you use is missing at least **Linodes: Read Only**.

1. Cloud Manager (cloud.linode.com) → your profile (top right) → **API Tokens** → **Create a Personal Access Token**.
2. Set **Linodes, Volumes, NodeBalancers, Databases, Object Storage, Kubernetes, Firewalls, Account** and
   **Events** to **Read Only** (or *Select All → Read Only*). Choose an expiry.
3. GuardLynx → Cloud monitoring → Accounts → the Linode account → **Edit** → paste the new token → Save → **Test** → **Sync**.

The token must belong to a user who can see those resources. A *restricted* Linode user also needs read-only grants
for them (Account → Users → the user → Permissions); without them Linode answers 403 and the part is skipped the same way.

## Upgrade the server

```bash
# bash, on the GuardLynx server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.5.4.zip --yes
```

Windows server (PowerShell, as Administrator): see `WINDOWS.md` — `Expand-Archive ..\guardlynx-server-update-v9.5.4.zip`.

## What was tested

Against a simulated Linode API that answers a missing scope exactly like the real one (HTTP 401, same reason text —
the text was checked against Linode's own reports): one missing scope, two, all of them; an invalid token; Test and
Sync through the console API with the account stored encrypted; the account card in the console. **Not run against a
real Linode account** (no Linode token in the build environment) — please press **Test** after updating and send the
line it shows if anything is still missing.
