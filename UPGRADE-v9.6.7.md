# GuardLynx 9.6.7 — WebLogic in one step, and Outlook 365 says why a mail was refused

9.6.7 needs only the new **server**. Agents stay on 9.6.6, WAF gateways on 9.6.3. No database
change. 9.6.7 contains 9.6.6.

## What you asked for, and what it does

| You reported / asked | 9.6.7 |
|---|---|
| The WebLogic page of an agent shows **unknown engine 'weblogic'** | A fault, fixed. The server stored WebLogic readings but the component page did not know the name. The page now opens for WebLogic like it does for WildFly. |
| There must be a one-click configuration that takes the WebLogic credentials | The same page now has **Connect WebLogic**. One form: Admin server URL, user, password → **Test** → **Save**. Saving stores the credential encrypted, sends it to the agent and starts the monitor; the page fills in by itself when the first reading arrives. |
| Outlook: sending fails with `403 Forbidden` although the connection shows OK | "Verified & Active" only meant the app can sign in. Senders have a new **Check now** that also checks the right to **send**, and a refused mail shows Microsoft's own reason instead of a bare 403. |

## 1 — Connect WebLogic

Open the WebLogic component page of the agent, the same link as in your screenshot. When nothing is read yet the page shows:

> **WebLogic on ARYANFOOD is not being read yet** — **Connect WebLogic**

| Field | What to enter |
|---|---|
| Admin server URL | `http://127.0.0.1:7001` is pre-filled (the agent runs on the WebLogic machine). Use `https://<host>:7002` if only the SSL port is open. It must be the **Admin Server**, not a managed server or OHS. |
| User / Password | A WebLogic user in the group **Monitors**. An administrator works too, but is not needed. |

**Test** makes the agent sign in to WebLogic and reports what it answered. **Save** starts the
monitor. The page then says *Waiting for the first reading from the agent* and checks every
10 seconds for 2 minutes. The same form is used by every component page that has no data yet
(MySQL, Oracle, PostgreSQL, SQL Server, WildFly …), and **Change credentials** opens it again
later. Nothing else changed in how credentials are stored: encrypted, never shown again, never
in the audit log.

Creating the monitoring user once (WebLogic Administration Console or Remote Console):

```text
Security Realms -> myrealm -> Users and Groups -> Users -> New: guardlynx_mon
guardlynx_mon -> Groups -> add: Monitors
```

Requirements:

* **WebLogic 12.2.1 or newer** (the agent uses the REST management API). On 12.1.3 the API has
  another shape and is not supported; the Test says so.
* The REST management API must be on (it is by default): Domain → Configuration → General →
  Advanced → **Enable RESTful Management Services**. Changing it needs an Admin Server restart.
* Agent 9.6.x on the WebLogic machine, online.

What you get: server state and health, JVM heap, threads (hogging / stuck), JDBC data sources
and deployments. For a web or application server the page no longer offers *Sessions* and
*Replication* — those are database views and were empty.

For **Oracle Forms and Reports**: this reads the WebLogic domain (AdminServer, WLS_FORMS,
WLS_REPORTS). The request times of the Oracle HTTP Server in front are the APM part from the
earlier answer (`httpd.conf` log format).

## 2 — Outlook 365 (Microsoft Graph)

"Verified & Active" on a sender account was decided once, when the account was registered, and
only proved that the app can **sign in** to Microsoft. It said nothing about the right to send.

* Messages → **Senders** → each account has a new **Check now**. It asks the provider again with
  the stored credentials and shows the answer under the account. For Outlook 365 it fails, with
  the reason, when the app registration has no **Mail.Send application permission**, and lists
  the permissions the app really has. *Delegated* Mail.Send does not count — GuardLynx sends
  without a signed-in user. An account that fails is shown as *Inactive* until a check passes.
  Registering a new Outlook 365 sender makes the same check.
* A refused send shows what Microsoft answered, for example
  `Microsoft 365 refused to send as infra@allatone.in (HTTP 403, ErrorAccessDenied): Access is denied …`
  followed by what to check: Mail.Send as *Application* permission with **admin consent**, the
  sender being a real Exchange Online mailbox, and an application access policy that limits the
  app to other mailboxes.
* After a refusal GuardLynx signs in again at the next mail. Before, it kept the old sign-in
  until it expired (about an hour), so a permission you had just granted **did not take effect
  until then or a restart** — that alone can explain "granted, still 403".

After the update: Messages → Senders → **Check now** on the Outlook account, then send a test
mail. If either is refused, the message now names the cause; send it to me.

Limit of the check: it reads the permissions in Microsoft's sign-in answer. It cannot see an
application access policy or a missing mailbox — those show only when a mail is sent.

## What you need to do

```bash
# bash, on the GuardLynx server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.6.7.zip --yes
```

Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.6.7.zip`
as in `WINDOWS.md`. Then open the WebLogic page of the agent and press **Connect WebLogic**.

## New in the API

`weblogic` (aliases `wls`, `oracle-weblogic`) is accepted by `GET /api/db/data`, `/api/db/series`
and `/api/db/live`. New: `POST /channel-accounts/{id}/verify`. See `API-REFERENCE.md`.

## What was tested, and what was not

**Run for real**

* PostgreSQL 16: WebLogic readings stored the way the agent sends them are returned by the
  data and series calls; the page with no data, with the form, after saving, and with data
  (browser tests and screenshots at 1440 and 390 px, light and dark).
* Outlook: the permission check, **Check now** and the refusal texts against a stand-in for Microsoft's
  sign-in and Graph services, with the error bodies Microsoft documents.

**Not run here — please treat as untested until you try them**

* **A real WebLogic server.** There is none in this environment. The agent's WebLogic reader is
  unchanged from earlier releases and is tested against recorded REST answers, not a live
  domain — so the first real proof is your **Test** button on ARYANFOOD. If Test fails, send me
  its message.
* **Live Microsoft 365.** No mail was sent through the real Graph service.
* A Windows GuardLynx server.
