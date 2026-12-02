# RADIS 9.26.0 — Encrypted connections between the agents and the server

A **server + console + agent** release. One column is added (`agents.mqtt_transport`, added automatically at
start). Gateways are unchanged. 9.26.0 contains 9.25.2.

Nothing changes for an installation until you run `bash agent-tls.sh enable ...`: agents keep connecting on
port 1883 exactly as before.

## What was there already

- **No anonymous access** to the broker (port 1883).
- **One broker account per agent**, created when the agent enrols with its one-time token.
- **Each agent is confined to its own topics**: it can send only its own events and answers and receive only
  its own commands.

## What was missing

The connection itself was **not encrypted**: the agent's password and its data travelled readable on the
network, and the agent could not check that it was talking to your server. The broker had a TLS listener in its
configuration, but switching it on was a manual job that also switched the server's own connection, gave agents
no certificate, and left every installed agent where it was.

## What 9.26.0 adds

### 1. One command on the server

```bash
cd ~/sentinel-agent-main
bash agent-tls.sh enable 192.168.1.50 radis.example.com
```

Give **every name or IP address agents use to reach this server**. The command:

1. creates a private CA once (`src/infra/certs/ca.key`, `ca.crt`, 10 years) and the broker's certificate for
   those addresses (`server.key`, `server.crt`, 825 days);
2. switches the broker's encrypted listener on: **port 8883**, TLS 1.2 and 1.3 only;
3. sets `AGENT_MQTT_TLS=true` in `.env` (a copy of `.env` is saved first);
4. restarts the broker and RADIS, then checks that port 8883 answers with a certificate that verifies.

**Keep a copy of `src/infra/certs/ca.key` in a safe place.** Without it the certificate cannot be renewed and
every agent would have to be given a new CA. The RADIS self-backup does not contain it (it is readable for
your user only).

Then open **TCP 8883** in the firewall (and in the cloud's security list):

```bash
sudo firewall-cmd --permanent --add-port=8883/tcp && sudo firewall-cmd --reload
```

Other commands:

| Command | What it does |
|---|---|
| `bash agent-tls.sh status` | certificate names and end dates, whether port 8883 answers, how the agents are connected |
| `bash agent-tls.sh enable ADDRESS` (again) | adds an address to the certificate; the CA stays, agents keep working |
| `bash agent-tls.sh renew` | new server certificate with the same names and CA (before the 825 days end) |
| `bash agent-tls.sh close-plain` | port 1883 answers on the server itself only |
| `bash agent-tls.sh open-plain` | port 1883 reachable from other machines again |
| `bash agent-tls.sh disable` | new agents are installed without encryption again; encrypted agents keep working |

### 2. New agents connect encrypted

Generate the install command as before. Enrolment now tells the agent to use port 8883 and hands it the CA
certificate; the installer stores it next to the agent (`radis-ca.crt`). The agent accepts only a server whose
certificate was signed by that CA **and** carries the address the agent connects to.

An agent installed with "Enroll through VPN" keeps the plain port inside the tunnel: the tunnel already
encrypts, and the certificate does not carry the tunnel address.

### 3. Agents installed before: moved from the console

**Administration → Agent updates → Agent connections** (new card) lists every agent with how it is connected —
**Encrypted**, **Not encrypted**, or **Not reported** (agents older than 9.26.0 do not say).

1. Update the agents to **9.26.0** (the same page, "New upgrade"). Older agents cannot be switched; their row
   says "Update to 9.26.0 first".
2. Press **Switch all to encrypted**, or **Switch to encrypted** in one agent's row.

Each agent then:

1. stores the CA certificate;
2. opens a **trial connection** to port 8883 with its own account. If that fails — port closed in a firewall,
   the agent reaches the server by an address that is not on the certificate — **nothing is changed** and the
   reason is shown in the agent's row, for example:
   *trial connection to 10.0.0.9:8883 failed - nothing was changed. the server's certificate was not accepted:
   IP address mismatch, certificate is not valid for '10.0.0.9'.* → run `bash agent-tls.sh enable 10.0.0.9`
   and switch again;
3. only after a successful trial saves the choice (`transport.json` next to the agent) and reconnects encrypted.
   If the new connection does not come up within five attempts, the agent goes back to the old one by itself.

**Switch back** in an encrypted agent's row moves it to the plain port again (asks first).

### 4. Close the port without encryption

When the card says every agent is encrypted:

```bash
bash agent-tls.sh close-plain
```

It asks RADIS first and **refuses while an agent is online without encryption** (it lists them). Afterwards
port 1883 answers only on the server itself; RADIS's own connection to the broker stays inside Docker.

## Not covered by this release

- **SaaS mode: the customers' brokers** (ports 21001 …) are not encrypted by this release. Only the main broker
  (ports 1883 / 8883) is.
- **Agents installed by the Kubernetes DaemonSet** keep the plain port. Do not run `close-plain` while you use
  them.
- **The first contact of the installer** (downloading the agent and enrolling) goes to the console's address.
  The agent's broker password is in that answer, so serve the console over **HTTPS** if agents install across
  an untrusted network.
- **Client certificates** (the agent proving itself with a certificate instead of its password) are not part of
  this release. Each agent proves itself with its own account and password, sent inside the encrypted
  connection.

## Installing

```bash
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.26.0.zip --yes
```

The update restarts the broker once (its port settings changed in `docker-compose.yml`); agents reconnect by
themselves. `update.sh` adds `AGENT_MQTT_TLS=false` and `MQTT_PLAIN_BIND=0.0.0.0` to `.env`: nothing changes
until you run `agent-tls.sh enable`.

If you had switched the 8883 listener on by hand before (uncommented lines in
`src/infra/mosquitto/mosquitto.conf`), the update replaces that file as every update does. Run
`bash agent-tls.sh enable ADDRESS`: it keeps an existing `ca.crt` / `ca.key` in `src/infra/certs` and writes
the listener to `src/infra/certs/tls-listener.conf`, which updates do not touch.

Windows agents: build `radis-agent-9.26.0-windows.zip` on the build PC and upload the exe under
Administration → Agent updates, as for every release.

## API

- `GET /api/v1/agent-updates/transport` — encryption state, the listener's certificate, every agent's
  connection, counts.
- `POST /api/v1/agent-updates/transport/switch` — `{agents?: [names], encrypted: true|false}`; per-agent result.
  Admin only, audited (`agent.transport.switch`).
- `POST /api/v1/agent-enroll` — the answer has two more fields: `mqtt_ca` (PEM) and `mqtt_plain_port`.

## Tested

- **A real broker** (Mosquitto 2.0.18 with the shipped configuration, running as the broker's own user) on the
  build machine: `agent-tls.sh enable`, `status`, `renew`, the refusal of `close-plain`; port 8883 answered
  with a certificate that verifies against the CA, refused TLS 1.1, refused a connection without an account,
  and did not verify against another CA.
- **A real RADIS server and the agent's real connection code**, live: an agent installed before the switch
  connected plain; a 9.25.2 agent was refused with "update it first"; a new agent enrolled, received the CA
  and connected encrypted; "Switch all to encrypted" in the browser moved the installed agent, and an agent
  that reaches the server by an address missing from the certificate was refused with the reason and stayed
  connected; after a restart the moved agent came up encrypted; switching back and forth worked.
- Automated: 18 agent tests, 20 server tests (agent-tls.sh runs for real with openssl), 4 console tests.

**Not tested:** inside Docker (the build machine has no Docker daemon, so `docker compose` was a stand-in and
`close-plain` / `open-plain` only changed `.env`); the Windows installer and a Windows agent; the Linux
installer end to end (its enrolment step was reproduced by a script); the automatic fallback after five failed
attempts (automated test only); your server.
