# GuardLynx 9.6.2 — APM code-level profiling (Java, Python, Node.js, PHP, .NET)

9.6.2 adds **APM → Code profiling**: which functions an application spends its time in, as a
flame graph. It needs the new **server** and **agent 9.6.2** on the machines whose applications
you want to profile. WAF gateways stay on 9.5.0. 9.6.2 contains 9.6.1.

## What you asked for, and what it does

| You asked | 9.6.2 |
|---|---|
| Code-level profiling in APM | APM → **Code profiling**: per agent, the applications it sees, a flame graph, the heaviest functions (self / total time) and activity over time. |
| All languages | Java, Python, Node.js, PHP and .NET, each with the profiler of its own runtime (table below). |
| On demand for a chosen time frame | **Profile now** on an application: 30 s, 1, 5, 15, 30 min or 1 h, and the sampling rate. A partial flame graph is there while it runs; **Stop now** keeps what was sampled. |
| Or always on | **Always on…** per application: by default 10 s of every minute at a low rate; you set both numbers. Open any time range (last hour … 7 days). |
| Based on configuration, if required | Nothing is profiled until an admin switches it on for an application. Starting a profile and changing always-on need an administrator; everyone with APM access can read the profiles. |

## How each language is profiled

Nothing is installed by GuardLynx, and the application is never changed or restarted: the agent
attaches from outside for the length of the profile.

| Language | Profiler | Needs on the machine | Notes |
|---|---|---|---|
| Java | JDK Flight Recorder through `jcmd` (samples every 10 – 20 ms) | the JDK's `jcmd` and `jfr` next to the JVM (JDK 12+). With `jcmd` only (JDK 8 – 11) the agent samples thread dumps about once a second instead; on a JRE without `jcmd` the page says to install the JDK tools | the agent runs `jcmd` as the JVM's user |
| Python | `py-spy` | `py-spy` once: `pip install py-spy` (bash, as root) | idle threads are not counted |
| Node.js | the V8 CPU profiler built into Node | nothing | the agent opens the inspector on 127.0.0.1:9229 with SIGUSR1 for the length of the slice and closes it again; Node prints "Debugger listening…" to the application's stderr each time; one Node process is profiled at a time per machine |
| PHP | `phpspy` | `phpspy` once (Linux only): `git clone https://github.com/adsr/phpspy && cd phpspy && make && cp phpspy /usr/local/bin/` (bash, as root) | php-fpm pools and CLI scripts; idle workers are not counted |
| .NET | the runtime's own EventPipe sample profiler (every 1 ms), read by the agent directly | nothing | .NET Core 3.1 and .NET 5+. **.NET Framework 4.x (classic IIS pools) has no EventPipe and cannot be profiled** |

When a profiler is missing, the application's row says so and shows the command above; **Profile
now** stays disabled for it until the tool is there (press Refresh).

Up to 8 processes of one application (workers of a pool) are profiled together; 4 on-demand
profiles can run at once on one agent, and 12 applications can be always-on per agent.

## What it costs the application

Sampling profilers are light, but not free. As a guide: JFR and EventPipe about 1 – 2 % CPU
while they run; py-spy and phpspy pause the process for microseconds per sample (use 20 – 50
samples per second on busy production systems); the V8 profiler a few percent at 100 samples per
second; Java thread dumps cost a short safepoint each. Always-on mode uses the low rates and
samples 10 s per minute by default, so the average cost is a fraction of that. I measured none of
this on your applications — start with **Profile now** for a minute and watch the application.

## What is stored, and for how long

Each profiler run (a *slice*, up to 30 s) is stored as folded call stacks with its start and end
(tables `apm_profile_slices`, `apm_profile_sessions`, `apm_profile_targets`; Alembic `0018_v962`,
additive). Function, class and file names are stored — no arguments, no variable values, no
request data. On-demand profiles are kept 90 days, always-on samples 14 days. (A per-client
retention setting comes with the SaaS work.)

The agent stores nothing. The server sends each agent its always-on list with every pull; if the
server stops asking for 10 minutes, the agent stops profiling by itself.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.6.2.zip --yes
   ```

   Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.6.2.zip`
   as in `WINDOWS.md`.

2. **Update the agents** on the application servers to 9.6.2: Administration → Agent updates
   (Linux build included; Windows: build `guardlynx-agent-9.6.2-windows.zip` as in `WINDOWS.md`).
   An older agent is listed with its version; choosing it shows that it must be updated first.

3. **Install the profiler where the page asks for it** (py-spy for Python, phpspy for PHP, the JDK
   tools for a JRE-only Java). Node.js and .NET need nothing.

4. APM → Code profiling → choose the agent → **Profile now**.

## New in the API

`GET /apm/profiling/agents`, `GET /apm/profiling/targets?agent=`, `GET /apm/profiling/applications`,
`GET|PUT /apm/profiling/always`, `DELETE /apm/profiling/always/{id}`, `POST|GET /apm/profiling/sessions`,
`GET|DELETE /apm/profiling/sessions/{id}`, `POST /apm/profiling/sessions/{id}/cancel`,
`GET /apm/profiling/flame`. Agent commands: `apm_profile_targets`, `apm_profile_start`,
`apm_profile_status`, `apm_profile_cancel`, `apm_profile_pull`. See `API-REFERENCE.md`.

## What was tested, and what was not

**Run for real**, on Linux, through the real agent code and the real API: a small busy program in
each language — Java 21 (JFR, and the thread-dump fallback), Python 3.13 (py-spy 0.4), Node.js 22
(inspector opened and closed again), PHP 8.3 CLI (phpspy), .NET 8 (EventPipe) — profiled on demand
and always-on; each flame graph showed the program's own hot function on top. The parsers are
tested against output captured from those tools.

**Not run here — please treat as untested until you try them on a test machine:**

* Everything on **Windows** agents (the code is written for it — named pipe for .NET,
  `process._debugProcess` for Node, `jcmd.exe`, `py-spy.exe`; PHP profiling is Linux-only because
  phpspy is).
* Real application servers: Tomcat / WildFly / WebLogic JVMs, gunicorn / uWSGI worker pools,
  **php-fpm pools** (only a PHP CLI script was profiled), Node clusters, ASP.NET Core under load.
* Applications **in containers** profiled by the agent on the host: py-spy and phpspy usually work
  (they read the process from outside); `jcmd` and the .NET socket need the container's `/tmp` and
  the same user id, and will often fail — the error says so.
* Older runtimes: Java 8 / 11, .NET Core 3.1 – 7 and .NET 9, PHP 7, Node 16 – 20, Python 3.8 – 3.12.
* The overhead on a loaded production system (see above).
