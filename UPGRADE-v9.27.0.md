# RADIS 9.27.0 — Disable a program permanently: find what restarts it and switch that off

A **server + console + agent** release. No table is added or changed. Gateways are unchanged. 9.27.0 contains
9.26.0.

## Why

"Block software" terminates a blocked program each time it starts. When something keeps starting it again —
a cron line, a systemd unit, a line in a shell start-up file, a shell loop — the program still runs for a
moment every time, and can reach the network in that moment. The block worked; what starts the program was
never touched.

## What is new

**Agent page → Activity → Processes → a program's group → "Disable permanently…"** (Linux agents).

1. **Scan — nothing is changed.** The agent reports:
   - the running instances and who started each one (the parent chain);
   - launchers: other processes that name the program on their command line (a shell loop, for example);
   - **every entry that would start it again**: user and system cron tables, systemd units (system and per
     user), shell start-up files of every account, `/etc/profile.d`, `rc.local`, init scripts, desktop
     autostart — each with file, line and text;
   - the addresses the program is connected to;
   - the other files in its folder, when it lies in a private folder.
2. **You tick what to switch off** and press **Disable permanently**. On the machine, in this order:
   1. the start entries are switched off: a cron or shell line is commented out with a marker
      (`# RADIS-DISABLED <id>:`), a systemd unit is stopped, disabled and its file renamed. Only the lines
      found are touched; a copy of every changed file is kept on the agent;
   2. the launching shells and the running instances are killed;
   3. the program file loses every permission and is made immutable (`chattr +i`): it cannot be started,
      replaced or made executable again. **It is not deleted** — it is evidence.
3. **Each step's real result is shown**, and what is left: instances still running, start entries still active.
4. **Undo** puts back the lines, the unit files (not started again) and the file's permissions.

Every apply and undo is in the agent's response history (kind `disable`) and in the audit log
(`response.software_disable.apply` / `.undo`).

### Which lines count

A line that names the program's **full path**. When the program lies in a **private folder** (inside a home
folder, `/tmp`, `/var/tmp` or `/dev/shm`), also a line that names that folder — so
`cd /home/applmgr/.ch7314 && ./kafkaui-agent` is found. `~/…` and `$HOME/…` count in that user's own files.
For a program in a shared folder such as `/usr/local/bin`, only its full path counts.

### What is refused

The RADIS agent itself, system-critical programs (`sshd`, `systemd`, shells …), a path that is not absolute.
A process that only names the program on its command line is killed only when it is a shell or a script
interpreter — never an editor or a tool someone is looking at the files with.

## Not covered

- **Windows agents**: the button is not offered; use Block software there.
- **`at` jobs**, a kernel module, `ld.so.preload`, or another program that downloads and starts it again are
  not found by the scan. If the program comes back after this, something of that kind starts it.
- **A per-user systemd unit** is renamed, but a user service manager that already loaded it is not told; the
  kill and the lock still stop the program.
- **`chattr +i`** needs a file system that supports it (ext4, xfs do). Where it does not work the step says so:
  the file has no permissions, but its owner could give them back.
- This removes a program's foothold. It does not tell you **how it got there**: check the account's password,
  its `authorized_keys`, and recent logins.

## Installing

```bash
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.27.0.zip --yes
```

Then update the agents to 9.27.0 (Administration → Agent updates). An older agent answers "update it to use
Disable permanently".

## API

- `POST /api/v1/response/software-disable/scan` — `{agent_name, path}`
- `POST /api/v1/response/software-disable/apply` — `{agent_name, path, items: [finding ids], kill, lock_file, reason}`
- `POST /api/v1/response/software-disable/undo` — `{agent_name, id}`

Admin or analyst with write access to Response actions.

## Tested

- **For real on the build machine** (Linux): a stand-in program in a hidden folder under `/tmp`, restarted by a
  shell loop and named in a cron table. Through the browser, against a real RADIS server, broker and the
  agent's real command code: the scan showed the instance, the loop and the cron line; Disable permanently
  commented the line out, killed the loop and the instance, and locked the file; afterwards nothing ran, a
  start attempt gave "Permission denied", the file was immutable. Undo through the API put the line and the
  permissions back. `sshd` was refused.
- Automated: 12 agent tests on a temporary tree (cron, shell start-up, systemd; undo; refusals), 8 server
  tests, 4 console tests.

**Not tested:** a systemd unit on a machine with systemd (the build machine has none: automated test with a
recorded `systemctl` only); a running cron daemon picking the change up; the built agent binary; your server.
