# RADIS 9.21.2 — Rolling back an apt package that only goes back together with another

An **agent** release. The fix is in the Linux agent; the server and console are unchanged apart from the
version number. No tables are added or changed. Gateways are unchanged. 9.21.2 contains 9.21.1.

**The fix reaches a machine only when its agent is updated to 9.21.2.** The machine in the report
(`agent-patch`) runs agent 9.16.0 and keeps the old behaviour until it is updated.

## What was reported

Job #11, "Roll back package libdw1 on agent-patch", failed one second after it started:

```
apt-get -y --allow-downgrades -o Dpkg::Options::=--force-confold install libdw1=0.186-1ubuntu0.1
E: Unable to correct problems, you have held broken packages.
```

## Why it failed

`libdw1` and `libelf1` are built from the same source package (elfutils), and each needs **exactly** the
other's version. Updating `libdw1` through the agent moved both forward. The rollback then asked apt to put
back `libdw1` **alone** — and apt refuses, because the older `libdw1` cannot live next to the newer `libelf1`.
The message "held broken packages" is apt's wording for that; nothing on the machine was held or broken, and
nothing was changed by the failed job.

This affected every apt package that is pinned to a sibling's exact version (library families such as
elfutils, systemd and libsystemd0, python3.x and its libpython). Packages that stand alone rolled back fine.
dnf / yum and Windows were not affected: `dnf history undo` already undoes the whole transaction.

## What 9.21.2 does

Before changing anything, the agent now asks apt for a **dry run** of the rollback.

- If apt accepts it, the rollback runs as before.
- If apt refuses because of a dependency, the agent works out which packages have to go back with it:
  packages of the **same source package that the same update moved forward**, and packages the old version
  needs at **one exact version**. They are rolled back **in one apt transaction**, and the job says so in its
  steps, for example:

  `libdw1 cannot go back alone; rolling back together: libelf1 0.186-1ubuntu0.2 -> 0.186-1ubuntu0.1 (libdw1 0.186-1ubuntu0.1 needs exactly libelf1 0.186-1ubuntu0.1)`

  The job result lists them under `also_rolled_back`.
- If a package that has to go back with it is **no longer in the repositories or the apt cache**, the job
  fails before anything is changed and names that package and version.
- If apt still refuses (another installed package needs the current version), the job fails before anything
  is changed and shows **which dependency** stands in the way, instead of only apt's last line.

Only packages that the dependency forces are added. An unrelated package updated the same day is left alone.

## Upgrade steps

```bash
# on the RADIS server, back up first
bash update.sh ~/Downloads/radis-v9.21.2.zip --yes       # the full package: it carries the new agent binary
```

Then update the agents: **Administration → Agent updates**, choose release 9.21.2 and the machines. The Linux agent
binary is in the full package (`src/binaries/linux_agent`) and is also delivered on its own as
`linux_agent`. The smaller `radis-server-update` package does **not** contain the agent binary, so on its own
it does not bring this fix to any machine.

After the agent on `agent-patch` reports 9.21.2, press **Retry** on the failed rollback (or start it again).

## What was tested, honestly

- **Against real apt** on Ubuntu 24.04: two real packages pinned to each other's exact version (the same
  relation as libdw1 / libelf1) were installed, updated together, and rolled back. The old command reproduced
  the reported error word for word; the 9.21.2 agent rolled both back in one transaction and the verification
  step confirmed the target version.
- **Agent tests** (`agent/tests/test_patch_jobs.py`, 39 tests, 4 new): the sibling goes back in the same
  transaction and only after the dry runs; a sibling missing from the repositories fails the job with nothing
  changed; a rollback apt still refuses names the dependency and changes nothing; the raw dpkg log never
  leaves the machine in the history answer.
- The Linux agent was rebuilt with the glibc 2.17 toolchain and reports 9.21.2.

### Not tested / known limits

- **Not run on the reported machine.** The real `libdw1` / `libelf1` packages on Ubuntu 22.04 were not
  available here; the relation was reproduced with test packages. Please retry job #11 after the agent update.
- The old version of every package involved must still be in a configured repository or in
  `/var/cache/apt/archives`. If Ubuntu has removed it, no tool can reinstall it; the job says so.
- A rollback that needs packages from a **different** source package to go back, with no exact-version pin
  between them, is not worked out automatically; the job then fails without changing anything and shows the
  dependency apt named.
- Pre-existing and unrelated: `agent/tests/test_software_block.py` has a process-timing test that fails
  intermittently on this build machine, with and without this change.
