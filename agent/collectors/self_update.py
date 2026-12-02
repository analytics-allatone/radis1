"""Agent self-update (v9.1): the `agent_update` / `agent_update_status` commands.

The console sends `agent_update` with {url, token, sha256, version, size, job_id,
allow_downgrade}. The agent

  1. refuses when it is not an installed binary (running from source), when an
     update is already in progress, when the target is older than itself (unless
     allow_downgrade), when `.env` is missing next to the binary, or when the free
     disk space is below 3× the download size;
  2. downloads the release to <bindir>/update/<version>/<file> (streamed, 3 tries,
     one-time token in the X-Update-Token header), checks size and sha256 and
     deletes the file on a mismatch;
  3. writes a DETACHED helper (apply.sh on Linux, apply.ps1 on Windows) that
     survives the agent's exit: it waits for the agent to stop, keeps the old
     binary as <binary>.bak, moves the new one in place, restarts the service,
     waits up to 90 s for the health marker <bindir>/update/ok-<version> that the
     NEW agent writes once it is connected to MQTT (main.py -> after_start()), and
     rolls back to the .bak when the marker never appears (failed-<version> holds
     the reason, apply.log the full story);
  4. answers "installing - restarting" and (Linux) stops itself; on Windows the
     helper stops the NSSM service.

Every step is also sent as an `agent_update_progress` event (category) so the
console shows live progress per agent, and `agent_update_status` returns the
last result plus the helper log. The status ping (`active_test`) is answered
here too, with the agent's version and the last update marker, so the server
learns the installed version without a new round trip.
"""
from __future__ import annotations

import hashlib
import os
import shlex
import shutil
from typing import Optional
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from utils.commands import register
from utils.command_registry import get_status

try:
    from version import AGENT_VERSION
except Exception:  # noqa: BLE001 — tests import the module outside the agent tree
    AGENT_VERSION = "0.0.0"

SERVICE_NAME = "sentinel-agent"
DOWNLOAD_TRIES = 3
HEALTH_WAIT_SECONDS = 90
STOP_WAIT_SECONDS = 30
LOCK_RETRIES = 10                 # Windows: a still-locked exe is retried this many times …
LOCK_RETRY_SECONDS = 2            # … every 2 s
MIN_FREE_FACTOR = 3
LOG_TAIL_BYTES = 4096

STATE = {
    "in_progress": False,
    "last": None,                 # the last command's result (dict)
    "agent": None,                # SentinelAgent, attached by main.py — gives us the event dispatcher
    "log": [],                    # [{t, step, detail}] of the current / last run
}
_lock = threading.Lock()


# ── where things are ────────────────────────────────────────────────────────
def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def bindir() -> str:
    """The install folder: the binary's folder when frozen, else the source tree."""
    try:
        from config.unique_info import app_dir
        return app_dir()
    except Exception:  # noqa: BLE001
        return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def binary_path() -> str:
    return sys.executable if is_frozen() else os.path.abspath(sys.argv[0] or "")


def update_dir(base: str | None = None) -> str:
    return os.path.join(base or bindir(), "update")


def version_tuple(v) -> tuple:
    out = []
    for part in str(v or "").strip().split("."):
        digits = ""
        for ch in part:                       # leading digits only: "2-rc1" → 2
            if not ch.isdigit():
                break
            digits += ch
        out.append(int(digits) if digits else 0)
    while len(out) < 3:
        out.append(0)
    return tuple(out)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── progress ────────────────────────────────────────────────────────────────
def _emit(job_id, step: str, detail: str = "", **extra) -> None:
    """Record a step and send it as an agent_update_progress event when the
    dispatcher is attached (main.py). Never raises."""
    entry = {"t": _now(), "step": step, "detail": detail}
    STATE["log"].append(entry)
    try:
        print(f"[update] {step}: {detail}" if detail else f"[update] {step}")
    except Exception:  # noqa: BLE001  (stdout redirected to a cp1252 log file could not encode the text)
        pass
    agent = STATE.get("agent")
    if agent is None:
        return
    try:
        dispatcher = getattr(agent, "_dispatcher", None)
        if dispatcher is None:
            return
        event = {"category": "agent_update_progress", "action": step, "job_id": job_id, "step": step,
                 "detail": detail, "agent_version": AGENT_VERSION, "timestamp": entry["t"], **extra}
        dispatcher.push(event, getattr(agent, "machine_info", {}) or {})
    except Exception as e:  # noqa: BLE001
        print(f"[update] progress event not sent: {e}")


def attach(agent) -> None:
    """main.py: give this module the running agent (its dispatcher sends the progress events)."""
    STATE["agent"] = agent


# ── markers / logs ──────────────────────────────────────────────────────────
def _read(path: str, tail: int | None = None) -> str | None:
    try:
        with open(path, "rb") as fh:
            if tail:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - tail))
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return None


def markers(base: str | None = None) -> dict:
    """What the helper left behind: the newest ok-/failed- marker, its reason and the log tail."""
    upd = update_dir(base)
    out = {"ok": None, "failed": None, "reason": None, "log": None}
    try:
        names = os.listdir(upd)
    except OSError:
        return out
    newest = {"ok": (0, None), "failed": (0, None)}
    for n in names:
        for kind in ("ok", "failed"):
            if n.startswith(f"{kind}-"):
                try:
                    m = os.path.getmtime(os.path.join(upd, n))
                except OSError:
                    continue
                if m >= newest[kind][0]:
                    newest[kind] = (m, n[len(kind) + 1:])
    out["ok"] = newest["ok"][1]
    out["failed"] = newest["failed"][1]
    if out["failed"]:
        # the reason the helper wrote (the agent that came back after the rollback rewrites its own
        # ok-<old version> marker at every start, so the markers' order says nothing)
        out["reason"] = (_read(os.path.join(upd, f"failed-{out['failed']}")) or "").strip() or "rolled back"
    out["log"] = _read(os.path.join(upd, "apply.log"), tail=LOG_TAIL_BYTES)
    return out


def write_health_marker(version: str = AGENT_VERSION, base: str | None = None) -> str | None:
    """The NEW agent calls this once it is connected: tells the helper the update worked."""
    upd = update_dir(base)
    if not os.path.isdir(upd):
        return None
    path = os.path.join(upd, f"ok-{version}")
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(f"{_now()} {SERVICE_NAME} {version} connected\n")
        # a stale failure marker for this very version would confuse the next status
        try:
            os.remove(os.path.join(upd, f"failed-{version}"))
        except OSError:
            pass
        for n in os.listdir(upd):                 # the per-version download folders are empty once installed
            d = os.path.join(upd, n)
            if os.path.isdir(d):
                try:
                    os.rmdir(d)
                except OSError:
                    pass
        return path
    except OSError as e:
        print(f"[update] cannot write health marker {path}: {e}")
        return None


def after_start(agent, timeout: float = 180.0) -> threading.Thread:
    """main.py: attach the agent and, in the background, write the health marker as
    soon as the MQTT connection is up (that is what 'the update worked' means)."""
    attach(agent)

    def _wait():
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                mq = getattr(getattr(agent, "_dispatcher", None), "_mqtt", None)
                if mq is not None and mq.is_connected():
                    write_health_marker()
                    return
            except Exception:  # noqa: BLE001
                pass
            if not getattr(agent, "_running", True):
                return
            time.sleep(1.0)

    t = threading.Thread(target=_wait, name="update-health-marker", daemon=True)
    t.start()
    return t


# ── download ────────────────────────────────────────────────────────────────
def download(url: str, token: str, dest: str, size: int | None, sha256: str, job_id=None,
             tries: int = DOWNLOAD_TRIES, opener=None) -> dict:
    """Stream `url` to `dest` (3 tries), then verify size and sha256. On a mismatch
    the file is deleted and {"success": False, "error": ...} returned."""
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    opener = opener or urllib.request.urlopen
    last_err = None
    for attempt in range(1, tries + 1):
        h = hashlib.sha256()
        got = 0
        try:
            req = urllib.request.Request(url, headers={"X-Update-Token": token or "", "User-Agent": f"guardlynx-agent/{AGENT_VERSION}"})
            with opener(req, timeout=60) as resp, open(dest, "wb") as out:
                while True:
                    chunk = resp.read(1024 * 256)
                    if not chunk:
                        break
                    out.write(chunk)
                    h.update(chunk)
                    got += len(chunk)
            break
        except (urllib.error.URLError, OSError, ValueError) as e:
            last_err = e
            _emit(job_id, "downloading", f"attempt {attempt} failed: {e}")
            try:
                os.remove(dest)
            except OSError:
                pass
            time.sleep(min(2 * attempt, 6))
    else:
        return {"success": False, "error": f"download failed after {tries} attempts: {last_err}"}
    if size is not None and int(size) > 0 and got != int(size):
        _remove(dest)
        return {"success": False, "error": f"size mismatch: got {got} bytes, expected {size}"}
    digest = h.hexdigest()
    if (sha256 or "").lower() != digest:
        _remove(dest)
        return {"success": False, "error": f"sha256 mismatch: got {digest[:16]}..., expected {(sha256 or '')[:16]}... - file deleted"}
    return {"success": True, "bytes": got, "sha256": digest}


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


# ── helper scripts ──────────────────────────────────────────────────────────
def linux_helper(*, pid: int, binary: str, new_file: str, version: str, upd: str,
                 argv: list[str] | None = None, cwd: str | None = None,
                 service: str = SERVICE_NAME, stop_wait: int = STOP_WAIT_SECONDS,
                 health_wait: int = HEALTH_WAIT_SECONDS) -> str:
    """The bash helper. Every value is shell-quoted; `systemctl`/`stat`/`mv` come
    from PATH so tests can fake them."""
    q = shlex.quote
    term_after = min(int(SELF_STOP_DELAY) + 5, max(1, stop_wait - 1))
    restart_cmd = " ".join(q(a) for a in (argv or [binary]))
    return f"""#!/bin/bash
# RADIS-Agent update helper — generated by the agent, runs detached from it.
PID={q(str(pid))}
BIN={q(binary)}
NEW={q(new_file)}
BAK={q(binary + ".bak")}
VER={q(version)}
UPD={q(upd)}
SERVICE={q(service)}
CWD={q(cwd or os.path.dirname(binary))}
LOG="$UPD/apply.log"
MARK="$UPD/ok-$VER"
FAIL="$UPD/failed-$VER"
exec >>"$LOG" 2>&1
log() {{ echo "$(date '+%Y-%m-%d %H:%M:%S') $*"; }}
fail() {{ log "FAILED: $*"; printf '%s\\n' "$*" > "$FAIL"; }}
rm -f "$MARK" "$FAIL"
log "=== update to $VER: $NEW -> $BIN (agent pid $PID)"

use_systemd=0
if command -v systemctl >/dev/null 2>&1 && systemctl cat "$SERVICE" >/dev/null 2>&1; then use_systemd=1; fi
log "systemd unit $SERVICE: $([ $use_systemd = 1 ] && echo yes || echo no)"

start_agent() {{
  if [ $use_systemd = 1 ]; then
    systemctl restart "$SERVICE" || return 1
  else
    cd "$CWD" || true
    nohup {restart_cmd} >/dev/null 2>&1 &
  fi
}}

# 1. wait for the running agent to exit (it stops itself after answering); SIGTERM after {term_after}s, SIGKILL after {stop_wait}s
n=0
while kill -0 "$PID" 2>/dev/null; do
  n=$((n+1))
  if [ $n -eq {term_after} ]; then log "agent pid $PID still running after {term_after}s - SIGTERM"; kill -TERM "$PID" 2>/dev/null || true; fi
  if [ $n -ge {stop_wait} ]; then log "agent pid $PID still running after {stop_wait}s - SIGKILL"; kill -9 "$PID" 2>/dev/null || true; sleep 1; break; fi
  sleep 1
done
log "agent process stopped"

# 2. keep the old binary (same owner and mode), move the new one in
if [ ! -f "$NEW" ]; then fail "downloaded file missing: $NEW"; exit 1; fi
if [ -f "$BIN" ]; then
  cp -p "$BIN" "$BAK" || {{ fail "could not keep a backup of $BIN"; exit 1; }}
  OWNER=$(stat -c %u:%g "$BIN" 2>/dev/null || echo "")
else
  OWNER=""
fi
mv -f "$NEW" "$BIN" || {{ fail "could not move the new binary into place"; start_agent; exit 1; }}
[ -n "$OWNER" ] && chown "$OWNER" "$BIN" 2>/dev/null || true
chmod 755 "$BIN"
log "installed $BIN"

# 3. start the new agent and wait for its health marker
if ! start_agent; then fail "could not start the agent after installing $VER"; cp -p "$BAK" "$BIN"; start_agent; exit 1; fi
log "agent (re)started - waiting up to {health_wait}s for $MARK"
n=0
while [ ! -f "$MARK" ]; do
  n=$((n+1))
  if [ $n -ge {health_wait} ]; then
    log "no health marker after {health_wait}s - rolling back to the previous binary"
    cp -p "$BAK" "$BIN" || log "restore failed"
    chmod 755 "$BIN"
    fail "new agent $VER did not connect within {health_wait}s - rolled back to the previous version"
    start_agent || log "restart after rollback failed"
    exit 1
  fi
  sleep 1
done
log "health marker found - update to $VER complete (previous binary kept as $BAK)"
exit 0
"""


def _ps_quote(s) -> str:
    """A PowerShell single-quoted literal (the only escape is the doubled quote)."""
    return "'" + str(s).replace("'", "''") + "'"


def windows_helper(*, pid: int, binary: str, new_file: str, version: str, upd: str,
                   service: str = SERVICE_NAME, stop_wait: int = STOP_WAIT_SECONDS,
                   health_wait: int = HEALTH_WAIT_SECONDS, lock_retries: int = LOCK_RETRIES,
                   lock_retry_seconds: int = LOCK_RETRY_SECONDS) -> str:
    """The PowerShell helper: Stop-Service (NSSM), rename the exe (retried while it is
    locked), move the new one in, Start-Service, wait for the marker, roll back."""
    p = _ps_quote
    return f"""# RADIS-Agent update helper - generated by the agent, runs detached from the service.
$ErrorActionPreference = 'Continue'
$AgentPid = {pid}
$Bin = {p(binary)}
$New = {p(new_file)}
$Bak = {p(binary + ".bak")}
$Ver = {p(version)}
$Upd = {p(upd)}
$Service = {p(service)}
$Log = Join-Path $Upd 'apply.log'
$Task = {p(task_name("Update", version))}
$Mark = Join-Path $Upd ('ok-' + $Ver)
$Fail = Join-Path $Upd ('failed-' + $Ver)
function Log($m) {{ Add-Content -Path $Log -Value ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $m) }}
function Fail($m) {{ Log ('FAILED: ' + $m); Set-Content -Path $Fail -Value $m }}
function Done($code) {{ & schtasks.exe /Delete /TN $Task /F 2>$null | Out-Null; exit $code }}
function Start-Agent {{
  $svc = Get-Service -Name $Service -ErrorAction SilentlyContinue
  if ($svc) {{ Start-Service -Name $Service -ErrorAction SilentlyContinue; return $true }}
  Start-Process -FilePath $Bin -WorkingDirectory (Split-Path $Bin -Parent) -WindowStyle Hidden | Out-Null
  return $true
}}
Remove-Item -Path $Mark, $Fail -Force -ErrorAction SilentlyContinue
Set-Content -Path (Join-Path $Upd ('started-' + $Ver)) -Value $PID
Log ('=== update to ' + $Ver + ': ' + $New + ' -> ' + $Bin + ' (agent pid ' + $AgentPid + ', helper pid ' + $PID + ', parent ' + (Get-CimInstance Win32_Process -Filter ("ProcessId=" + $PID)).ParentProcessId + ')')

# 1. stop the service (NSSM kills the agent's process tree; we are detached from it) - after a few seconds,
#    so the agent's reply to the console leaves first
Start-Sleep -Seconds {int(SELF_STOP_DELAY)}
$svc = Get-Service -Name $Service -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') {{
  Stop-Service -Name $Service -Force -ErrorAction SilentlyContinue
  try {{ $svc.WaitForStatus('Stopped', (New-TimeSpan -Seconds {stop_wait})) }} catch {{ Log 'service did not stop in time' }}
}}
$n = 0
while ((Get-Process -Id $AgentPid -ErrorAction SilentlyContinue) -and $n -lt {stop_wait}) {{ Start-Sleep -Seconds 1; $n++ }}
if (Get-Process -Id $AgentPid -ErrorAction SilentlyContinue) {{ Log 'agent still running - killing'; Stop-Process -Id $AgentPid -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1 }}
Log 'agent process stopped'

# 2. keep the old exe as .bak (retry while the file is still locked), move the new one in
if (-not (Test-Path $New)) {{ Fail ('downloaded file missing: ' + $New); Done 1 }}
$moved = $false
for ($i = 1; $i -le {lock_retries}; $i++) {{
  try {{
    if (Test-Path $Bin) {{ Copy-Item -Path $Bin -Destination $Bak -Force -ErrorAction Stop }}
    Move-Item -Path $New -Destination $Bin -Force -ErrorAction Stop
    $moved = $true; break
  }} catch {{ Log ('exe still locked (' + $i + '/{lock_retries}): ' + $_.Exception.Message); Start-Sleep -Seconds {lock_retry_seconds} }}
}}
if (-not $moved) {{ Fail ('could not replace ' + $Bin + ' - file locked'); Start-Agent | Out-Null; Done 1 }}
Log ('installed ' + $Bin)

# 3. start the new agent and wait for its health marker
Start-Agent | Out-Null
Log ('agent started - waiting up to {health_wait}s for ' + $Mark)
$n = 0
while (-not (Test-Path $Mark) -and $n -lt {health_wait}) {{ Start-Sleep -Seconds 1; $n++ }}
if (-not (Test-Path $Mark)) {{
  Log 'no health marker - rolling back to the previous exe'
  Stop-Service -Name $Service -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 3
  for ($i = 1; $i -le {lock_retries}; $i++) {{
    try {{ Copy-Item -Path $Bak -Destination $Bin -Force -ErrorAction Stop; break }} catch {{ Start-Sleep -Seconds {lock_retry_seconds} }}
  }}
  Fail ('new agent ' + $Ver + ' did not connect within {health_wait}s - rolled back to the previous version')
  Start-Agent | Out-Null
  Done 1
}}
Log ('health marker found - update to ' + $Ver + ' complete (previous exe kept as ' + $Bak + ')')
Done 0
"""


def clean_env(env: dict | None = None) -> dict:
    """The environment the helper (and the agent it restarts) must get: WITHOUT the variables the
    PyInstaller bootloader sets for its child (_PYI_*, _MEIPASS*, LD_LIBRARY_PATH -> the _MEIxxxx
    extraction dir). Inherited as they are, the NEW binary believes it is that child, looks for
    libpython in the old agent's (deleted) extraction dir and dies silently - found in the v9.1 e2e run."""
    env = dict(os.environ if env is None else env)
    for k in list(env):
        if k.startswith("_PYI_") or k.startswith("_MEIPASS"):
            env.pop(k, None)
    orig = env.pop("LD_LIBRARY_PATH_ORIG", None)
    if is_frozen():
        if orig:
            env["LD_LIBRARY_PATH"] = orig
        else:
            env.pop("LD_LIBRARY_PATH", None)
    return env


TASK_PREFIX = "GuardLynx-"


def task_name(kind: str, version: str = "") -> str:
    """Name of the one-off scheduled task that runs a helper outside the service (ASCII, no spaces)."""
    tail = "".join(c if c.isalnum() or c in ".-" else "-" for c in (version or ""))
    return f"{TASK_PREFIX}{kind}{('-' + tail) if tail else ''}"


def task_xml(script_path: str, description: str = "RADIS-Agent helper (one-off)") -> str:
    """Task Scheduler XML for a one-off helper: SYSTEM, highest privileges, no trigger (started with /Run), and -
    unlike `schtasks /Create /SC ONCE` - allowed to start and keep running on battery power. The schtasks defaults
    ("No Start On Batteries") left the 9.4.0 update helper "Queued" forever on a laptop running on battery."""
    from xml.sax.saxutils import escape
    args = f'-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{script_path}"'
    return ('<?xml version="1.0" encoding="UTF-16"?>\n'
            '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
            f'  <RegistrationInfo><Description>{escape(description)}</Description></RegistrationInfo>\n'
            '  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\n'
            '  <Settings>\n'
            '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n'
            '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n'
            '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n'
            '    <AllowHardTerminate>true</AllowHardTerminate>\n'
            '    <StartWhenAvailable>false</StartWhenAvailable>\n'
            '    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n'
            '    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\n'
            '    <AllowStartOnDemand>true</AllowStartOnDemand>\n'
            '    <Enabled>true</Enabled>\n'
            '    <Hidden>false</Hidden>\n'
            '    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n'
            '    <WakeToRun>false</WakeToRun>\n'
            '    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>\n'
            '    <Priority>5</Priority>\n'
            '  </Settings>\n'
            '  <Actions Context="Author"><Exec><Command>powershell.exe</Command>'
            f'<Arguments>{escape(args)}</Arguments></Exec></Actions>\n'
            '</Task>\n')


LAST_TASK_NOTE = {"text": ""}


def run_outside_service(script_path: str, name: str, runner=subprocess.run) -> bool:
    """Windows: run a .ps1 through a one-off scheduled task as SYSTEM, so the process is a child of the
    Task Scheduler and NOT of this agent. NSSM stops a service by killing the agent's whole process tree
    (AppKillProcessTree, on by default) - a helper started with Popen is in that tree and died while it was
    replacing the exe (9.2.1 -> 9.3.0: the old agent came back 22 s later). Returns True when started.
    v9.4.2: registered from XML (task_xml) so battery power does not keep it queued; plain `schtasks /SC ONCE`
    only when the XML is refused (LAST_TASK_NOTE says so)."""
    LAST_TASK_NOTE["text"] = ""
    xml_path = os.path.join(os.path.dirname(os.path.abspath(script_path)), name + ".xml")
    try:
        created = False
        try:
            with open(xml_path, "w", encoding="utf-16", newline="\r\n") as fh:
                fh.write(task_xml(script_path))
            c = runner(["schtasks.exe", "/Create", "/F", "/TN", name, "/XML", xml_path], capture_output=True, text=True, timeout=30)
            created = c.returncode == 0
            if not created:
                LAST_TASK_NOTE["text"] = ("task XML refused (" + ((c.stderr or c.stdout or "").strip()[:160]) +
                                          ") - registered with schtasks defaults (does not start on battery power)")
        except OSError as e:
            LAST_TASK_NOTE["text"] = f"could not write the task XML ({e}) - registered with schtasks defaults"
        finally:
            try:
                os.remove(xml_path)
            except OSError:
                pass
        if not created:
            tr = f'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{script_path}"'
            c = runner(["schtasks.exe", "/Create", "/F", "/TN", name, "/SC", "ONCE", "/ST", "00:00", "/RU", "SYSTEM",
                        "/RL", "HIGHEST", "/TR", tr], capture_output=True, text=True, timeout=30)
            if c.returncode != 0:
                return False
        r = runner(["schtasks.exe", "/Run", "/TN", name], capture_output=True, text=True, timeout=30)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def task_status(name: str, runner=subprocess.run) -> str:
    """Status / last result / power settings of a scheduled task, for the failure message (best effort)."""
    try:
        r = runner(["schtasks.exe", "/Query", "/TN", name, "/V", "/FO", "LIST"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as e:
        return f"query failed: {e}"
    keep = ("Status", "Last Run Time", "Last Result", "Power Management")
    lines = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip().split(":", 1)[0].strip() in keep]
    text = "; ".join(" ".join(ln.split()) for ln in lines) or (r.stdout or r.stderr or "").strip()[:200]
    return text.encode("ascii", "replace").decode("ascii")


def wait_for_file(path: str, timeout: float, sleep=time.sleep, clock=time.monotonic) -> bool:
    end = clock() + timeout
    while True:
        if os.path.exists(path):
            return True
        if clock() >= end:
            return False
        sleep(0.5)


HELPER_START_SECONDS = 45         # Windows: the scheduled helper must write its started- marker within this time


def run_outside_service_linux(argv: list, kind: str, runner=subprocess.run,
                              has_systemd=None) -> bool:
    """Linux with systemd: run argv as its own transient unit (`systemd-run --unit guardlynx-<kind>-<ts>
    --collect`), so it is NOT in the agent service's cgroup. `systemctl stop sentinel-agent` kills every
    process of that cgroup - setsid does not leave it - so the uninstaller died at its own
    `systemctl stop` (the agent stayed installed and enabled) and the update helper died at
    `systemctl restart` (no health check / rollback). Returns True when started that way."""
    import time as _t
    if has_systemd is None:
        has_systemd = os.path.isdir("/run/systemd/system") and bool(shutil.which("systemd-run"))
    if not has_systemd:
        return False
    unit = f"guardlynx-{kind}-{int(_t.time())}"
    try:
        r = runner(["systemd-run", "--unit", unit, "--collect", "--quiet", "--property=KillMode=process"] + list(argv),
                   capture_output=True, text=True, timeout=30)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def launch_helper(script_path: str, name: str | None = None) -> int:
    """Start the helper outside the agent's process tree (Windows: scheduled task, see run_outside_service;
    Linux: setsid) with a clean environment (see clean_env). Returns its pid (0 when started by the Task
    Scheduler, which does not tell us the pid)."""
    env = clean_env()
    if sys.platform == "win32" and name and run_outside_service(script_path, name):
        return 0
    if sys.platform == "win32":
        flags = 0
        for name in ("DETACHED_PROCESS", "CREATE_NEW_PROCESS_GROUP", "CREATE_BREAKAWAY_FROM_JOB"):
            flags |= getattr(subprocess, name, 0)
        cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script_path]
        try:
            p = subprocess.Popen(cmd, creationflags=flags, close_fds=True, env=env,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            # the job may forbid breakaway: try without it (NSSM does not use job objects by default)
            flags &= ~getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0)
            p = subprocess.Popen(cmd, creationflags=flags, close_fds=True, env=env,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return p.pid
    if run_outside_service_linux(["/bin/bash", script_path], "update"):
        return 0
    setsid = shutil.which("setsid")
    cmd = ([setsid] if setsid else []) + ["bash", script_path]
    p = subprocess.Popen(cmd, start_new_session=True, close_fds=True, env=env,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return p.pid


SELF_STOP_DELAY = 5.0             # seconds between the command reply and the agent stopping itself


def _stop_self_later(delay: float = SELF_STOP_DELAY) -> None:
    """Linux: let the reply go out (QoS 1, plus the queued progress events), then stop like on
    SIGTERM (main.py's handler runs agent.stop()). The helper sends SIGTERM itself after
    SELF_STOP_DELAY + 5 s and SIGKILL after 30 s, so a wedged agent cannot block the update."""
    def _go():
        time.sleep(delay)
        try:
            import signal
            os.kill(os.getpid(), signal.SIGTERM)
        except Exception:  # noqa: BLE001
            os._exit(0)
    threading.Thread(target=_go, name="update-self-stop", daemon=True).start()


# ── the commands ────────────────────────────────────────────────────────────
def check_preconditions(args: dict, *, base: str | None = None, frozen: bool | None = None,
                        current: str = AGENT_VERSION) -> str | None:
    """The refusal reason, or None when the update may proceed."""
    frozen = is_frozen() if frozen is None else frozen
    if not frozen:
        return "not an installed binary - update from the package"
    base = base or bindir()
    version = str(args.get("version") or "").strip()
    if not version or not args.get("url") or not args.get("sha256"):
        return "url, sha256 and version are required"
    if STATE["in_progress"]:
        return "another update is in progress"
    if version_tuple(version) < version_tuple(current) and not args.get("allow_downgrade"):
        return f"refusing downgrade from {current} to {version} (allow_downgrade not set)"
    if version_tuple(version) == version_tuple(current) and not args.get("force"):
        return f"already on {current}"
    if not os.path.isfile(os.path.join(base, ".env")):
        return f".env is missing next to the binary ({base}) - the new agent could not start; fix the install first"
    size = int(args.get("size") or 0)
    try:
        free = shutil.disk_usage(base).free
    except OSError as e:
        return f"cannot check free disk space in {base}: {e}"
    if size and free < MIN_FREE_FACTOR * size:
        return f"not enough free disk space in {base}: {free // (1024 * 1024)} MB free, need {MIN_FREE_FACTOR * size // (1024 * 1024)} MB (3x the download)"
    return None


def agent_update(args: dict) -> dict:
    """Console -> agent: download, verify and hand over to the detached helper."""
    args = args or {}
    job_id = args.get("job_id")
    with _lock:
        reason = check_preconditions(args)
        if reason:
            res = {"success": False, "error": reason, "refused": True, "agent_version": AGENT_VERSION}
            STATE["last"] = {**res, "at": _now(), "version": args.get("version")}
            _emit(job_id, "refused", reason)
            return res
        STATE["in_progress"] = True
        STATE["log"] = []
    version = str(args["version"]).strip()
    base = bindir()
    upd = update_dir(base)
    binary = binary_path()
    try:
        _emit(job_id, "downloading", f"{args['url']} -> {upd}", version=version)
        dest_dir = os.path.join(upd, version)
        os.makedirs(dest_dir, exist_ok=True)
        new_file = os.path.join(dest_dir, os.path.basename(binary) + ".new")
        dl = download(args["url"], args.get("token") or "", new_file, args.get("size"), args["sha256"], job_id=job_id)
        if not dl["success"]:
            _emit(job_id, "failed", dl["error"])
            res = {"success": False, "error": dl["error"], "step": "downloading", "agent_version": AGENT_VERSION}
            STATE["last"] = {**res, "at": _now(), "version": version}
            return res
        _emit(job_id, "verified", f"{dl['bytes']} bytes, sha256 ok")
        if sys.platform == "win32":
            script = os.path.join(upd, "apply.ps1")
            text = windows_helper(pid=os.getpid(), binary=binary, new_file=new_file, version=version, upd=upd)
        else:
            script = os.path.join(upd, "apply.sh")
            text = linux_helper(pid=os.getpid(), binary=binary, new_file=new_file, version=version, upd=upd,
                                argv=list(sys.argv) if is_frozen() else None, cwd=os.getcwd())
        with open(script, "w", encoding="utf-8", newline="\r\n" if sys.platform == "win32" else "\n") as fh:
            fh.write(text)
        if sys.platform != "win32":
            os.chmod(script, 0o700)
        for stale in ("ok-" + version, "failed-" + version, "started-" + version):
            _remove(os.path.join(upd, stale))
        tname = task_name("Update", version)
        helper_pid = launch_helper(script, tname)
        if sys.platform == "win32" and helper_pid == 0:
            # v9.4.2: the Task Scheduler said "started" - make sure the helper really runs (9.4.0 on a laptop on
            # battery: the task stayed "Queued", the agent reported success and nothing happened)
            if not wait_for_file(os.path.join(upd, "started-" + version), HELPER_START_SECONDS):
                status = task_status(tname)
                try:
                    subprocess.run(["schtasks.exe", "/Delete", "/TN", tname, "/F"], capture_output=True, text=True, timeout=20)
                except (OSError, subprocess.SubprocessError):
                    pass
                why = (f"the update helper (scheduled task {tname}) did not start within {HELPER_START_SECONDS} s - "
                       f"Task Scheduler: {status or 'no status'}" + (f"; {LAST_TASK_NOTE['text']}" if LAST_TASK_NOTE["text"] else "")
                       + ". The task was removed; nothing was changed - the agent keeps running this version")
                _emit(job_id, "failed", why)
                res = {"success": False, "error": why, "step": "installing", "agent_version": AGENT_VERSION}
                STATE["last"] = {**res, "at": _now(), "version": version}
                return res
        _emit(job_id, "installing", f"helper {os.path.basename(script)} started - the agent restarts now"
              + (f" ({LAST_TASK_NOTE['text']})" if sys.platform == "win32" and LAST_TASK_NOTE["text"] else ""))
        res = {"success": True, "message": "installing - restarting", "step": "installing", "helper_pid": helper_pid,
               "version": version, "agent_version": AGENT_VERSION, "log": list(STATE["log"])}
        STATE["last"] = {**res, "at": _now()}
        if sys.platform != "win32":
            _stop_self_later()
        return res
    except Exception as e:  # noqa: BLE001
        _emit(job_id, "failed", f"{e}")
        res = {"success": False, "error": f"update failed: {e}", "agent_version": AGENT_VERSION}
        STATE["last"] = {**res, "at": _now(), "version": version}
        return res
    finally:
        STATE["in_progress"] = False


def agent_update_status(args: dict | None = None) -> dict:
    """The last update result (this process) plus what the helper left on disk."""
    m = markers()
    return {"success": True, "agent_version": AGENT_VERSION, "frozen": is_frozen(), "binary": binary_path(),
            "in_progress": STATE["in_progress"], "last": STATE["last"], "log": list(STATE["log"]),
            "marker_ok": m["ok"], "marker_failed": m["failed"], "reason": m["reason"], "apply_log": m["log"]}


def active_test(args: dict | None = None) -> dict:
    """The status ping, now with the agent's version and the last update outcome
    (apply.log tail) so the server can verify an upgrade and show why a rollback happened."""
    m = markers()
    out = {"success": True, "status": get_status(), "agent_version": AGENT_VERSION, "frozen": is_frozen()}
    try:                                   # v9.26.0: how this agent is connected right now (tls | plain)
        from config import transport as _transport
        out.update(_transport.current())
    except Exception:  # noqa: BLE001
        pass
    if m["ok"] or m["failed"]:
        out["update"] = {"ok": m["ok"], "failed": m["failed"], "reason": m["reason"], "log": m["log"]}
    return out



# ---------------------------------------------------------------------------
# agent_uninstall (v9.2.1): the console removed this agent — run the uninstaller the installer
# saved next to the agent (setup.sh -> /etc/sentinel-agent/uninstall.sh, windows_install.ps1 ->
# C:\sentinel-agent\uninstall.ps1; both since 9.1.1), detached like the update helper, so the
# service, firewall rules and files go away after the reply has been sent.
# ---------------------------------------------------------------------------

def uninstaller_path() -> Optional[str]:
    """The saved uninstaller, or None when the installer was older than 9.1.1 (UNINSTALL.md then)."""
    if sys.platform == "win32":
        cands = [os.path.join(os.path.dirname(binary_path()), "uninstall.ps1"), r"C:\sentinel-agent\uninstall.ps1"]
    else:
        cands = ["/etc/sentinel-agent/uninstall.sh", os.path.join(os.path.dirname(binary_path()), "uninstall.sh")]
    for c in cands:
        if os.path.isfile(c):
            return c
    return None


def agent_uninstall(args: dict) -> dict:
    """Console -> agent: uninstall this agent from the machine. args: keep_config (bool).
    Replies first, then starts the saved uninstaller detached (it stops the service, which kills us).
    Never deletes anything itself."""
    path = uninstaller_path()
    script = (args or {}).get("script")
    if script:
        # v9.3: the server sends the script text with the command (over the same authenticated MQTT channel as
        # every command). v9.3.5: it is used even when an uninstaller was saved at install time - the server's
        # copy is the current one (it leaves the service before stopping it); the saved one is the fallback.
        try:
            name = "uninstall.ps1" if sys.platform == "win32" else "uninstall.sh"
            path = os.path.join(update_dir(), name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="ascii", errors="replace", newline="\r\n" if sys.platform == "win32" else "\n") as fh:
                fh.write(str(script))
            if sys.platform != "win32":
                os.chmod(path, 0o700)
        except OSError as e:
            if not uninstaller_path():
                return {"success": False, "error": f"could not write the uninstaller: {e}", "agent_version": AGENT_VERSION}
            path = uninstaller_path()
    if not path:
        return {"success": False, "error": "no saved uninstaller on this machine (installed before 9.1.1): "
                                           "run the command from UNINSTALL.md on it", "agent_version": AGENT_VERSION}
    keep = bool((args or {}).get("keep_config"))
    try:
        env = clean_env()
        if sys.platform == "win32":
            # v9.3.4: through a scheduled task, outside the service's process tree (NSSM kills the tree on stop)
            tname = task_name("Uninstall")
            wrap = os.path.join(update_dir(), "uninstall-run.ps1")
            os.makedirs(os.path.dirname(wrap), exist_ok=True)
            with open(wrap, "w", encoding="ascii", errors="replace", newline="\r\n") as fh:
                fh.write(f"Start-Sleep -Seconds {int(SELF_STOP_DELAY) + 3}\n"
                         f"& schtasks.exe /Delete /TN '{tname}' /F 2>$null | Out-Null\n"
                         f"& '{path}'" + (" -KeepConfig" if keep else "") + "\n")
            if run_outside_service(wrap, tname):
                _emit("uninstall", "started", f"{path} (scheduled task {tname})")
                return {"success": True, "uninstaller": path, "pid": 0, "agent_version": AGENT_VERSION}
            flags = 0
            for name in ("DETACHED_PROCESS", "CREATE_NEW_PROCESS_GROUP", "CREATE_BREAKAWAY_FROM_JOB"):
                flags |= getattr(subprocess, name, 0)
            cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path] + (["-KeepConfig"] if keep else [])
            # give the reply SELF_STOP_DELAY seconds to leave before the service is stopped
            wrapper = f"Start-Sleep -Seconds {int(SELF_STOP_DELAY) + 3}; & {subprocess.list2cmdline(cmd)}"
            p = subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", wrapper],
                                 creationflags=flags, close_fds=True, env=env,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            sh = f"sleep {int(SELF_STOP_DELAY) + 3}; exec bash {shlex_quote(path)}" + (" --keep-config" if keep else "")
            if run_outside_service_linux(["/bin/bash", "-c", sh], "uninstall"):   # v9.3.5: outside the service cgroup
                _emit("uninstall", "started", f"{path} (systemd transient unit)")
                return {"success": True, "uninstaller": path, "pid": 0, "agent_version": AGENT_VERSION}
            setsid = shutil.which("setsid")
            p = subprocess.Popen(([setsid] if setsid else []) + ["bash", "-c", sh], start_new_session=True, close_fds=True, env=env,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _emit("uninstall", "started", f"{path} (pid {p.pid})")
        return {"success": True, "uninstaller": path, "pid": p.pid, "agent_version": AGENT_VERSION}
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"could not start {path}: {e}", "agent_version": AGENT_VERSION}


def shlex_quote(s: str) -> str:
    import shlex
    return shlex.quote(s)

register("agent_update", agent_update)
register("agent_uninstall", agent_uninstall)
register("agent_update_status", agent_update_status)
register("active_test", active_test)
