"""
agent_install/commands.py — the commands shown on the Installation page, each labelled with where it runs (v9.3).

Every command is a card: {id, os, shell, label, command, what}. Labels name the shell and the rights:

    "Windows - PowerShell (Run as Administrator)"
    "Windows - Command Prompt (cmd.exe, as Administrator)"
    "Linux - bash as root (sudo)"

macOS has no agent; the page says so instead of offering a command.

All commands are ASCII-only (Windows PowerShell 5.1 reads a UTF-8 file without BOM as ANSI, and a
pasted non-ASCII dash or quote is a different character to the parser) and their quotes / braces balance;
`check()` asserts both and the tests run it on everything generated here (plus `bash -n` on the Linux ones).

cmd.exe variant — how the quoting works (checked by hand, and by tests that assert the inner command has
no `"` and no `%`):

    powershell -NoProfile -ExecutionPolicy Bypass -Command "<inner>"

  * cmd.exe sees one double-quoted argument, so `|`, `;`, `&`, `<`, `>` inside it are NOT cmd operators;
    `%` would still be expanded by cmd (even inside quotes) — the inner command never contains `%`;
    `^` and `!` are literal inside quotes (delayed expansion is off by default).
  * powershell.exe strips the outer double quotes (CommandLineToArgvW) and runs <inner> as one script
    block; <inner> uses only single-quoted PowerShell strings, so it never needs a `"`.
  * Values put inside '...' have every `'` doubled (PowerShell's escape); agent / group names and
    tokens are restricted to [A-Za-z0-9._-] anyway, so nothing needs escaping in practice.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from agent_install.addresses import kind_of, split_host

LABELS = {
    "powershell": "Windows - PowerShell (Run as Administrator)",
    "cmd": "Windows - Command Prompt (cmd.exe, as Administrator)",
    "bash": "Linux - bash as root (sudo)",
}
MAC_NOTE = "macOS - not supported yet (no RADIS-Agent for macOS)."
SAFE_VALUE = re.compile(r"^[A-Za-z0-9._-]*$")


# ── base URL for a chosen address ─────────────────────────────────────────────
def origin_of(request) -> str:
    """scheme://host[:port] the browser used (reverse-proxy headers honoured), no trailing slash."""
    proto = request.headers.get("x-forwarded-proto") if request is not None else None
    host = (request.headers.get("x-forwarded-host") or request.headers.get("host")) if request is not None else None
    if proto and host:
        return f"{proto}://{host}"
    return str(request.base_url).rstrip("/") if request is not None else "http://127.0.0.1:8000"


def base_url_for(server: Optional[str], *, public_base_url: Optional[str], browser_origin: str) -> str:
    """The URL agents download the installer / binary from and enroll at, for the chosen server address.

    * no address chosen        → PUBLIC_BASE_URL, else the browser's origin (pre-9.3 behaviour);
    * a full URL               → used as it is;
    * the PUBLIC_BASE_URL host → PUBLIC_BASE_URL itself;
    * any other host / IP      → the scheme and port of PUBLIC_BASE_URL (else of the browser's origin)
                                 with that host, e.g. browser http://1.2.3.4:8000 + 10.0.0.5 → http://10.0.0.5:8000.
    """
    ref = (public_base_url or browser_origin or "http://127.0.0.1:8000").rstrip("/")
    if not server:
        return ref
    s = server.strip().rstrip("/")
    if re.match(r"^https?://", s, re.I):
        return s
    host = split_host(s)
    if not host:
        raise ValueError(f"not a host name or IP address: {server!r}")
    parts = urlsplit(ref)
    if split_host(parts.netloc) == host:
        return ref
    hostpart = f"[{host}]" if ":" in host else host
    port = f":{parts.port}" if parts.port else ""
    # v9.17.0: a customer's RADIS in SaaS mode is reached under a path (http://host:8000/t/<company>) - keep it
    return f"{parts.scheme or 'http'}://{hostpart}{port}{parts.path.rstrip('/')}"


def url_warnings(base: str, server_host: Optional[str]) -> List[str]:
    """What may go wrong with the download URL (shown next to the commands)."""
    out = []
    if base.lower().startswith("https://") and server_host and kind_of(server_host) == "ip":
        out.append(f"{base} is HTTPS on an IP address: curl / Invoke-WebRequest reject the console's TLS certificate "
                   "unless it lists that IP. Prefer the DNS name on the certificate, or the plain http://...:8000 address "
                   "on a trusted network.")
    return out


# ── quoting helpers ───────────────────────────────────────────────────────────
def ps_quote(v: str) -> str:
    """PowerShell single-quoted literal."""
    return "'" + str(v).replace("'", "''") + "'"


def require_safe(name: str, v: Optional[str]) -> str:
    v = (v or "").strip()
    if not SAFE_VALUE.match(v):
        raise ValueError(f"{name} may contain letters, digits, '.', '-' and '_' only")
    return v


def cmd_wrap(ps: str) -> str:
    """cmd.exe one-liner that runs the PowerShell command `ps` (see the module docstring for the quoting)."""
    if '"' in ps or "%" in ps:
        raise ValueError("a PowerShell command meant for cmd.exe must not contain \" or %")
    return f'powershell -NoProfile -ExecutionPolicy Bypass -Command "{ps}"'


# ── checks (also run by the tests on every generated command) ────────────────
def is_ascii(s: str) -> bool:
    return all(ord(ch) < 128 for ch in s)


def balanced(s: str, shell: str) -> bool:
    """Quotes and (), {}, [] balance — outside of quoted strings, following the shell's quoting rules
    (PowerShell: '...' literal with '' escape, "..." with ` escape; bash: '...' literal, "..." with \\ escape;
    cmd: "..." toggles). A cheap stand-in for a parser (no pwsh in the build sandbox)."""
    stack: List[str] = []
    pairs = {")": "(", "}": "{", "]": "["}
    i, n = 0, len(s)
    quote = None
    while i < n:
        ch = s[i]
        if quote == "'":
            if ch == "'":
                if shell == "powershell" and i + 1 < n and s[i + 1] == "'":
                    i += 2
                    continue
                quote = None
        elif quote == '"':
            esc = "`" if shell == "powershell" else ("\\" if shell == "bash" else None)
            if esc and ch == esc:
                i += 2
                continue
            if ch == '"':
                quote = None
            elif ch in "({[" and shell != "cmd":
                stack.append(ch)          # $(...) / ${...} inside "..." still must balance
            elif ch in ")}]" and shell != "cmd":
                if not stack or stack.pop() != pairs[ch]:
                    return False
        else:
            if ch == "'" and shell != "cmd":
                quote = "'"
            elif ch == '"':
                quote = '"'
            elif shell == "bash" and ch == "\\":
                i += 2
                continue
            elif shell == "powershell" and ch == "`":
                i += 2
                continue
            elif ch in "({[":
                stack.append(ch)
            elif ch in ")}]":
                if not stack or stack.pop() != pairs[ch]:
                    return False
        i += 1
    return quote is None and not stack


def check(card: Dict[str, Any]) -> List[str]:
    """Problems with one command card ([] = fine)."""
    probs = []
    cmd = card["command"]
    if not is_ascii(cmd):
        probs.append("non-ASCII character")
    if not balanced(cmd, card["shell"]):
        probs.append("unbalanced quotes or brackets")
    if card["shell"] == "cmd":
        m = re.match(r'^powershell -NoProfile -ExecutionPolicy Bypass -Command "(.*)"$', cmd)
        if not m:
            probs.append("cmd variant is not powershell -Command \"...\"")
        elif '"' in m.group(1) or "%" in cmd:
            probs.append("cmd variant contains \" or % inside the command")
        elif not balanced(m.group(1), "powershell"):
            probs.append("inner PowerShell unbalanced")
    return probs


def _card(id_, os_, shell, command, what) -> Dict[str, Any]:
    card = {"id": id_, "os": os_, "shell": shell, "label": LABELS[shell], "command": command, "what": what}
    probs = check(card)
    if probs:                                    # a generator bug must never reach a customer's terminal
        raise RuntimeError(f"generated {id_} command failed its check: {', '.join(probs)}")
    return card


# ── install ──────────────────────────────────────────────────────────────────
def install_cards(base: str, agent_name: str, token: str, group: str = "") -> List[Dict[str, Any]]:
    """Install commands for every OS from ONE enrollment token (the token is bound to the agent name, not the OS)."""
    agent_name = require_safe("agent_name", agent_name)
    group = require_safe("group_name", group)
    token = require_safe("token", token)
    ps = (f"$env:SERVER_URL={ps_quote(base)}; $env:AGENT_NAME={ps_quote(agent_name)}; "
          f"$env:ENROLL_TOKEN={ps_quote(token)}; $env:GROUP_NAME={ps_quote(group)}; "
          f"irm {base}/api/v1/scripts/windows_install.ps1 | iex")
    sh = (f"curl -fsSL {base}/api/v1/scripts/setup.sh | sudo bash -s -- "
          f"--server-url {base} --agent-name {agent_name} --token {token}"
          + (f" --group-name {group}" if group else ""))
    what_win = (f"Downloads the installer from {base}, enrolls '{agent_name}' with the one-time token, installs the agent "
                "to C:\\sentinel-agent and starts the sentinel-agent service.")
    what_lin = (f"Downloads setup.sh from {base}, enrolls '{agent_name}' with the one-time token, installs "
                "/usr/local/bin/sentinel-agent and starts the sentinel-agent systemd service.")
    return [
        _card("install-windows-powershell", "windows", "powershell", ps, what_win),
        _card("install-windows-cmd", "windows", "cmd", cmd_wrap(ps), what_win + " Same as the PowerShell line, for a cmd.exe window."),
        _card("install-linux-bash", "linux", "bash", sh, what_lin),
    ]


def vpn_install_cards(base: str, agent_name: str, token: str, group: str, protocol: str) -> List[Dict[str, Any]]:
    """'Enroll through VPN' commands (same installers with --vpn / $env:VPN)."""
    agent_name = require_safe("agent_name", agent_name)
    group = require_safe("group_name", group)
    token = require_safe("token", token)
    protocol = require_safe("protocol", protocol)
    ps = (f"$env:SERVER_URL={ps_quote(base)}; $env:AGENT_NAME={ps_quote(agent_name)}; $env:ENROLL_TOKEN={ps_quote(token)}; "
          f"$env:GROUP_NAME={ps_quote(group)}; $env:VPN={ps_quote(protocol)}; irm {base}/api/v1/scripts/windows_install.ps1 | iex")
    sh = (f"curl -fsSL {base}/api/v1/scripts/setup.sh | sudo bash -s -- --server-url {base} --agent-name {agent_name} "
          f"--token {token} --vpn" + (f" --group-name {group}" if group else ""))
    return [
        _card("vpn-windows-powershell", "windows", "powershell", ps,
              f"Installs the {protocol} client and the agent's own profile, then the agent, which talks to RADIS through the tunnel."),
        _card("vpn-windows-cmd", "windows", "cmd", cmd_wrap(ps), "Same as the PowerShell line, for a cmd.exe window."),
        _card("vpn-linux-bash", "linux", "bash", sh,
              f"Installs {protocol} from the distro repository with the agent's profile, then the agent through the tunnel."),
    ]


# ── uninstall / manual upgrade ───────────────────────────────────────────────
def _uninstall_md() -> str:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(here, "scripts", "UNINSTALL.md"), encoding="utf-8") as fh:
        return fh.read()


def _block(md: str, lang: str) -> str:
    m = re.search(r"```" + lang + r"\n(.*?)\n```", md, re.S)
    if not m:
        raise RuntimeError(f"UNINSTALL.md has no ```{lang} block")
    return m.group(1).strip()


def uninstall_cards(base: str) -> List[Dict[str, Any]]:
    """The UNINSTALL.md one-liners (single source), with the chosen server as the fallback when the machine's
    .env has neither SERVER_URL nor SERVER_IP."""
    md = _uninstall_md()
    sh = _block(md, "bash")
    ps = _block(md, "powershell")
    b = base.replace("'", "")
    anchor_sh = "S=/tmp/gl-uninstall.sh;"
    if anchor_sh in sh:
        sh = sh.replace(anchor_sh, f'[ -z "$U" ] && U="{b}"; ' + anchor_sh, 1)
    anchor_ps = "$S=\"$env:TEMP\\gl-uninstall.ps1\";"
    if anchor_ps in ps:
        ps = ps.replace(anchor_ps, f"if(-not $U){{$U={ps_quote(b)}}}; " + anchor_ps, 1)
    return [
        _card("uninstall-windows-powershell", "windows", "powershell", ps,
              "Stops and removes the sentinel-agent service, its firewall rules and blocked-program redirects, and deletes "
              "C:\\sentinel-agent. Uses the newest uninstaller from the server, else the copy saved at install time; works offline."),
        _card("uninstall-linux-bash", "linux", "bash", sh,
              "Stops and removes the sentinel-agent service, its nftables / iptables rules and /usr/local/bin/sentinel-agent, "
              "/etc/sentinel-agent and the logs. Append --keep-config after the final \"$@\" to keep the enrollment."),
    ]


def upgrade_cards(base: str) -> List[Dict[str, Any]]:
    """Replace the agent binary by hand with the release marked current on the server (agents older than 9.1.1
    have no one-click upgrade). Keeps the machine's .env / enrollment; restarts the service."""
    b = ps_quote(base)
    ps = (f"$ErrorActionPreference='Stop'; $U={b}; $D='C:\\sentinel-agent'; "
          "$T=Join-Path $env:TEMP 'gl-agent-new.exe'; "
          "Invoke-WebRequest -Uri ($U+'/api/v1/binaries/window_agent.exe') -OutFile $T -UseBasicParsing; "
          "Stop-Service sentinel-agent -Force; Start-Sleep -Seconds 3; "
          "Get-Process sentinel-agent -ErrorAction SilentlyContinue | Stop-Process -Force; "
          "Copy-Item $T (Join-Path $D 'sentinel-agent.exe') -Force; Remove-Item $T; "
          "Start-Service sentinel-agent; Get-Service sentinel-agent")
    sh = ("sudo bash -c 'set -e; U=" + base.replace("'", "") + "; T=$(mktemp); "
          "curl -fsSL \"$U/api/v1/binaries/linux_agent\" -o \"$T\"; systemctl stop sentinel-agent; "
          "install -m 0755 \"$T\" /usr/local/bin/sentinel-agent; rm -f \"$T\"; systemctl start sentinel-agent; "
          "systemctl --no-pager --lines=0 status sentinel-agent'")
    what = (f"Downloads the agent build marked current under Administration - Agent updates from {base}, replaces the "
            "installed binary and restarts the service; the enrollment (.env) is kept. Agents 9.1.1 and newer "
            "upgrade with one click on the Agent updates page instead.")
    return [
        _card("upgrade-windows-powershell", "windows", "powershell", ps, what),
        _card("upgrade-windows-cmd", "windows", "cmd", cmd_wrap(ps), what),
        _card("upgrade-linux-bash", "linux", "bash", sh, what),
    ]
