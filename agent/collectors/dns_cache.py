"""
collectors/dns_cache.py — hostnames behind the machine's connections (v8.8).

The network collector sees sockets (destination IP + port + process), never the
hostname a program asked for, so the server cannot tell api.openai.com from any
other address on the same CDN. This collector reads the operating system's DNS
resolver cache once a minute and reports what each name resolved to:

    Windows : `ipconfig /displaydns` (native, ~20 ms; same data as Get-DnsClientCache),
              falling back to PowerShell Get-DnsClientCache if ipconfig gives nothing
    Linux   : `resolvectl show-cache` (systemd-resolved 254+). Older systems
              (RHEL/OL 7–9 without systemd-resolved, nscd) have no readable cache:
              the collector says so once and stays idle; the server then matches
              connections by the provider IPs it resolves itself.

Each cached name becomes a `network` event:
    action="dns_cache", network_dns_query=<name>, network_dns_response=[ip, …]
sent when the name is first seen, when its addresses change, and again every
REEMIT_SECONDS while it stays cached — not every minute. The server stores the
pairs (dns_observations), names the destinations of the agent's connections
with them, and classifies AI-provider lookups.

Light by design: one short process every INTERVAL seconds, no packet capture,
no SNI inspection, nothing kept on disk.
"""
from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Optional

INTERVAL = 60.0
REEMIT_SECONDS = 1800.0
MAX_PER_CYCLE = 1000
_SKIP_SUFFIX = (".in-addr.arpa", ".ip6.arpa")
_SKIP_NAMES = {"wpad", "isatap", "localhost"}
_RESOLVED_LINE = re.compile(r"^\s*(\S+?)\.?\s+IN\s+(A|AAAA)\s+(\S+)\s*$", re.IGNORECASE)


def _run(cmd: list[str], timeout: float = 20.0) -> tuple[int, str]:
    try:
        kw = {}
        if sys.platform == "win32":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, **kw)
        out = p.stdout or b""
        for enc in ("utf-8", "cp437", "latin-1"):
            try:
                return p.returncode, out.decode(enc)
            except UnicodeDecodeError:
                continue
        return p.returncode, out.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v.strip().split("%", 1)[0])
        return True
    except ValueError:
        return False


def _keep(name: str) -> bool:
    n = name.strip().lower().rstrip(".")
    return bool(n) and "." in n and n not in _SKIP_NAMES and not n.endswith(_SKIP_SUFFIX) and not _is_ip(n)


def parse_ipconfig(text: str) -> dict[str, set[str]]:
    """`ipconfig /displaydns` → {name: {ip, …}}. Uses only the layout (an entry
    name, a dashed line, then "label . . . : value" lines), never the labels,
    so localized Windows works too."""
    out: dict[str, set[str]] = {}
    lines = text.splitlines()
    current: Optional[str] = None
    for i, raw in enumerate(lines):
        line = raw.strip()
        if not line:
            continue
        if set(line) == {"-"}:
            continue
        nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
        if nxt and set(nxt) == {"-"} and ":" not in line:
            current = line.lower().rstrip(".")
            continue
        if current and ":" in line:
            value = line.rsplit(" : ", 1)[-1].strip() if " : " in line else line.split(":", 1)[1].strip()
            if _is_ip(value):
                out.setdefault(current, set()).add(value)
    return {k: v for k, v in out.items() if _keep(k)}


def parse_get_dnsclientcache(text: str) -> dict[str, set[str]]:
    """JSON from `Get-DnsClientCache | Select Entry,Data,Type,Status | ConvertTo-Json`."""
    try:
        data = json.loads(text) if text.strip() else []
    except ValueError:
        return {}
    if isinstance(data, dict):
        data = [data]
    out: dict[str, set[str]] = {}
    for r in data or []:
        if not isinstance(r, dict):
            continue
        if r.get("Status") not in (None, 0):
            continue
        name, ip = str(r.get("Entry") or "").lower().rstrip("."), str(r.get("Data") or "")
        if _keep(name) and _is_ip(ip):
            out.setdefault(name, set()).add(ip)
    return out


def parse_resolvectl(text: str) -> dict[str, set[str]]:
    """`resolvectl show-cache` → {name: {ip, …}} (A / AAAA records only)."""
    out: dict[str, set[str]] = {}
    for line in text.splitlines():
        m = _RESOLVED_LINE.match(line)
        if m and _is_ip(m.group(3)) and _keep(m.group(1)):
            out.setdefault(m.group(1).lower().rstrip("."), set()).add(m.group(3))
    return out


def read_cache() -> tuple[Optional[dict[str, set[str]]], str]:
    """(entries or None when this OS gives no readable cache, source name)."""
    if sys.platform == "win32":
        rc, out = _run(["ipconfig", "/displaydns"], 30)
        entries = parse_ipconfig(out) if rc == 0 else {}
        if entries:
            return entries, "ipconfig"
        rc, out = _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                        "Get-DnsClientCache | Where-Object { $_.Type -eq 1 -or $_.Type -eq 28 } | "
                        "Select-Object Entry,Data,Type,Status | ConvertTo-Json -Compress"], 45)
        if rc == 0:
            return parse_get_dnsclientcache(out), "Get-DnsClientCache"
        return {}, "ipconfig"
    if shutil.which("resolvectl"):
        rc, out = _run(["resolvectl", "show-cache"], 20)
        if rc == 0:
            return parse_resolvectl(out), "resolvectl"
    return None, "none"


class DnsCacheCollector:
    def __init__(self, dispatch: Callable, machine_info: dict, interval: float = INTERVAL,
                 reemit_seconds: float = REEMIT_SECONDS, reader: Callable = read_cache):
        self._dispatch = dispatch
        self._mi = machine_info
        self._interval = max(15.0, float(interval))
        self._reemit = float(reemit_seconds)
        self._reader = reader
        self._sent: dict[str, tuple[frozenset, float]] = {}
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._said_unavailable = False
        self.source = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="dns-cache")
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        self._stop.wait(5)
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception as e:                       # never kill the agent
                print(f"[dns-cache] read failed: {e}")
            self._stop.wait(self._interval)

    def poll_once(self) -> int:
        entries, source = self._reader()
        self.source = source
        if entries is None:
            if not self._said_unavailable:
                print("[dns-cache] no readable DNS cache on this machine (needs systemd-resolved 254+ "
                      "on Linux) — AI providers are matched by server-resolved IPs only")
                self._said_unavailable = True
            return 0
        now = time.monotonic()
        sent = 0
        for name in sorted(entries)[:MAX_PER_CYCLE]:
            ips = frozenset(entries[name])
            prev = self._sent.get(name)
            if prev and prev[0] == ips and now - prev[1] < self._reemit:
                continue
            self._sent[name] = (ips, now)
            self._dispatch(self.event(name, sorted(ips), source), self._mi)
            sent += 1
        # forget names that left the cache long ago (bounded memory)
        for n in [n for n, (_, t) in self._sent.items() if now - t > 4 * self._reemit]:
            del self._sent[n]
        return sent

    @staticmethod
    def event(name: str, ips: list[str], source: str) -> dict:
        return {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "category": "network", "action": "dns_cache", "outcome": "success",
            "severity": "info", "collector": "dns_cache", "tags": ["dns", "dns_cache"],
            "notes": f"from {source}",
            "network_protocol": "dns", "network_dns_query": name, "network_dns_response": ips,
        }


def create(dispatch: Callable, machine_info: dict) -> DnsCacheCollector:
    return DnsCacheCollector(dispatch, machine_info)
