"""
collectors/ip_block.py — endpoint enforcement of the GuardLynx IP blocklist (v8.8).

Response → Block (and XDR, the IP / country drill-downs, WAF containment) give
every blocked address or CIDR range a direction — inbound, outbound or both —
and a scope (all agents, agent groups, specific agents). The server compiles
the list that applies to THIS agent and sends it as the MQTT command
`ip_block` whenever it changes; this module:

  * installs it in the host firewall, in its own namespace so nothing else is
    touched and the AI-policy rules (collectors/ai_policy.py) are independent:
        Windows : Windows Firewall rules named "GuardLynx IP block - inbound" /
                  "GuardLynx IP block - outbound" (netsh advfirewall; the rule
                  name is the group — `netsh advfirewall firewall show rule
                  name="GuardLynx IP block - outbound"` lists them)
        Linux   : nftables table `inet guardlynx_ipblock`, or iptables /
                  ip6tables chains GUARDLYNX_IPB_IN / GUARDLYNX_IPB_OUT
    inbound  = connections the remote address opens to this machine,
    outbound = connections this machine opens to it (replies of the other
    direction keep working); both = every packet either way;
  * never blocks its own way home: entries covering the RADIS broker /
    server, loopback or this machine's own addresses are skipped and reported;
  * answers with what it enforced — backend, rule count, per-entry directions,
    errors such as a turned-off firewall — and sends `ip_block_request` with
    the hash of the list it enforces on start and every few minutes, so the
    server re-sends the list after a missed change;
  * reads the rules' counters (Linux) or the dropped-packet log (Windows) and
    reports blocked attempts per direction as `ip_block_hit` events with the
    process that tried (outbound: the socket still waiting in SYN_SENT;
    inbound: the program listening on the targeted port) when it can be found;
  * re-installs the rules when something else flushed them (firewalld reload,
    iptables -F) and removes them all on stop and when the list becomes empty.

Never raises into the agent: problems end up in the reply / state report.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional

GROUP = "GuardLynx IP block"
WIN_RULE = {"inbound": f"{GROUP} - inbound", "outbound": f"{GROUP} - outbound"}
NFT_TABLE = "guardlynx_ipblock"
IPT_CHAIN = {"inbound": "GUARDLYNX_IPB_IN", "outbound": "GUARDLYNX_IPB_OUT"}
IPT_HOOK = {"inbound": "INPUT", "outbound": "OUTPUT"}
LOG_PREFIX = {"inbound": "GLIPB-IN ", "outbound": "GLIPB-OUT "}
DOMAIN_REFRESH = 600               # v9.28.0: seconds between two look-ups of the blocked host names
MAX_DOMAINS = 3000
PATTERN_POLL = 20                  # v9.29.0: seconds between two reads of the DNS cache while a wildcard is blocked
PATTERN_KEEP = 24 * 3600           # a matched name stays blocked this long after it left the DNS cache
MAX_PATTERNS = 2000
MAX_PATTERN_NAMES = 3000
MAX_ADDRS_PER_DOMAIN = 64
TAG = "GLIPB"                      # rule comments: GLIPB|in|203.0.113.0/24
DIRS = ("inbound", "outbound")
SHORT = {"inbound": "in", "outbound": "out"}
LONG = {"in": "inbound", "out": "outbound"}

WATCH_SECONDS = 5.0                # counters / log poll
REPORT_SECONDS = 300.0             # state report + list check-in
VERIFY_SECONDS = 300.0             # are our rules still there? (v8.9: was 60 s — on Windows this is netsh,
                                   # a ~1 s subprocess; the registry check below makes the common case free)
COUNTER_SECONDS = 60.0             # Linux: read the rule counters (nft/iptables subprocess) at least this often
                                   # even when the kernel log reported nothing (kernels without nf_log access)
RULES_KEY = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
WIN_CHUNK_CHARS = 3000             # netsh remoteip list per rule (command line limit 8191)


def _run(cmd: list[str], timeout: float = 20, input_text: Optional[str] = None) -> tuple[int, str]:
    try:
        kw = {}
        if sys.platform == "win32":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text, **kw)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── the list ─────────────────────────────────────────────────────────────
def dirs_of(direction: Optional[str]) -> tuple[str, ...]:
    d = (direction or "both").lower()
    if d in ("in", "inbound", "incoming"):
        return ("inbound",)
    if d in ("out", "outbound", "outgoing"):
        return ("outbound",)
    return DIRS


def list_hash(entries: list[dict]) -> str:
    """Same algorithm as the server (response/endpoint_block.list_hash)."""
    blob = json.dumps(sorted((e["ip"], e["direction"]) for e in entries), separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def normalize(entries: Iterable[dict]) -> tuple[list[dict], list[dict]]:
    """Valid, de-duplicated entries [{"ip", "direction", "net"}] and the invalid ones."""
    out, bad, seen = [], [], {}
    for e in entries or []:
        raw = str((e or {}).get("ip", "")).strip()
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            bad.append({"ip": raw, "reason": "not an IP address or CIDR range"})
            continue
        d = (e.get("direction") or "both").lower()
        d = d if d in ("inbound", "outbound", "both") else "both"
        key = raw
        if key in seen:                                   # same entry twice: union of directions
            prev = seen[key]
            if prev["direction"] != d:
                prev["direction"] = "both"
            continue
        item = {"ip": raw, "direction": d, "net": net}
        seen[key] = item
        out.append(item)
    return out, bad


def _resolve(host: str) -> set:
    addrs = set()
    if not host:
        return addrs
    try:
        addrs.add(ipaddress.ip_address(host.strip("[]")))
        return addrs
    except ValueError:
        pass
    try:
        for r in socket.getaddrinfo(host, None):
            try:
                addrs.add(ipaddress.ip_address(r[4][0].split("%")[0]))
            except ValueError:
                continue
    except (socket.gaierror, UnicodeError, OSError):
        pass
    return addrs


def pattern_regex(pattern: str):
    """A host pattern of a URL list as a regular expression over a full host name: * = one or more characters
    (any number of labels), ^ = exactly one label. "*.example.com" matches a.example.com and a.b.example.com,
    not example.com itself."""
    out = []
    for ch in pattern.lower().rstrip("."):
        out.append(".+" if ch == "*" else "[^.]+" if ch == "^" else re.escape(ch))
    return re.compile("^" + "".join(out) + "$")


def compile_patterns(raw) -> list:
    out, seen = [], set()
    for r in raw or []:
        p = str((r or {}).get("pattern") or "").strip().lower().rstrip(".")
        if not p or p in seen or len(out) >= MAX_PATTERNS or not re.search(r"[a-z0-9]", p):
            continue
        seen.add(p)
        d = r.get("direction") if r.get("direction") in ("inbound", "outbound", "both") else "outbound"
        try:
            out.append((p, pattern_regex(p), d))
        except re.error:
            continue
    return out


def _resolve_name(host: str) -> set:
    """The addresses a host name has on this machine right now (IPv4 and IPv6); never loopback or unspecified."""
    out = set()
    for a in _resolve(host):
        if not (a.is_loopback or a.is_unspecified or a.is_multicast):
            out.add(a)
    return out


def own_addresses() -> set:
    addrs = set()
    try:
        import psutil
        for lst in psutil.net_if_addrs().values():
            for a in lst:
                if a.family in (socket.AF_INET, socket.AF_INET6):
                    try:
                        addrs.add(ipaddress.ip_address(a.address.split("%")[0]))
                    except ValueError:
                        continue
    except Exception:                                          # noqa: BLE001
        pass
    return addrs


def broker_hosts() -> list[str]:
    try:
        from config.unique_info import SERVER_IP
        return [SERVER_IP] if SERVER_IP else []
    except Exception:                                          # noqa: BLE001
        return []


def split_protected(entries: list[dict], protect: set) -> tuple[list[dict], list[dict]]:
    """Entries that would cut this agent off (loopback, this machine, the server) are skipped."""
    keep, skipped = [], []
    for e in entries:
        net = e["net"]
        if net.is_loopback or net.is_unspecified or (net.prefixlen == 0):
            skipped.append({"ip": e["ip"], "reason": "covers loopback / every address — never enforced on an endpoint",
                            **({"sw": e["sw"]} if e.get("sw") else {})})
            continue
        hit = next((a for a in protect if a.version == net.version and a in net), None)
        if hit is not None:
            skipped.append({"ip": e["ip"], "reason": f"covers {hit} (this machine or the RADIS server) — "
                                                     "enforcing it would disconnect the agent",
                            **({"sw": e["sw"]} if e.get("sw") else {})})
            continue
        keep.append(e)
    return keep, skipped


class Matcher:
    """Most specific entry covering an address."""

    def __init__(self, entries: list[dict]):
        self._e = sorted(entries, key=lambda e: -e["net"].prefixlen)

    def match(self, ip: str) -> Optional[dict]:
        try:
            a = ipaddress.ip_address(str(ip).split("%")[0])
        except ValueError:
            return None
        for e in self._e:
            if e["net"].version == a.version and a in e["net"]:
                return e
        return None


# ── Windows Firewall ─────────────────────────────────────────────────────
class WindowsFirewall:
    name = "windows-firewall"
    LOG = os.path.expandvars(r"%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log")
    PROFILES = (("Domain", "DomainProfile"), ("Private", "StandardProfile"), ("Public", "PublicProfile"))

    def __init__(self, runner: Callable = _run):
        self.run = runner
        self._log_pos: Optional[int] = None

    # firewall on/off — registry is language independent (netsh output is localized)
    def profile_states(self) -> dict[str, Optional[bool]]:
        out: dict[str, Optional[bool]] = {}
        try:
            import winreg                                       # noqa: PLC0415
        except ImportError:
            return {p: None for p, _ in self.PROFILES}
        for label, key in self.PROFILES:
            val = None
            for root in (rf"SOFTWARE\Policies\Microsoft\WindowsFirewall\{key}",          # group policy wins
                         rf"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{key}"):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root) as k:
                        val = bool(winreg.QueryValueEx(k, "EnableFirewall")[0])
                        break
                except OSError:
                    continue
            out[label] = val
        return out

    def available(self, quick: bool = False) -> tuple[Optional[str], list[str], bool]:
        """(error, warnings, fatal). A turned-off firewall is not fatal: the rules are
        installed and start working as soon as it is switched on. `quick`: answer
        from the registry alone when it can (the periodic verify)."""
        st = self.profile_states()
        out = ""
        if not any(v is not None for v in st.values()) or not quick:
            # the registry could not tell (or a full check was asked for): ask netsh once
            rc, out = self.run(["netsh", "advfirewall", "show", "currentprofile"], 15)
            if rc != 0:
                return ("Windows Firewall is not reachable — run the agent as a service (LocalSystem) or "
                        "administrator, and check the Windows Defender Firewall service (mpssvc) is running"), [], True
        off = [p for p, on in st.items() if on is False]
        if st and all(v is False for v in st.values()):
            return "Windows Firewall is turned OFF on every profile — the block rules are installed but have no effect", [], False
        if off:
            return None, [f"Windows Firewall is OFF for the {', '.join(off)} profile(s) — blocks do not apply on those networks"], False
        if not any(v is not None for v in st.values()):
            m = re.search(r"State\s+(ON|OFF)", out, re.I)
            if m and m.group(1).upper() == "OFF":
                return "Windows Firewall is turned OFF for the current profile — the block rules have no effect", [], False
        return None, [], False

    @staticmethod
    def chunks(addrs: list[str], limit: int = WIN_CHUNK_CHARS) -> list[list[str]]:
        out, cur, n = [], [], 0
        for a in addrs:
            if cur and n + len(a) + 1 > limit:
                out.append(cur); cur, n = [], 0
            cur.append(a); n += len(a) + 1
        if cur:
            out.append(cur)
        return out

    def delete_cmds(self) -> list[list[str]]:
        return [["netsh", "advfirewall", "firewall", "delete", "rule", f"name={WIN_RULE[d]}"] for d in DIRS]

    def add_cmds(self, entries: list[dict]) -> list[tuple[str, list[str], list[str]]]:
        """[(direction, entries in the rule, netsh argv)] — one rule per direction, family and chunk."""
        cmds = []
        for d in DIRS:
            for fam in (4, 6):
                addrs = [e["ip"] for e in entries if d in dirs_of(e["direction"]) and e["net"].version == fam]
                for chunk in self.chunks(addrs):
                    cmds.append((d, chunk, [
                        "netsh", "advfirewall", "firewall", "add", "rule", f"name={WIN_RULE[d]}",
                        f"dir={'in' if d == 'inbound' else 'out'}", "action=block", "enable=yes", "profile=any",
                        "protocol=any", f"remoteip={','.join(chunk)}",
                        f"description={GROUP}: {d} traffic blocked by the GuardLynx blocklist (managed by the agent)"]))
        return cmds

    def clear(self) -> None:
        for c in self.delete_cmds():
            self.run(c, 30)

    def apply(self, entries: list[dict]) -> tuple[int, dict, list[str]]:
        self.clear()
        n, warn = 0, []
        detail = {e["ip"]: {"inbound": False, "outbound": False} for e in entries}
        for d, chunk, cmd in self.add_cmds(entries):
            rc, out = self.run(cmd, 30)
            if rc == 0:
                n += 1
                for ip in chunk:
                    detail[ip][d] = True
            else:
                warn.append(f"{d} rule for {len(chunk)} address(es): {out.strip()[:140]}")
        if entries:
            # dropped-packet logging is how blocked attempts are counted on Windows
            rc, out = self.run(["netsh", "advfirewall", "set", "allprofiles", "logging", "droppedconnections", "enable"], 15)
            if rc != 0:
                warn.append(f"could not enable dropped-packet logging: {out.strip()[:120]}")
        return n, detail, warn

    def present_in_registry(self) -> Optional[bool]:
        """Windows keeps every firewall rule as a value under FirewallRules
        ("...|Name=<rule name>|..."). Reading that key is a few milliseconds;
        `netsh advfirewall firewall show rule` is a process start plus the
        firewall RPC, about a second of CPU — the periodic check must not use
        it. None when the key cannot be read (then netsh decides)."""
        try:
            import winreg                                       # noqa: PLC0415
            wanted = {f"|Name={WIN_RULE[d]}|" for d in DIRS}
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RULES_KEY) as k:
                i = 0
                while True:
                    try:
                        _n, val, _t = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    i += 1
                    if isinstance(val, str) and any(w in val for w in wanted):
                        return True
            return False
        except (ImportError, OSError):
            return None

    def present(self) -> bool:
        reg = self.present_in_registry()
        if reg is not None:
            return reg
        rc, out = self.run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={WIN_RULE['outbound']}"], 20)
        rc2, out2 = self.run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={WIN_RULE['inbound']}"], 20)
        return rc == 0 or rc2 == 0

    @staticmethod
    def parse_log_line(line: str) -> Optional[dict]:
        """pfirewall.log: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn
        tcpack tcpwin icmptype icmpcode info path [pid]  — DROP lines only."""
        p = line.split()
        if len(p) < 17 or p[2] != "DROP" or p[0].startswith("#"):
            return None
        path = p[16].upper()
        if path not in ("SEND", "RECEIVE"):
            return None
        out_dir = path == "SEND"

        def port(v):
            return int(v) if v.isdigit() else None
        rec = {"direction": "outbound" if out_dir else "inbound", "protocol": p[3].lower(),
               "remote_ip": p[5] if out_dir else p[4],
               "remote_port": port(p[7] if out_dir else p[6]),
               "local_port": port(p[6] if out_dir else p[7]),
               "pid": int(p[17]) if len(p) > 17 and p[17].isdigit() else None}
        return rec

    def read_hits(self) -> list[dict]:
        """New DROP lines since the last call (first call only positions at the end)."""
        out = []
        try:
            size = os.path.getsize(self.LOG)
        except OSError:
            return out
        if self._log_pos is None or size < self._log_pos:      # first run / log rotated
            self._log_pos = size if self._log_pos is None else 0
            if size == self._log_pos:
                return out
        try:
            with open(self.LOG, "r", errors="ignore") as f:
                f.seek(self._log_pos)
                data = f.read(2_000_000)
                self._log_pos = f.tell()
        except OSError:
            return out
        for ln in data.splitlines():
            r = self.parse_log_line(ln)
            if r:
                out.append(r)
        return out

    def counters(self) -> Optional[dict]:
        return None                                              # Windows Firewall has no rule counters


# ── nftables ─────────────────────────────────────────────────────────────
class Nftables:
    name = "nftables"

    def __init__(self, runner: Callable = _run):
        self.run = runner

    def available(self) -> tuple[Optional[str], list[str], bool]:
        if not shutil.which("nft"):
            return "nft is not installed", [], True
        rc, out = self.run(["nft", "list", "tables"], 10)
        return (None, [], False) if rc == 0 else (f"nft cannot run ({out.strip()[:100]}) — the agent must run as root", [], True)

    @staticmethod
    def script(entries: list[dict], log: bool = True) -> str:
        """Atomic replace of our table: create-if-missing, delete, define."""
        lines = [f"table inet {NFT_TABLE} {{}}", f"delete table inet {NFT_TABLE}",
                 f"table inet {NFT_TABLE} {{"]
        for d, hook, key in (("inbound", "input", "saddr"), ("outbound", "output", "daddr")):
            lines.append(f"  chain {hook} {{ type filter hook {hook} priority -5; policy accept;")
            for e in entries:
                if d not in dirs_of(e["direction"]):
                    continue
                fam = "ip6" if e["net"].version == 6 else "ip"
                # one direction only: drop the connections that side opens (ct original);
                # both: every packet, replies included
                ct = " ct direction original" if e["direction"] != "both" else ""
                match = f"{fam} {key} {e['ip']}{ct}"
                if log:
                    flags = " flags skuid" if d == "outbound" else ""
                    lines.append(f'    {match} limit rate 10/second burst 20 packets '
                                 f'log prefix "{LOG_PREFIX[d]}" level info{flags}')
                lines.append(f'    {match} counter drop comment "{TAG}|{SHORT[d]}|{e["ip"]}"')
            lines.append("  }")
        lines.append("}")
        return "\n".join(lines) + "\n"

    def clear(self) -> None:
        self.run(["nft", "delete", "table", "inet", NFT_TABLE], 10)

    def apply(self, entries: list[dict]) -> tuple[int, dict, list[str]]:
        if not entries:
            self.clear()
            return 0, {}, []
        rc, out = self.run(["nft", "-f", "-"], 20, input_text=self.script(entries))
        warn = []
        if rc != 0 and "log" in out:
            # kernels without nf_log: enforce without the attribution log
            rc, out = self.run(["nft", "-f", "-"], 20, input_text=self.script(entries, log=False))
            warn.append("kernel packet logging unavailable — attempts are counted but ports/users are not attributed")
        if rc != 0:
            return 0, {e["ip"]: {"inbound": False, "outbound": False} for e in entries}, [f"nft: {out.strip()[:200]}"] + warn
        detail = {e["ip"]: {d: d in dirs_of(e["direction"]) for d in DIRS} for e in entries}
        n = sum(len(dirs_of(e["direction"])) for e in entries)
        return n, detail, warn

    def present(self) -> bool:
        return self.run(["nft", "list", "table", "inet", NFT_TABLE], 10)[0] == 0

    _CNT = re.compile(r'counter packets (\d+) bytes \d+ drop comment "' + TAG + r'\|(in|out)\|([^"]+)"')

    def counters(self) -> Optional[dict]:
        """{(entry, direction): packets dropped}; None when our table is gone."""
        rc, out = self.run(["nft", "list", "table", "inet", NFT_TABLE], 10)
        if rc != 0:
            return None
        return {(m.group(3), LONG[m.group(2)]): int(m.group(1)) for m in self._CNT.finditer(out)}


# ── iptables / ip6tables ─────────────────────────────────────────────────
class Iptables:
    name = "iptables"

    def __init__(self, runner: Callable = _run):
        self.run = runner
        self._ctdir = True

    def available(self) -> tuple[Optional[str], list[str], bool]:
        if not shutil.which("iptables"):
            return "neither nftables nor iptables is installed — install one of them to enforce IP blocks", [], True
        rc, out = self.run(["iptables", "-S", "OUTPUT"], 10)
        return (None, [], False) if rc == 0 else (f"iptables cannot run ({out.strip()[:100]}) — the agent must run as root", [], True)

    @staticmethod
    def tools() -> list[tuple[str, int]]:
        return [(t, f) for t, f in (("iptables", 4), ("ip6tables", 6)) if shutil.which(t)]

    def rule_cmds(self, tool: str, fam: int, entries: list[dict], ctdir: bool = True,
                  log: bool = True) -> list[tuple[str, str, list[str]]]:
        """[(entry, direction, argv)] — LOG (rate limited) then DROP per entry and direction."""
        cmds = []
        for e in entries:
            if e["net"].version != fam:
                continue
            for d in dirs_of(e["direction"]):
                chain = IPT_CHAIN[d]
                match = ["-s" if d == "inbound" else "-d", e["ip"]]
                if ctdir and e["direction"] != "both":
                    match += ["-m", "conntrack", "--ctdir", "ORIGINAL"]
                if log:
                    lg = [tool, "-A", chain] + match + ["-m", "limit", "--limit", "10/sec", "--limit-burst", "20",
                                                        "-j", "LOG", "--log-prefix", LOG_PREFIX[d], "--log-level", "6"]
                    if d == "outbound":
                        lg.append("--log-uid")
                    cmds.append((e["ip"], "log", lg))
                cmds.append((e["ip"], d, [tool, "-A", chain] + match +
                             ["-m", "comment", "--comment", f"{TAG}|{SHORT[d]}|{e['ip']}", "-j", "DROP"]))
        return cmds

    def clear(self) -> None:
        for tool, _ in self.tools():
            for d in DIRS:
                for _ in range(10):                               # every jump we may have inserted
                    if self.run([tool, "-D", IPT_HOOK[d], "-j", IPT_CHAIN[d]], 10)[0] != 0:
                        break
                self.run([tool, "-F", IPT_CHAIN[d]], 10)
                self.run([tool, "-X", IPT_CHAIN[d]], 10)

    def apply(self, entries: list[dict]) -> tuple[int, dict, list[str]]:
        self.clear()
        detail = {e["ip"]: {"inbound": False, "outbound": False} for e in entries}
        if not entries:
            return 0, detail, []
        n, warn = 0, []
        tools = self.tools()
        for fam in (4, 6):
            if any(e["net"].version == fam for e in entries) and fam not in [f for _, f in tools]:
                warn.append(f"{'ip6tables' if fam == 6 else 'iptables'} missing — IPv{fam} entries are not enforced")
        for tool, fam in tools:
            fam_entries = [e for e in entries if e["net"].version == fam]
            if not fam_entries:
                continue
            for d in DIRS:
                self.run([tool, "-N", IPT_CHAIN[d]], 10)
                self.run([tool, "-I", IPT_HOOK[d], "1", "-j", IPT_CHAIN[d]], 10)
            log = True
            for ip, d, cmd in self.rule_cmds(tool, fam, fam_entries, ctdir=self._ctdir, log=log):
                rc, out = self.run(cmd, 10)
                if rc != 0 and "--ctdir" in cmd:
                    # old kernels / iptables without conntrack --ctdir: drop every packet instead
                    self._ctdir = False
                    cmd = [c for c in cmd]
                    i = cmd.index("conntrack") - 1
                    del cmd[i:i + 4]
                    rc, out = self.run(cmd, 10)
                    msg = "conntrack --ctdir unsupported — one-direction blocks also drop the other direction's replies"
                    if msg not in warn:
                        warn.append(msg)
                if d == "log":
                    if rc != 0 and "LOG unavailable" not in " ".join(warn):
                        warn.append("LOG unavailable — attempts are counted but ports/users are not attributed")
                    continue
                if rc == 0:
                    n += 1
                    detail[ip][d] = True
                else:
                    warn.append(f"{tool} {ip} {d}: {out.strip()[:100]}")
        return n, detail, warn

    def present(self) -> bool:
        tools = self.tools()
        return any(self.run([t, "-C", IPT_HOOK[d], "-j", IPT_CHAIN[d]], 10)[0] == 0 for t, _ in tools for d in DIRS)

    _LINE = re.compile(r"^\s*(\d+)\s+\d+\s+DROP\b.*/\*\s*" + TAG + r"\|(in|out)\|(\S+)\s*\*/")

    def counters(self) -> Optional[dict]:
        res: dict = {}
        found = False
        for tool, _ in self.tools():
            for d in DIRS:
                rc, out = self.run([tool, "-L", IPT_CHAIN[d], "-v", "-n", "-x"], 10)
                if rc != 0:
                    continue
                found = True
                for ln in out.splitlines():
                    m = self._LINE.match(ln)
                    if m:
                        k = (m.group(3), LONG[m.group(2)])
                        res[k] = res.get(k, 0) + int(m.group(1))
        return res if found else None


def pick_backend():
    if sys.platform == "win32":
        return WindowsFirewall()
    for b in (Nftables(), Iptables()):
        if b.available()[2] is False:
            return b
    return Nftables() if shutil.which("nft") else Iptables()


# ── kernel log (Linux): which port / user each dropped packet had ───────
_KLOG = re.compile(r"(GLIPB-(?:IN|OUT)) .*?SRC=(\S+) DST=(\S+).*?PROTO=(\w+)(?: SPT=(\d+) DPT=(\d+))?(?:.*?UID=(\d+))?")


def parse_klog(line: str) -> Optional[dict]:
    m = _KLOG.search(line)
    if not m:
        return None
    out_dir = m.group(1) == "GLIPB-OUT"
    spt = int(m.group(5)) if m.group(5) else None
    dpt = int(m.group(6)) if m.group(6) else None
    return {"direction": "outbound" if out_dir else "inbound", "protocol": m.group(4).lower(),
            "remote_ip": m.group(3) if out_dir else m.group(2),
            "remote_port": dpt if out_dir else spt, "local_port": spt if out_dir else dpt,
            "uid": int(m.group(7)) if m.group(7) else None}


class KernelLog:
    """Non-blocking reader of /dev/kmsg positioned at the end (best effort)."""

    def __init__(self):
        self._fd = None
        try:
            self._fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
            os.lseek(self._fd, 0, os.SEEK_END)
        except OSError:
            self._fd = None

    def read(self, limit: int = 5000) -> list[dict]:
        out = []
        if self._fd is None:
            return out
        for _ in range(limit):
            try:
                rec = os.read(self._fd, 8192)
            except BlockingIOError:
                break
            except OSError as e:                                 # EPIPE: overwritten records — keep going
                if getattr(e, "errno", None) == 32:
                    continue
                break
            if not rec:
                break
            r = parse_klog(rec.decode("utf-8", "replace"))
            if r:
                out.append(r)
        return out

    def close(self):
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None


# ── the collector ────────────────────────────────────────────────────────
class IpBlockEnforcer:
    """Holds the current list, drives the firewall, reports attempts."""

    def __init__(self, dispatch: Callable, machine_info: dict, backend=None):
        self._dispatch = dispatch
        self._mi = machine_info
        self._backend = backend or pick_backend()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._entries: list[dict] = []
        self._pending: list[dict] = []          # kernel-log records waiting for the next collect
        self._pidinfo: dict = {}                # pid -> (name, exe, user, pid) seen while it tried
        self._keypid: dict = {}                 # (direction, local port, remote ip) -> pid
        self._by_ip: dict = {}
        self._last_args: Optional[dict] = None   # the last policy received (re-applied after a flush)
        self._matcher = Matcher([])
        self._hash: Optional[str] = None
        self._state: dict = {"hash": None, "backend": self._backend.name, "enforced": False, "rules": 0,
                             "error": None, "warnings": [], "detail": {}, "skipped": [], "software": {}, "domains": {}}
        self._counts: dict = {}
        self._domains: dict = {}                # v9.28.0: {domain: {"addresses": [...], "error"}} as resolved here
        self._last_resolve = 0.0
        self._patterns: list = []               # v9.29.0: [(pattern, regex, direction)] wildcard hosts of the URL lists
        self._pat_hits: dict = {}               # looked-up name -> {"addresses": set, "pattern": str, "seen": ts}
        self._pat_error: Optional[str] = None   # why wildcards cannot be enforced here (no readable DNS cache)
        self._last_pattern_scan = 0.0
        self._klog = KernelLog() if sys.platform != "win32" else None
        self._last_report = 0.0
        self._last_verify = 0.0
        self._last_counters = 0.0
        from collectors.software_block import SoftwareBlocker
        self._sw = SoftwareBlocker(dispatch, machine_info)
        if sys.platform == "win32" and hasattr(self._backend, "available"):
            # v8.9.1: per-program network blocks are Windows Firewall rules too — say so when it is off
            self._sw.firewall_check = lambda: self._backend.available(quick=True)[0]

    # list from the server --------------------------------------------------
    def request_list(self):
        """Check in: the hash we enforce + firewall state; the server answers with
        the `ip_block` command when our list is out of date."""
        st = dict(self._state)
        self._dispatch({"category": "ip_block_request", "severity": "info", "timestamp": _now(), **st}, self._mi)
        self._last_report = time.time()

    def apply_list(self, args: dict) -> dict:
        """Command handler (`ip_block`): install exactly this list, report the result."""
        with self._lock:
            self._last_args = dict(args or {})
            entries, bad = normalize((args or {}).get("entries") or [])
            # software rules travel in the same payload (v8.8): apply them first; on Linux their
            # address-limited network blocks become extra firewall entries tagged with the rule
            try:
                sw_status = self._sw.apply((args or {}).get("software") or [])
            except Exception as e:                                 # noqa: BLE001
                sw_status = {str(r.get("id")): {"network": False, "run": False, "error": f"{type(e).__name__}: {e}"}
                             for r in (args or {}).get("software") or []}
            have = {e["ip"] for e in entries}
            for raw in self._sw.linux_ip_entries():
                try:
                    net = ipaddress.ip_network(str(raw["ip"]).strip(), strict=False)
                except ValueError:
                    continue
                if raw["ip"] in have:
                    continue
                have.add(raw["ip"])
                d = raw["direction"] if raw["direction"] in ("inbound", "outbound", "both") else "both"
                entries.append({"ip": raw["ip"], "direction": d, "net": net, "sw": raw["sw"], "sw_name": raw["sw_name"]})
            # v9.28.0: host names from the URL / address lists. The firewall drops addresses, so each name is
            # resolved here, on this machine, and its addresses become entries tagged with the name. _watch
            # resolves again every DOMAIN_REFRESH seconds and re-applies when an address changed.
            dom_status = {}
            for raw in (args or {}).get("domains") or []:
                name = str((raw or {}).get("domain") or "").strip().lower().rstrip(".")
                if not name or name in dom_status or len(dom_status) >= MAX_DOMAINS:
                    continue
                d = raw.get("direction") if raw.get("direction") in ("inbound", "outbound", "both") else "outbound"
                addrs = sorted(str(a) for a in _resolve_name(name))[:MAX_ADDRS_PER_DOMAIN]
                dom_status[name] = {"addresses": addrs, "error": None if addrs else "the name did not resolve on this machine"}
                for a in addrs:
                    if a in have:
                        continue
                    have.add(a)
                    entries.append({"ip": a, "direction": d, "net": ipaddress.ip_network(a, strict=False), "dom": name})
            # v9.29.0: wildcard host patterns (*.example.com). A wildcard cannot be resolved; the names this machine
            # actually looked up are read from its DNS cache, and the ones that match are dropped like a listed name.
            self._patterns = compile_patterns((args or {}).get("patterns") or [])
            if self._patterns:
                self._scan_dns()
                for pat, _rx, d in self._patterns:
                    hits = {n: sorted(h["addresses"]) for n, h in self._pat_hits.items() if h["pattern"] == pat}
                    dom_status[pat] = {"pattern": True, "matches": hits, "addresses": sorted({a for v in hits.values() for a in v}),
                                       "error": self._pat_error}
                    for n, addrs in hits.items():
                        for a in addrs:
                            if a in have:
                                continue
                            have.add(a)
                            entries.append({"ip": a, "direction": d, "net": ipaddress.ip_network(a, strict=False), "dom": n})
            else:
                self._pat_hits = {}
            self._last_pattern_scan = time.time()
            self._domains = dom_status
            self._last_resolve = time.time()
            protect = own_addresses()
            for h in broker_hosts() + list((args or {}).get("protect") or []):
                protect |= _resolve(h)
            enforce, skipped = split_protected(entries, protect)
            skipped += bad
            sent_hash = (args or {}).get("hash") or list_hash([{"ip": e["ip"], "direction": e["direction"]} for e in entries])
            res = {"success": True, "hash": sent_hash, "backend": self._backend.name, "entries": len(entries),
                   "rules": 0, "enforced": False, "error": None, "warnings": [], "detail": {}, "skipped": skipped,
                   "software": sw_status, "domains": dom_status}
            try:
                if not enforce:
                    self._backend.clear()
                else:
                    err, warn, fatal = self._backend.available()
                    res["warnings"] += warn
                    if fatal:
                        res.update(success=False, error=err)
                    else:
                        n, detail, warn2 = self._backend.apply(enforce)
                        res["rules"], res["detail"] = n, detail
                        res["warnings"] += warn2
                        if err:                                    # e.g. firewall turned off: rules in place, no effect
                            res.update(error=err)
                        if n == 0:
                            res.update(success=False, error=res["error"] or "no firewall rule could be installed")
                        res["enforced"] = n > 0 and not err
            except Exception as e:                                 # noqa: BLE001
                res.update(success=False, error=f"{type(e).__name__}: {e}")
            self._entries = enforce
            self._by_ip = {e["ip"]: e for e in enforce}
            self._matcher = Matcher(enforce)
            self._hash = sent_hash
            self._counts = {}
            if res["enforced"]:
                cur = self._backend.counters()
                self._counts = dict(cur or {})
            for sid, st in sw_status.items():                # Linux address drops depend on the firewall
                if any(e.get("sw") == int(sid) for e in skipped if isinstance(e, dict)) or \
                        (any(e.get("sw") == int(sid) for e in enforce) and not res["enforced"]):
                    st["network"] = False
                    st.setdefault("notes", []).append(res.get("error") or "address drops could not be installed")
            self._state = {k: res[k] for k in ("hash", "backend", "enforced", "rules", "error", "warnings",
                                               "detail", "skipped", "software", "domains")}
            self._last_verify = time.time()
            ins = sum(1 for e in enforce if "inbound" in dirs_of(e["direction"]))
            outs = sum(1 for e in enforce if "outbound" in dirs_of(e["direction"]))
            print(f"[ip-block] {len(enforce)} entr{'y' if len(enforce) == 1 else 'ies'} "
                  f"({ins} inbound, {outs} outbound) via {self._backend.name}: {res['rules']} rule(s)"
                  + (f", {len(skipped)} skipped" if skipped else "")
                  + (f" — {res['error']}" if res.get("error") else ""))
            return res

    def status(self) -> dict:
        return {**self._state, "entries": [{"ip": e["ip"], "direction": e["direction"]} for e in self._entries
                                           if not e.get("sw") and not e.get("dom")]}

    # watching -------------------------------------------------------------
    def _procs(self, want_out: set, want_ports: set) -> tuple[dict, dict]:
        """(remote ip → (name, exe, user, pid) of a socket to a blocked address still trying
            (SYN_SENT) — `want_out` holds the outbound entries —, local port → same for the
            program listening on a targeted port)."""
        by_remote, by_port = {}, {}
        if not want_out and not want_ports:
            return by_remote, by_port
        try:
            import psutil
            from utils.sysview import CONNECTIONS
            for c in CONNECTIONS.get(max_age=0):           # fresh table; the Linux fast reader walks only new sockets
                pid = c.pid
                key = None
                if want_out and c.raddr and c.status in ("SYN_SENT", "ESTABLISHED"):
                    e = self._matcher.match(c.raddr.ip)
                    if e and e["ip"] in want_out:
                        key = ("r", c.raddr.ip)
                elif c.status == "LISTEN" and c.laddr and c.laddr.port in want_ports:
                    key = ("p", c.laddr.port)
                if not key or not pid:
                    continue
                try:
                    pr = psutil.Process(pid)
                    t = (pr.name(), pr.exe(), pr.username(), pid)
                except Exception:                                    # noqa: BLE001
                    t = ("", "", "", pid)
                (by_remote if key[0] == "r" else by_port)[key[1]] = t
        except Exception:                                            # noqa: BLE001
            pass
        return by_remote, by_port

    @staticmethod
    def _user_of(uid) -> str:
        if uid is None:
            return ""
        try:
            import pwd
            return pwd.getpwuid(uid).pw_name
        except (ImportError, KeyError):
            return str(uid)

    def _proc_of_pid(self, pid) -> tuple:
        if not pid:
            return ("", "", "", None)
        if pid in self._pidinfo:
            return self._pidinfo[pid]
        try:
            import psutil
            pr = psutil.Process(pid)
            return (pr.name(), pr.exe(), pr.username(), pid)
        except Exception:                                            # noqa: BLE001
            return ("", "", "", pid)

    def _drain_klog(self) -> None:
        """Linux, every second: read new drop-log records and attribute each to the
        process at once — the socket of a refused connect is gone a moment later.
        Outbound: the socket with that local port and remote address; inbound: the
        program listening on the targeted port. net_connections runs only when a
        record arrived, so an idle blocklist costs nothing."""
        if not self._klog:
            return
        recs = self._klog.read()
        if not recs:
            return
        try:
            import psutil
            want = {(r["local_port"], r["remote_ip"]) for r in recs if r["direction"] == "outbound"}
            ports = {r["local_port"] for r in recs if r["direction"] == "inbound"}
            by_key, by_port = {}, {}
            from utils.sysview import CONNECTIONS
            for c in CONNECTIONS.get(max_age=0):
                if not c.pid or not c.laddr:
                    continue
                if c.raddr and (c.laddr.port, c.raddr.ip) in want:
                    by_key[(c.laddr.port, c.raddr.ip)] = c.pid
                elif c.status == "LISTEN" and c.laddr.port in ports:
                    by_port[c.laddr.port] = c.pid
            for r in recs:
                k = (r["direction"], r["local_port"], r["remote_ip"])
                pid = by_key.get((r["local_port"], r["remote_ip"])) if r["direction"] == "outbound" \
                    else by_port.get(r["local_port"])
                # a retransmitted SYN of a socket that is already gone: same connection, same process
                pid = pid or (self._keypid.get(k) if r["direction"] == "outbound" else None)
                if pid:
                    self._keypid[k] = pid
                    r["pid"] = pid
                    if pid not in self._pidinfo:
                        try:
                            pr = psutil.Process(pid)
                            self._pidinfo[pid] = (pr.name(), pr.exe(), pr.username(), pid)
                        except Exception:                            # noqa: BLE001
                            pass
            if len(self._pidinfo) > 2000:
                self._pidinfo.clear()
            if len(self._keypid) > 5000:
                self._keypid.clear()
        except Exception:                                            # noqa: BLE001
            pass
        self._pending.extend(recs)
        del self._pending[:-5000]

    def collect(self) -> list[dict]:
        """One poll: attempts since the last poll as ip_block_hit events (also used by tests)."""
        if not self._entries and not (isinstance(self._backend, WindowsFirewall) and self._sw.has_network_rules()):
            if self._klog:
                self._klog.read()                                     # keep the reader at the end
            self._pending = []
            return []
        self._drain_klog()
        recs, self._pending = self._pending, []
        deltas: dict[tuple, int] = {}
        sw_events = []
        if isinstance(self._backend, WindowsFirewall):
            recs = self._backend.read_hits()
            for r in recs:
                e = self._matcher.match(r["remote_ip"])
                if e and r["direction"] in dirs_of(e["direction"]):
                    r["entry"] = e["ip"]
                    deltas[(e["ip"], r["direction"])] = deltas.get((e["ip"], r["direction"]), 0) + 1
                elif r.get("pid"):
                    sw_events += self._sw.connection_drop(r)
        else:
            # the counters are a subprocess (nft list table / iptables -L): read them when the
            # kernel log said something was dropped, else at most every COUNTER_SECONDS
            now_m = time.monotonic()
            if not recs and now_m - self._last_counters < COUNTER_SECONDS:
                return []
            self._last_counters = now_m
            cur = self._backend.counters()
            if cur is None:
                return []
            for k, n in cur.items():
                prev = self._counts.get(k, 0)
                if n > prev:
                    deltas[k] = n - prev
                self._counts[k] = n
            for r in recs:
                e = self._matcher.match(r["remote_ip"])
                r["entry"] = e["ip"] if e else None
        if not deltas:
            return sw_events

        # who tried: group the attributed records per entry/direction
        groups: dict[tuple, dict] = {}
        for r in recs:
            if not r.get("entry") or (r["entry"], r["direction"]) not in deltas:
                continue
            g = groups.setdefault((r["entry"], r["direction"], r["remote_ip"], r.get("remote_port"),
                                   r.get("local_port"), r.get("protocol"), r.get("uid"), r.get("pid")),
                                  {"n": 0})
            g["n"] += 1
        want_out = {e for (e, d) in deltas if d == "outbound"}
        want_ports = {k[4] for k in groups if k[1] == "inbound" and k[4]}
        by_remote, by_port = self._procs(want_out, want_ports)

        events, now = list(sw_events), _now()
        for (entry, d), total in deltas.items():
            mine = [(k, v["n"]) for k, v in groups.items() if k[0] == entry and k[1] == d]
            if not mine:
                # no log record (Linux without kernel log access): attribute to a socket still trying
                rip = next((ip for ip in by_remote if (self._matcher.match(ip) or {}).get("ip") == entry), None) \
                    if d == "outbound" else None
                mine = [((entry, d, rip or (entry if "/" not in entry else None), None, None, None, None, None), total)]
            logged = sum(n for _, n in mine)
            for i, (k, n) in enumerate(sorted(mine, key=lambda kv: -kv[1])):
                attempts = n if logged >= total else (n + (total - logged) if i == 0 else n)
                _, _, rip, rport, lport, proto, uid, pid = k
                name, exe, user, ppid = ("", "", "", None)
                if pid:
                    name, exe, user, ppid = self._proc_of_pid(pid)
                elif d == "outbound" and rip in by_remote:
                    name, exe, user, ppid = by_remote[rip]
                elif d == "inbound" and lport in by_port:
                    name, exe, user, ppid = by_port[lport]
                if not user and uid is not None:
                    user = self._user_of(uid)
                ent = self._by_ip.get(entry) or {}
                if ent.get("sw"):
                    # address drop that belongs to a software block (Linux): report it against the rule
                    events.append({"category": "software_block_hit", "action": "blocked_connection", "severity": "high",
                                   "timestamp": now, "rule_id": ent["sw"], "remote_ip": rip, "remote_port": rport,
                                   "direction": d, "attempts": int(max(1, attempts)), "process_name": name or None,
                                   "process_executable": exe or None, "process_pid": ppid, "user_name": user or None,
                                   "detail": f"{ent.get('sw_name')}: {d} to {entry} dropped"})
                    continue
                events.append({"category": "ip_block_hit", "action": "blocked", "severity": "medium",
                               "timestamp": now, "block_ip": entry, "remote_ip": rip, "direction": d,
                               "attempts": int(max(1, attempts)), "remote_port": rport, "local_port": lport,
                               "protocol": proto, "process_name": name or None, "process_executable": exe or None,
                               "process_pid": ppid, "user_name": user or None, "backend": self._backend.name})
        return events

    def _verify(self):
        """Something flushed our rules (firewalld reload, iptables -F)? Put them back."""
        if not self._entries:
            return
        try:
            if not self._backend.present():
                print("[ip-block] firewall rules disappeared — re-installing")
                self.apply_list(self._last_args or {"entries": [], "hash": self._hash})
            else:
                try:
                    err, _warn, _fatal = self._backend.available(quick=True)
                except TypeError:
                    err, _warn, _fatal = self._backend.available()
                changed = (err or None) != (self._state.get("error") or None)
                if changed:
                    self._state["error"] = err
                    self._state["enforced"] = bool(self._state.get("rules")) and not err
                    self.request_list()                                  # tell the console now
        except Exception as e:                                           # noqa: BLE001
            print(f"[ip-block] verify error: {e}")

    def _scan_dns(self) -> bool:
        """Reads the machine's DNS cache and remembers the names that match a wildcard pattern with their
        addresses. True when something new has to be blocked. A name stays blocked PATTERN_KEEP seconds after
        it was last seen in the cache."""
        try:
            from collectors import dns_cache
            cache, source = dns_cache.read_cache()
        except Exception as e:                                           # noqa: BLE001
            cache, source = None, f"{type(e).__name__}: {e}"
        now = time.time()
        if cache is None:
            self._pat_error = ("this machine has no readable DNS cache, so the names behind a wildcard are not known here "
                               f"({source}). Windows and Linux with systemd-resolved have one.")
            return False
        self._pat_error = None
        changed = False
        for name, ips in cache.items():
            n = str(name).lower().rstrip(".")
            pat = next((p for p, rx, _d in self._patterns if rx.match(n)), None)
            if not pat:
                continue
            addrs = set()
            for ip in list(ips)[:MAX_ADDRS_PER_DOMAIN]:
                try:
                    a = ipaddress.ip_address(str(ip).split("%")[0])
                except ValueError:
                    continue
                if not (a.is_loopback or a.is_unspecified or a.is_multicast):
                    addrs.add(str(a))
            if not addrs:
                continue
            hit = self._pat_hits.get(n)
            if hit is None and len(self._pat_hits) >= MAX_PATTERN_NAMES:
                continue
            new = hit is None or not addrs <= hit["addresses"] or hit["pattern"] != pat
            if hit is not None:
                addrs |= hit["addresses"]                # an address once seen for the name stays blocked
            if new:
                changed = True
            self._pat_hits[n] = {"addresses": addrs, "pattern": pat, "seen": now}
        live = {p for p, _rx, _d in self._patterns}
        for n in [n for n, h in self._pat_hits.items() if h["pattern"] not in live or now - h["seen"] > PATTERN_KEEP]:
            del self._pat_hits[n]
            changed = True
        return changed

    def _refresh_domains(self):
        """A host name's addresses change: resolve again and re-apply the list only when they did."""
        try:
            changed = False
            for name, st in list(self._domains.items()):
                now_addrs = sorted(str(a) for a in _resolve_name(name))[:MAX_ADDRS_PER_DOMAIN]
                if now_addrs and now_addrs != st.get("addresses"):   # a failed lookup keeps the addresses we have
                    changed = True
            if changed and self._last_args:
                print("[ip-block] a blocked host name resolves to other addresses now - re-applying")
                self.apply_list(self._last_args)
                self.request_list()
        except Exception as e:                                           # noqa: BLE001
            print(f"[ip-block] domain refresh error: {e}")

    def _watch(self):
        last_collect = 0.0
        while not self._stop.is_set():
            try:
                if self._entries:
                    self._drain_klog()                                   # 1 s: attribution while sockets exist
                now = time.time()
                if now - last_collect >= WATCH_SECONDS:
                    last_collect = now
                    for ev in self.collect():
                        self._dispatch(ev, self._mi)
                if now - self._last_verify > VERIFY_SECONDS:
                    self._last_verify = now
                    self._verify()
                if self._patterns and now - self._last_pattern_scan > PATTERN_POLL:
                    self._last_pattern_scan = now
                    if self._scan_dns() and self._last_args:
                        print("[ip-block] this machine looked up a name of a blocked wildcard - re-applying")
                        self.apply_list(self._last_args)
                        self.request_list()
                if self._domains and now - self._last_resolve > DOMAIN_REFRESH:
                    self._last_resolve = now
                    self._refresh_domains()
                if now - self._last_report > REPORT_SECONDS:
                    self.request_list()
            except Exception as e:                                       # noqa: BLE001
                print(f"[ip-block] watch error: {e}")
            self._stop.wait(1.0)

    def start(self):
        self._stop.clear()
        # a previous run that was killed may have left rules: start clean, the list follows
        try:
            self._backend.clear()
            self._sw.cleanup_leftovers()
        except Exception:                                                # noqa: BLE001
            pass
        self._thread = threading.Thread(target=self._watch, daemon=True, name="ip-block")
        self._thread.start()
        threading.Timer(10.0, self.request_list).start()                 # once the broker is connected

    def stop(self):
        self._stop.set()
        try:
            self._backend.clear()                                        # never leave rules behind
        except Exception:                                                # noqa: BLE001
            pass
        try:
            self._sw.stop()                                              # per-program rules, IFEO, exec bits
        except Exception:                                                # noqa: BLE001
            pass
        if self._klog:
            self._klog.close()


_instance: Optional[IpBlockEnforcer] = None


def get_enforcer() -> Optional[IpBlockEnforcer]:
    return _instance


def create(dispatch: Callable, machine_info: dict) -> IpBlockEnforcer:
    global _instance
    _instance = IpBlockEnforcer(dispatch, machine_info)
    return _instance
