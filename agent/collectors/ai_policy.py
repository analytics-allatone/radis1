"""
collectors/ai_policy.py — per-workstation AI policy enforcement (v8.7).

The server compiles one "effective policy" for this machine (AI & Data Flows →
Workstations): a mode, the provider rules with their domains / IP prefixes /
ports, and the programs that may always connect. This module:

  * asks for the policy when the agent connects (an `ai_policy_request` event)
    and receives it as the `ai_policy` command (also pushed on every change);
  * in **enforce** mode, resolves every blocked provider's domains and installs
    OS firewall rules that drop outbound connections to those addresses:
        Windows : netsh advfirewall  (rule group "GuardLynx AI policy")
        Linux   : nftables table `inet guardlynx_ai`  (or iptables chain GUARDLYNX_AI)
    Programs on the allowed list are exempted (Windows: per-program allow rules
    with higher precedence; Linux: by UID of the running process is not
    possible per-program, so allowed programs are honoured by skipping the
    block when such a program owns the connection — reported, not blocked);
  * re-resolves domains every 10 minutes (provider IPs rotate) and re-applies;
  * watches connections: any attempt to a blocked address is reported as an
    `ai_block` event with the process, user, provider and destination —
    action "blocked" in enforce mode, "observed" in observe mode;
  * removes every rule it created on stop, on policy version change, and when
    switching back to observe, so nothing is left behind.

Everything is best-effort and never raises into the agent: a firewall that
cannot be driven is reported back to the server in the command result
(`backend`, `error`, `warnings`) so the console can show it.
"""
from __future__ import annotations

import ipaddress
import os
import platform
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Optional

GROUP = "GuardLynx AI policy"
NFT_TABLE = "guardlynx_ai"
IPT_CHAIN = "GUARDLYNX_AI"
REFRESH_SECONDS = 600
REINSTALL_SECONDS = 6 * 3600       # v8.9: unchanged rules are re-installed (self-heal) this often, not every refresh
WATCH_SECONDS = 2.0
DEFAULT_PORTS = (443, 80)


def _run(cmd: list[str], timeout: float = 20) -> tuple[int, str]:
    try:
        kw = {}
        if sys.platform == "win32":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def resolve_domains(domains: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    """{domain: [ip, …]} for every domain that resolves; wildcards/suffixes are
    resolved as the bare name plus common hosts (api., www.)."""
    out: dict[str, list[str]] = {}
    failed: list[str] = []
    for d in domains:
        d = d.strip().lstrip("*.").lstrip(".")
        if not d:
            continue
        ips: set[str] = set()
        for name in (d, f"api.{d}", f"www.{d}", f"chat.{d}"):
            try:
                for r in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP):
                    ips.add(r[4][0])
            except socket.gaierror:
                continue
        if ips:
            out[d] = sorted(ips)
        else:
            failed.append(d)
    return out, failed


def _prefix_to_network(pre: str) -> Optional[str]:
    """'104.18.' → 104.18.0.0/16, '13.107.42.' → 13.107.42.0/24, '10.0.0.0/8' as is."""
    pre = str(pre).strip()
    try:
        if "/" in pre:
            return str(ipaddress.ip_network(pre, strict=False))
        parts = [p for p in pre.rstrip(".").split(".") if p]
        if not parts or not all(p.isdigit() for p in parts) or len(parts) > 4:
            return None
        bits = 8 * len(parts)
        return str(ipaddress.ip_network(".".join(parts + ["0"] * (4 - len(parts))) + f"/{bits}", strict=False))
    except ValueError:
        return None


# ── firewall back-ends ───────────────────────────────────────────────────
class _Windows:
    name = "windows-firewall"

    def available(self) -> Optional[str]:
        rc, out = _run(["netsh", "advfirewall", "show", "currentprofile"], 15)
        if rc != 0:
            return "Windows Firewall is not reachable (run the agent as a service / administrator)"
        if "OFF" in out.upper().split("STATE")[-1][:40]:
            return "Windows Firewall is turned OFF for the current profile — rules have no effect"
        return None

    def clear(self) -> None:
        # delete every rule in our group (netsh cannot delete by group, so list then delete by name)
        rc, out = _run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all", "dir=out"], 60)
        names = [ln.split(":", 1)[1].strip() for ln in out.splitlines() if ln.strip().startswith("Rule Name:") and GROUP in ln]
        for n in set(names):
            _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={n}"], 20)

    def apply(self, targets: dict[str, list[str]], ports: list[int], allowed: list[str]) -> tuple[int, list[str]]:
        """targets: {provider: [ip,…]}. Returns (rule count, warnings)."""
        self.clear()
        n, warn = 0, []
        # allowed programs: explicit allow rules win over block rules in Windows Firewall
        for prog in allowed:
            path = shutil.which(prog) or prog
            rc, out = _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={GROUP} allow {prog}", "dir=out",
                            "action=allow", f"program={path}", "enable=yes", "profile=any",
                            f"description={GROUP}: program on the workstation allow list"])
            if rc == 0:
                n += 1
            else:
                warn.append(f"allow rule for {prog}: {out.strip()[:120]}")
        for provider, ips in targets.items():
            if not ips:
                continue
            v4 = [i for i in ips if ":" not in i]
            v6 = [i for i in ips if ":" in i]
            for fam, lst in (("v4", v4), ("v6", v6)):
                if not lst:
                    continue
                for chunk in (lst[i:i + 200] for i in range(0, len(lst), 200)):
                    rc, out = _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={GROUP} block {provider} {fam}",
                                    "dir=out", "action=block", "protocol=TCP", f"remoteip={','.join(chunk)}",
                                    f"remoteport={','.join(str(p) for p in ports)}", "enable=yes", "profile=any",
                                    f"description={GROUP}: {provider} is blocked by the GuardLynx workstation policy"])
                    if rc == 0:
                        n += 1
                    else:
                        warn.append(f"{provider}: {out.strip()[:120]}")
        # dropped-packet logging lets us report what the block rules stopped
        _run(["netsh", "advfirewall", "set", "allprofiles", "logging", "droppedconnections", "enable"], 15)
        return n, warn

    LOG = os.path.expandvars(r"%SystemRoot%\\System32\\LogFiles\\Firewall\\pfirewall.log")

    def counters(self) -> dict[str, int]:
        """{dst ip: drops} parsed from pfirewall.log (DROP lines, outbound TCP).
        v8.9: incremental — only the bytes appended since the previous call are
        parsed (the first call seeds from the last 512 KB); re-reading half a
        megabyte every 10 s was a steady Windows cost."""
        totals = getattr(self, "_totals", None)
        if totals is None:
            totals = self._totals = {}
            self._log_pos = None
        try:
            size = os.path.getsize(self.LOG)
        except OSError:
            return dict(totals)
        if self._log_pos is None:
            self._log_pos = max(0, size - 512_000)
        elif size < self._log_pos:                          # rotated / truncated
            self._log_pos = 0
        if size == self._log_pos:
            return dict(totals)
        try:
            with open(self.LOG, "r", errors="ignore") as f:
                f.seek(self._log_pos)
                data = f.read(4_000_000)
                self._log_pos = f.tell()
        except OSError:
            return dict(totals)
        for ln in data.splitlines():
            p = ln.split()
            if len(p) > 8 and p[2] == "DROP" and p[3] == "TCP" and p[-1] == "SEND":
                totals[p[5]] = totals.get(p[5], 0) + 1
        return dict(totals)


class _Nftables:
    name = "nftables"

    def available(self) -> Optional[str]:
        if not shutil.which("nft"):
            return "nft not installed"
        rc, out = _run(["nft", "list", "tables"], 10)
        return None if rc == 0 else f"nft cannot run ({out.strip()[:100]}) — the agent must run as root"

    def clear(self) -> None:
        _run(["nft", "delete", "table", "inet", NFT_TABLE], 10)

    def apply(self, targets, ports, allowed) -> tuple[int, list[str]]:
        self.clear()
        v4 = sorted({i for ips in targets.values() for i in ips if ":" not in i})
        v6 = sorted({i for ips in targets.values() for i in ips if ":" in i})
        if not v4 and not v6:
            return 0, []
        plist = ", ".join(str(p) for p in ports)
        lines = [f"table inet {NFT_TABLE} {{", "  chain output { type filter hook output priority 0; policy accept;"]
        n = 0
        for prov, ips in targets.items():
            for ip in ips:
                fam = "ip6" if ":" in ip else "ip"
                lines.append(f"    {fam} daddr {ip} tcp dport {{ {plist} }} counter reject with tcp reset comment \"{GROUP}|{prov}|{ip}\"")
                n += 1
        lines += ["  }", "}"]
        rc, out = self._apply_script("\n".join(lines))
        if rc != 0:
            return 0, [f"nft: {out.strip()[:160]}"]
        return n, ([f"allowed programs ({', '.join(allowed)}) cannot be exempted per program on Linux — their attempts are reported, not exempted"] if allowed else [])

    def counters(self) -> dict[str, int]:
        """{ip: packets dropped} from the rule counters."""
        rc, out = _run(["nft", "list", "table", "inet", NFT_TABLE], 10)
        res: dict[str, int] = {}
        if rc != 0:
            return res
        import re as _re
        for m in _re.finditer(r"counter packets (\d+) bytes \d+ reject[^\n]*comment \"[^|]*\|[^|]*\|([^\"]+)\"", out):
            res[m.group(2)] = int(m.group(1))
        return res

    @staticmethod
    def _apply_script(script: str) -> tuple[int, str]:
        try:
            p = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=20)
            return p.returncode, (p.stdout or "") + (p.stderr or "")
        except (OSError, subprocess.TimeoutExpired) as e:
            return 1, str(e)


class _Iptables:
    name = "iptables"

    def available(self) -> Optional[str]:
        if not shutil.which("iptables"):
            return "iptables not installed"
        rc, out = _run(["iptables", "-S", "OUTPUT"], 10)
        return None if rc == 0 else f"iptables cannot run ({out.strip()[:100]}) — the agent must run as root"

    def clear(self) -> None:
        for ipt in ("iptables", "ip6tables"):
            if shutil.which(ipt):
                _run([ipt, "-D", "OUTPUT", "-j", IPT_CHAIN], 10)
                _run([ipt, "-F", IPT_CHAIN], 10)
                _run([ipt, "-X", IPT_CHAIN], 10)

    def apply(self, targets, ports, allowed) -> tuple[int, list[str]]:
        self.clear()
        n, warn = 0, []
        for ipt, fam in (("iptables", 4), ("ip6tables", 6)):
            if not shutil.which(ipt):
                continue
            ips = sorted({i for v in targets.values() for i in v if (":" in i) == (fam == 6)})
            if not ips:
                continue
            _run([ipt, "-N", IPT_CHAIN], 10)
            _run([ipt, "-I", "OUTPUT", "-j", IPT_CHAIN], 10)
            for ip in ips:
                rc, out = _run([ipt, "-A", IPT_CHAIN, "-d", ip, "-p", "tcp", "-m", "multiport", "--dports",
                                ",".join(str(p) for p in ports), "-m", "comment", "--comment", GROUP, "-j", "REJECT"], 10)
                if rc == 0:
                    n += 1
                else:
                    warn.append(f"{ip}: {out.strip()[:100]}")
        if allowed:
            warn.append(f"allowed programs ({', '.join(allowed)}) cannot be exempted per program on Linux — their attempts are reported, not exempted")
        return n, warn

    def counters(self) -> dict[str, int]:
        res: dict[str, int] = {}
        for ipt in ("iptables", "ip6tables"):
            if not shutil.which(ipt):
                continue
            rc, out = _run([ipt, "-L", IPT_CHAIN, "-v", "-n", "-x"], 10)
            if rc != 0:
                continue
            for ln in out.splitlines():
                parts = ln.split()
                if len(parts) > 8 and parts[2] == "REJECT":
                    try:
                        res[parts[8]] = int(parts[0])
                    except ValueError:
                        pass
        return res


def pick_backend():
    if sys.platform == "win32":
        return _Windows()
    for b in (_Nftables(), _Iptables()):
        if b.available() is None:
            return b
    return _Nftables() if shutil.which("nft") else _Iptables()


# ── the collector ────────────────────────────────────────────────────────
class AiPolicyEnforcer:
    """Holds the current policy, drives the firewall, watches for attempts."""

    def __init__(self, dispatch: Callable, machine_info: dict):
        self._dispatch = dispatch
        self._mi = machine_info
        self._policy: Optional[dict] = None
        self._targets: dict[str, list[str]] = {}          # provider -> ips
        self._ip_provider: dict[str, str] = {}
        self._ports: list[int] = list(DEFAULT_PORTS)
        self._backend = pick_backend()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._seen: dict[tuple, float] = {}
        self._counts: dict[str, int] = {}
        self._recent_pids: dict[str, tuple] = {}         # ip -> (name, exe, user) seen trying recently
        self._applied_at = 0.0
        self._enforcing = False
        self._provider_memo: dict = {}
        self.watch_seconds = WATCH_SECONDS
        self.counter_seconds = WATCH_SECONDS
        try:
            from config.perf import settings
            st = settings()
            self.watch_seconds = st["AI_POLICY_WATCH_SECONDS"]
            self.counter_seconds = st["AI_POLICY_COUNTER_SECONDS"]
        except Exception:                                  # noqa: BLE001
            pass

    # policy from the server ----------------------------------------------
    def request_policy(self):
        """Ask the server for the policy (answered with an `ai_policy` command)."""
        self._dispatch({"category": "ai_policy_request", "version": (self._policy or {}).get("version", 0),
                        "timestamp": datetime.now(timezone.utc).isoformat()}, self._mi)

    def apply_policy(self, policy: dict) -> dict:
        """Command handler: install (or remove) rules and report what happened."""
        with self._lock:
            self._policy = policy
            mode = policy.get("mode", "observe")
            rules = [r for r in policy.get("rules", []) if r.get("policy") == "block"]
            ports = sorted({int(p) for r in rules for p in (r.get("ports") or []) if str(p).isdigit()} | set(DEFAULT_PORTS))
            self._ports = ports
            targets: dict[str, list[str]] = {}
            resolved, failed = {}, []
            for r in rules:
                res, bad = resolve_domains(r.get("domains") or [])
                failed += bad
                ips = sorted({ip for v in res.values() for ip in v})
                for pre in r.get("ip_prefixes") or []:           # "104.18." style prefixes become ranges
                    net = _prefix_to_network(pre)
                    if net:
                        ips.append(net)
                targets[r["provider"]] = ips
                resolved[r["provider"]] = len(ips)
            self._targets = targets
            self._ip_provider = {ip.split("/")[0]: prov for prov, ips in targets.items() for ip in ips}
            result = {"success": True, "version": policy.get("version"), "mode": mode, "backend": self._backend.name,
                      "resolved": resolved, "rules": 0, "warnings": []}
            if failed:
                result["warnings"].append(f"could not resolve: {', '.join(sorted(set(failed))[:10])}")
            # v8.9: the 10-minute re-resolve only touches the firewall when something changed.
            # On Windows every apply is a burst of netsh calls (list all rules, delete, add per
            # provider/family/chunk) — several seconds of CPU — and provider IPs rarely rotate.
            key = (mode, tuple(sorted((prov, tuple(ips)) for prov, ips in targets.items())), tuple(ports),
                   tuple(sorted(policy.get("allowed_processes") or [])))
            if (key == getattr(self, "_installed_key", None) and not failed
                    and time.time() - getattr(self, "_installed_at", 0) < REINSTALL_SECONDS):
                result["rules"] = getattr(self, "_installed_rules", 0)
                result["unchanged"] = True
                self._applied_at = time.time()
                return result
            if mode == "enforce" and targets:
                problem = self._backend.available()
                if problem:
                    result.update(success=False, error=problem)
                    self._enforcing = False
                else:
                    try:
                        n, warn = self._backend.apply(targets, ports, policy.get("allowed_processes") or [])
                        result["rules"] = n; result["warnings"] += warn
                        self._enforcing = n > 0
                        if n == 0 and targets:
                            result.update(success=False, error="no firewall rule could be installed")
                    except Exception as e:                        # noqa: BLE001
                        result.update(success=False, error=f"{type(e).__name__}: {e}")
                        self._enforcing = False
            else:
                try:
                    self._backend.clear()
                except Exception:                                 # noqa: BLE001
                    pass
                self._enforcing = False
            self._applied_at = time.time()
            self._counts = {}
            self._installed_key = key if result.get("success") else None
            self._installed_rules = result["rules"]
            self._installed_at = time.time()
            print(f"[ai-policy] v{policy.get('version')} {mode}: {len(targets)} blocked provider(s), "
                  f"{result['rules']} firewall rule(s) via {self._backend.name}"
                  + (f" — {result['error']}" if result.get("error") else ""))
            return result

    def status(self) -> dict:
        p = self._policy or {}
        return {"version": p.get("version", 0), "mode": p.get("mode", "observe"), "enforcing": self._enforcing,
                "backend": self._backend.name, "blocked_providers": list(self._targets),
                "applied_at": datetime.fromtimestamp(self._applied_at, timezone.utc).isoformat() if self._applied_at else None}

    # watching -------------------------------------------------------------
    def _watch(self):
        """Every `watch_seconds`: re-resolve provider IPs when due, read the
        firewall drop counters (enforce; at most every `counter_seconds`), and
        in observe mode look for connections to blocked providers.

        Observe mode reads the connection table from the shared snapshot the
        network collector also uses (utils.sysview.CONNECTIONS), and process
        details from the shared PID cache — no second net_connections() walk
        and no per-connection process open."""
        from utils.sysview import CONNECTIONS, PROCESSES
        from utils import agent_perf
        last_counters = 0.0
        while not self._stop.is_set():
            try:
                if self._policy and time.time() - self._applied_at > REFRESH_SECONDS and self._targets:
                    self.apply_policy(self._policy)                      # re-resolve rotating provider IPs
                if (self._enforcing and hasattr(self._backend, "counters")
                        and time.monotonic() - last_counters >= agent_perf.knob("AI_POLICY_COUNTER_SECONDS",
                                                                                self.counter_seconds)):
                    last_counters = time.monotonic()
                    cur = self._backend.counters()
                    now = time.time()
                    for ip, n in cur.items():
                        prev = self._counts.get(ip, 0)
                        if n > prev:
                            self._counts[ip] = n
                            prov = self._provider_for(ip)
                            if not prov:
                                continue
                            # the connection is already gone; best effort to find the program that tried
                            name, exe, user = self._last_process_for(ip)
                            self._dispatch({"category": "ai_block", "action": "blocked", "process_name": name,
                                            "process_executable": exe, "user_name": user, "provider_name": prov,
                                            "remote_host": "", "remote_ip": ip, "remote_port": None, "attempts": n - prev,
                                            "policy_version": (self._policy or {}).get("version"), "severity": "high",
                                            "timestamp": datetime.now(timezone.utc).isoformat()}, self._mi)
                if self._ip_provider and not self._enforcing:
                    now = time.time()
                    # read the network collector's table; never force a walk of our own
                    # (it backs off while the table is unchanged — then nothing new can be here either)
                    for c in CONNECTIONS.get(max_age=max(self.watch_seconds * 0.75,
                                                         agent_perf.knob("NETWORK_IDLE_MAX_SECONDS", 10.0))):
                        if not c.raddr or c.status not in ("SYN_SENT", "ESTABLISHED"):
                            continue
                        if c.raddr.port not in self._ports:          # cheap test first
                            continue
                        prov = self._provider_cached(c.raddr.ip)
                        if not prov:
                            continue
                        key = (c.pid, c.raddr.ip, c.raddr.port)
                        if now - self._seen.get(key, 0) < 60:
                            continue
                        self._seen[key] = now
                        name, exe, user = "", "", ""
                        if c.pid:
                            info = PROCESSES.get(c.pid) or {}
                            name, exe, user = info.get("name", ""), info.get("exe", ""), info.get("username", "")
                        allowed = any(a and (a == name.lower() or a == os.path.basename(exe).lower()) for a in
                                      ((self._policy or {}).get("allowed_processes") or []))
                        action = "blocked" if (self._enforcing and not allowed) else "observed"
                        self._dispatch({"category": "ai_block", "action": action, "process_name": name,
                                        "process_executable": exe, "user_name": user, "provider_name": prov,
                                        "remote_host": "", "remote_ip": c.raddr.ip, "remote_port": c.raddr.port,
                                        "policy_version": (self._policy or {}).get("version"),
                                        "severity": "high" if action == "blocked" else "medium",
                                        "timestamp": datetime.now(timezone.utc).isoformat()}, self._mi)
                    if len(self._seen) > 5000:
                        self._seen = {k: v for k, v in self._seen.items() if now - v < 60}
            except Exception as e:                                        # noqa: BLE001
                print(f"[ai-policy] watch error: {e}")
            self._stop.wait(agent_perf.knob("AI_POLICY_WATCH_SECONDS", self.watch_seconds))

    def _provider_cached(self, ip: str) -> Optional[str]:
        """_provider_for() memoised per policy (it walks every CIDR of every
        provider for an address that is not listed exactly)."""
        memo = self._provider_memo
        if memo.get("_targets_id") != id(self._targets):
            memo.clear()
            memo["_targets_id"] = id(self._targets)
        if ip not in memo:
            if len(memo) > 20000:
                memo.clear()
                memo["_targets_id"] = id(self._targets)
            memo[ip] = self._provider_for(ip)
        return memo[ip]

    def _last_process_for(self, ip: str) -> tuple[str, str, str]:
        """A rejected connect leaves no socket, so sample the table quickly for a
        process with a socket to that address; else what we saw last."""
        try:
            import psutil
            from utils.sysview import CONNECTIONS, PROCESSES
            for c in CONNECTIONS.get(max_age=0.5):
                if c.raddr and c.raddr.ip == ip and c.pid:
                    info = PROCESSES.get(c.pid)
                    if info is None:
                        raise psutil.NoSuchProcess(c.pid)
                    t = (info["name"], info["exe"], info["username"])
                    self._recent_pids[ip] = t
                    return t
        except Exception:                                             # noqa: BLE001
            pass
        return self._recent_pids.get(ip, ("", "", ""))

    def _provider_for(self, ip: str) -> Optional[str]:
        if ip in self._ip_provider:
            return self._ip_provider[ip]
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for prov, ips in self._targets.items():
            for e in ips:
                if "/" in e:
                    try:
                        if a in ipaddress.ip_network(e, strict=False):
                            return prov
                    except ValueError:
                        continue
        return None

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._watch, daemon=True, name="ai-policy")
        self._thread.start()
        # ask for the policy shortly after start, once the broker connection is up
        threading.Timer(8.0, self.request_policy).start()

    def stop(self):
        self._stop.set()
        try:
            self._backend.clear()                      # never leave rules behind
        except Exception:                              # noqa: BLE001
            pass


_instance: Optional[AiPolicyEnforcer] = None


def get_enforcer() -> Optional[AiPolicyEnforcer]:
    return _instance


def create(dispatch: Callable, machine_info: dict) -> AiPolicyEnforcer:
    global _instance
    _instance = AiPolicyEnforcer(dispatch, machine_info)
    return _instance
