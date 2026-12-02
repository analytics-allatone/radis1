"""collectors/host_isolation.py - isolate this endpoint from the network (v9.19.0).

The console command `isolate_host` cuts all of this machine's network traffic EXCEPT the channel it needs to stay
under RADIS control, so a compromised host can be contained in one click and released the same way.

    args = {"mode": "isolate" | "release" | "status",
            "allow": ["10.0.0.5", "192.168.1.0/24", ...],   # extra addresses to keep reachable (optional)
            "auto_release_minutes": 240,                      # release by itself after N minutes (optional safety net)
            "reason": "..."}

What is always kept reachable, so isolation can never lock the console out:
  * loopback,
  * the MQTT broker / RADIS server the agent talks to (config.unique_info.SERVER_IP, resolved to every IP),
  * DNS and DHCP, so the broker's name keeps resolving,
  * anything named in `allow`.

Linux: an nftables table `inet guardlynx_isolation` (policy drop on input, output and forward; accept loopback, DNS,
DHCP, ICMP and the kept addresses - NOT "established", so connections that were already open die too), or iptables
when nft is not present. Windows: block rules for every remote address except the kept ones (a block rule wins over
any allow rule); the machine's default firewall policy is not changed, and release deletes the rules. Windows
Firewall must be on, otherwise isolation is refused. Isolation is also refused when the server's address cannot be
worked out, because the console could then never release the machine.

Safety: the agent itself and PID 1 are never touched - only the firewall is changed, no process is killed. A state
file next to the agent lets a restart re-apply isolation. If
`auto_release_minutes` is set, the host releases itself then, so a mistaken isolation heals on its own.

Everything runs through the injectable `_run`, so the exact firewall commands are unit-tested without touching a
real firewall. This module has NOT been run against a real Windows or Linux firewall here; see the release notes.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from utils.commands import register

IS_WIN = sys.platform == "win32"
TABLE = "guardlynx_isolation"
WIN_RULE_PREFIX = "GuardLynx isolation"
STATE_NAME = "host_isolation_state.json"
RUN_TIMEOUT = 25.0


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _run(cmd: list[str], timeout: float = RUN_TIMEOUT, input_text: Optional[str] = None) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WIN else 0)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, f"{cmd[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, f"{cmd[0]}: timed out"
    except Exception as e:  # noqa: BLE001
        return 1, f"{cmd[0]}: {e}"


def _state_path() -> str:
    base = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
    return os.path.join(base, STATE_NAME)


def _resolve(host: str) -> set:
    out = set()
    if not host:
        return out
    try:
        out.add(str(ipaddress.ip_address(host.strip("[]"))))
        return out
    except ValueError:
        pass
    try:
        for r in socket.getaddrinfo(host, None):
            ip = r[4][0].split("%")[0]
            try:
                out.add(str(ipaddress.ip_address(ip)))
            except ValueError:
                continue
    except (socket.gaierror, UnicodeError, OSError):
        pass
    return out


def _broker_ips() -> set:
    try:
        from config.unique_info import SERVER_IP
    except Exception:  # noqa: BLE001
        SERVER_IP = os.getenv("SERVER_IP") or os.getenv("MQTT_HOST")
    out = set()
    if SERVER_IP:
        out |= _resolve(SERVER_IP)
    # the server may also be reached over HTTP for enrollment / scripts
    for env in ("PUBLIC_BASE_URL", "TENANT_PUBLIC_BASE"):
        v = os.getenv(env) or ""
        if "://" in v:
            out |= _resolve(v.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0])
    return out


def _dns_ips() -> set:
    """The resolvers in /etc/resolv.conf, so the broker's name keeps resolving while isolated."""
    out = set()
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                if line.strip().startswith("nameserver"):
                    parts = line.split()
                    if len(parts) > 1:
                        try:
                            out.add(str(ipaddress.ip_address(parts[1])))
                        except ValueError:
                            continue
    except OSError:
        pass
    return out


def _clean_allow(allow) -> list[str]:
    out = []
    for a in allow or []:
        a = str(a).strip()
        try:
            out.append(str(ipaddress.ip_network(a, strict=False)) if "/" in a else str(ipaddress.ip_address(a.strip("[]"))))
        except ValueError:
            continue
    return out


def keep_addresses(extra_allow=None) -> dict:
    """The addresses isolation keeps reachable, grouped by why. Pure (resolves names, runs nothing)."""
    broker = _broker_ips()
    dns = _dns_ips() if not IS_WIN else set()
    allow = _clean_allow(extra_allow)
    return {"broker": sorted(broker), "dns": sorted(dns), "allow": allow,
            "all": sorted(broker | dns | {a for a in allow if "/" not in a}) + [a for a in allow if "/" in a]}


def _fam(addr: str) -> int:
    base = addr.split("/", 1)[0]
    try:
        return ipaddress.ip_address(base).version
    except ValueError:
        return 4


# ── Linux firewall ───────────────────────────────────────────────────────────
class LinuxFirewall:
    """No "established connections" rule on purpose: a connection the attacker already holds must die too. Replies
    from the kept addresses are accepted because those addresses are accepted in both directions."""

    def __init__(self, runner: Callable = _run):
        self.run = runner

    def _has_nft(self) -> bool:
        return self.run(["nft", "--version"])[0] == 0

    def isolate(self, keep: list[str]) -> tuple[bool, list[str], Optional[str]]:
        if self._has_nft():
            return self._nft_isolate(keep)
        return self._ipt_isolate(keep)

    def release(self) -> tuple[bool, list[str], Optional[str]]:
        applied, err = [], None
        if self._has_nft():
            cmd = ["nft", "delete", "table", "inet", TABLE]
            rc, out = self.run(cmd)
            applied.append(" ".join(cmd))
            if rc != 0 and "No such file" not in out and "does not exist" not in out:
                err = out.strip()
        else:
            for argv in self._ipt_release_cmds():
                self.run(argv)
                applied.append(" ".join(argv))
        return err is None, applied, err

    @staticmethod
    def nft_ruleset(keep: list[str]) -> str:
        v4 = [a for a in keep if _fam(a) == 4]
        v6 = [a for a in keep if _fam(a) == 6]

        def chain(name: str, lo: str, peer: str, dns: str) -> list[str]:
            out = [f"  chain {name} {{", f"    type filter hook {name} priority -300; policy drop;"]
            if lo:
                out.append(f"    {lo} accept;")
            if dns:
                out.append(f"    {dns}")
            if name != "forward":
                out.append("    ip protocol icmp accept; ip6 nexthdr icmpv6 accept;")
            for fam, addrs in (("ip", v4), ("ip6", v6)):
                if addrs:
                    sides = ("saddr", "daddr") if name == "forward" else (peer,)
                    for side in sides:
                        out.append(f"    {fam} {side} {{ " + ", ".join(addrs) + " } accept;")
            return out + ["  }"]
        lines = [f"table inet {TABLE} {{"]
        lines += chain("input", "iif lo", "saddr", "udp sport { 53, 67, 68 } accept; tcp sport 53 accept;")
        lines += chain("output", "oif lo", "daddr", "udp dport { 53, 67, 68 } accept; tcp dport 53 accept;")
        lines += chain("forward", "", "", "")           # containers / routed traffic through this host stop too
        return "\n".join(lines + ["}"]) + "\n"

    def _nft_isolate(self, keep: list[str]) -> tuple[bool, list[str], Optional[str]]:
        self.run(["nft", "delete", "table", "inet", TABLE])          # start clean (ignore "not found")
        rc, out = self.run(["nft", "-f", "-"], input_text=self.nft_ruleset(keep))
        return rc == 0, ["nft -f - (table inet %s)" % TABLE], (None if rc == 0 else out.strip() or "nft refused the ruleset")

    def _ipt_isolate(self, keep: list[str]) -> tuple[bool, list[str], Optional[str]]:
        applied, err = [], None
        for ipt in ("iptables", "ip6tables"):
            v = 4 if ipt == "iptables" else 6
            mine = [a for a in keep if _fam(a) == v]
            cmds = [[ipt, "-N", TABLE], [ipt, "-F", TABLE],
                    [ipt, "-A", TABLE, "-i", "lo", "-j", "ACCEPT"], [ipt, "-A", TABLE, "-o", "lo", "-j", "ACCEPT"],
                    [ipt, "-A", TABLE, "-p", "icmp" if v == 4 else "icmpv6", "-j", "ACCEPT"]]
            for a in mine:
                cmds.append([ipt, "-A", TABLE, "-s", a, "-j", "ACCEPT"])
                cmds.append([ipt, "-A", TABLE, "-d", a, "-j", "ACCEPT"])
            for flag in ("--dport", "--sport"):
                cmds.append([ipt, "-A", TABLE, "-p", "udp", "-m", "multiport", flag, "53,67,68", "-j", "ACCEPT"])
                cmds.append([ipt, "-A", TABLE, "-p", "tcp", flag, "53", "-j", "ACCEPT"])
            cmds.append([ipt, "-A", TABLE, "-j", "DROP"])
            # hook it in front of INPUT, OUTPUT and FORWARD (insert once; -D first to avoid duplicates)
            for chain in ("INPUT", "OUTPUT", "FORWARD"):
                self.run([ipt, "-D", chain, "-j", TABLE])
                cmds.append([ipt, "-I", chain, "1", "-j", TABLE])
            for argv in cmds:
                rc, out = self.run(argv)
                applied.append(" ".join(argv))
                if rc != 0 and "-N" not in argv:
                    if ipt == "ip6tables" and rc == 127:
                        break                                  # no IPv6 tooling on this host: nothing to do for v6
                    err = out.strip() or f"{ipt} refused a rule"
        return err is None, applied, err

    def _ipt_release_cmds(self) -> list[list[str]]:
        out = []
        for ipt in ("iptables", "ip6tables"):
            for chain in ("INPUT", "OUTPUT", "FORWARD"):
                out.append([ipt, "-D", chain, "-j", TABLE])
            out += [[ipt, "-F", TABLE], [ipt, "-X", TABLE]]
        return out

    def status(self) -> bool:
        if self._has_nft():
            return self.run(["nft", "list", "table", "inet", TABLE])[0] == 0
        return self.run(["iptables", "-L", TABLE, "-n"])[0] == 0


# ── Windows firewall ─────────────────────────────────────────────────────────
def complement_ranges(keep: list[str], version: int) -> list[str]:
    """Every address of the family EXCEPT the kept ones and loopback, as "first-last" ranges (what a block rule's
    remoteip takes). Pure."""
    cls = ipaddress.IPv4Network if version == 4 else ipaddress.IPv6Network
    nets = [ipaddress.ip_network("127.0.0.0/8" if version == 4 else "::1/128")]
    for a in keep:
        if _fam(a) == version:
            nets.append(ipaddress.ip_network(a, strict=False))
    top = int(cls("0.0.0.0/0" if version == 4 else "::/0").broadcast_address)
    conv = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    out, cur = [], 0
    for n in sorted(ipaddress.collapse_addresses(nets), key=lambda x: int(x.network_address)):
        lo, hi = int(n.network_address), int(n.broadcast_address)
        if lo > cur:
            out.append(f"{conv(cur)}-{conv(lo - 1)}")
        cur = max(cur, hi + 1)
    if cur <= top:
        out.append(f"{conv(cur)}-{conv(top)}")
    return out


class WindowsFirewall:
    """Block rules (which win over every allow rule on Windows) for all remote addresses except the kept ones. The
    default policy of the machine is not changed, so release is just "delete our rules". DNS and DHCP stay open
    (UDP 53/67/68, TCP 53 is closed), ICMP stays open. Windows Firewall must be ON for the rules to be enforced."""
    UDP_PORTS = "0-52,54-66,69-65535"
    OTHER_PROTOCOLS = ("47", "50", "51")          # GRE, ESP, AH - tunnels

    def __init__(self, runner: Callable = _run):
        self.run = runner

    def rules(self, keep: list[str]) -> list[list[str]]:
        remote = ",".join(complement_ranges(keep, 4) + complement_ranges(keep, 6))
        out = []
        for direction in ("in", "out"):
            base = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={WIN_RULE_PREFIX}", f"dir={direction}",
                    "action=block", "profile=any", "enable=yes", "remoteip=" + remote]
            out.append(base + ["protocol=TCP"])
            out.append(base + ["protocol=UDP", "remoteport=" + self.UDP_PORTS])
            out += [base + [f"protocol={n}"] for n in self.OTHER_PROTOCOLS]
        return out

    def firewall_off(self) -> bool:
        rc, out = self.run(["netsh", "advfirewall", "show", "allprofiles", "state"])
        return rc == 0 and "OFF" in out.upper().split()

    def isolate(self, keep: list[str]) -> tuple[bool, list[str], Optional[str]]:
        if self.firewall_off():
            return False, [], "Windows Firewall is turned off on this machine, so isolation rules would not be enforced. Turn it on and isolate again."
        applied, err = [], None
        self.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={WIN_RULE_PREFIX}"])
        for argv in self.rules(keep):
            rc, out = self.run(argv)
            applied.append(" ".join(argv[:8]) + " " + argv[-1])
            if rc != 0:
                err = out.strip() or "netsh refused a block rule"
                break
        if err:                                             # half an isolation is worse than none: take it back
            self.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={WIN_RULE_PREFIX}"])
        return err is None, applied, err

    def release(self) -> tuple[bool, list[str], Optional[str]]:
        argv = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={WIN_RULE_PREFIX}"]
        self.run(argv)
        still = self.status()
        return not still, [" ".join(argv)], ("the isolation rules are still present" if still else None)

    def status(self) -> bool:
        rc, out = self.run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={WIN_RULE_PREFIX}"])
        return rc == 0 and WIN_RULE_PREFIX.lower() in out.lower()


def _backend(runner: Callable = _run):
    return WindowsFirewall(runner) if IS_WIN else LinuxFirewall(runner)


# ── state + the auto-release safety timer ────────────────────────────────────
def _read_state() -> dict:
    try:
        with open(_state_path()) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _write_state(d: Optional[dict]) -> None:
    try:
        if d is None:
            if os.path.exists(_state_path()):
                os.remove(_state_path())
        else:
            with open(_state_path(), "w") as f:
                json.dump(d, f)
    except OSError:
        pass


_timer: Optional[threading.Timer] = None


def _arm_auto_release(minutes: Optional[int]) -> Optional[str]:
    global _timer
    if _timer is not None:
        _timer.cancel()
        _timer = None
    if not minutes or minutes <= 0:
        return None

    def go():
        try:
            isolate_host({"mode": "release", "reason": "auto-release timer"})
        except Exception:  # noqa: BLE001
            pass
    _timer = threading.Timer(minutes * 60, go)
    _timer.daemon = True
    _timer.start()
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()


# ── the command ──────────────────────────────────────────────────────────────
def isolate_host(args: dict, runner: Callable = _run) -> dict:
    """Console command `isolate_host`. See the module docstring."""
    args = args or {}
    mode = (args.get("mode") or "isolate").lower()
    fw = _backend(runner)
    if mode == "status":
        st = _read_state()
        return {"isolated": fw.status(), "mode": "status", "recorded": bool(st.get("isolated")), "allowed": st.get("allowed"),
                "auto_release_at": st.get("auto_release_at"), "at": _now()}
    if mode == "release":
        global _timer
        if _timer is not None:
            _timer.cancel()
            _timer = None
        ok, applied, err = fw.release()
        _write_state(None)
        return {"isolated": False if ok else fw.status(), "mode": "release", "ok": ok, "applied": applied, "error": err,
                "reason": args.get("reason"), "at": _now()}
    if mode != "isolate":
        return {"ok": False, "error": f"unknown mode {mode!r} (isolate, release or status)", "at": _now()}
    keep = keep_addresses(args.get("allow"))
    if not keep["broker"]:
        # without the server's address in the kept set the agent would cut itself off and Release could never arrive
        return {"isolated": fw.status(), "mode": "isolate", "ok": False, "allowed": keep, "applied": [],
                "error": "the address of the RADIS server could not be worked out on this machine, so isolating it would lock the console out; nothing was changed",
                "auto_release_at": None, "reason": args.get("reason"), "at": _now()}
    ok, applied, err = fw.isolate(keep["all"])
    auto_at = _arm_auto_release(args.get("auto_release_minutes")) if ok else None
    _write_state({"isolated": ok, "allowed": keep, "reason": args.get("reason"), "auto_release_at": auto_at, "at": _now()} if ok else None)
    return {"isolated": ok, "mode": "isolate", "ok": ok, "allowed": keep, "applied": applied, "error": err,
            "auto_release_at": auto_at, "reason": args.get("reason"), "at": _now()}


def reapply_on_start(runner: Callable = _run) -> None:
    """If the agent restarts while isolated, put the firewall back and keep the auto-release promise: past its time
    the host is released, otherwise the timer is armed for what is left."""
    st = _read_state()
    if not st.get("isolated"):
        return
    try:
        at = st.get("auto_release_at")
        left = (datetime.fromisoformat(at) - datetime.now(timezone.utc)).total_seconds() / 60 if at else None
        if left is not None and left <= 0:
            isolate_host({"mode": "release", "reason": "auto-release time passed while the agent was down"}, runner)
            return
        _backend(runner).isolate((st.get("allowed") or {}).get("all") or [])
        if left is not None:
            _arm_auto_release(left)
    except Exception:  # noqa: BLE001
        pass


register("isolate_host", isolate_host)
