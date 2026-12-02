import re
import time
import socket
import ipaddress
import threading
from typing import Callable, Dict, Tuple, Optional

import psutil

from utils.sysview import CONNECTIONS, PROCESSES
from utils import agent_perf

# Importing the brand new flattened schema
from schema.network_schema import NetworkEvent, EventCategory, EventOutcome, Severity

# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────

WELL_KNOWN_PORTS = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet",
    25: "smtp", 53: "dns", 67: "dhcp", 68: "dhcp",
    80: "http", 110: "pop3", 143: "imap", 443: "https",
    445: "smb", 465: "smtps", 587: "smtp-tls",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc",
    6379: "redis", 8080: "http-alt", 8443: "https-alt",
    27017: "mongodb", 9200: "elasticsearch",
}

SUSPICIOUS_PORTS = {4444, 4445, 1337, 31337, 8888, 9999, 6666, 6667, 12345}

PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]


def is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in PRIVATE_NETWORKS)
    except ValueError:
        return False


def protocol_for_port(port: int) -> str:
    return WELL_KNOWN_PORTS.get(port, "unknown")


def severity_for_connection(dst_ip: str, dst_port: int) -> str:
    if dst_port in SUSPICIOUS_PORTS:
        return Severity.CRITICAL
    if not is_private_ip(dst_ip) and dst_port in {22, 3389, 445, 5900}:
        return Severity.HIGH
    if dst_port in {4444, 31337}:
        return Severity.CRITICAL
    if not is_private_ip(dst_ip) and dst_port in {23, 21}:
        return Severity.MEDIUM
    return Severity.INFO


# A bandwidth spike is > 1 MB in one 2-second poll (the original cadence). With
# another interval the threshold scales, so the same RATE (500 KB/s) triggers it.
BANDWIDTH_SPIKE_BYTES = 1_000_000
BANDWIDTH_REFERENCE_SECONDS = 2.0


class NetworkCollector:
    """
    Polls the connection table to detect connection lifecycle events.
    Tracks per-NIC byte/packet counters for bandwidth anomaly detection.
    Maps everything to a strictly flattened NetworkEvent.

    The table comes from utils.sysview.CONNECTIONS — one shared
    net_connections("inet") snapshot that the AI-policy observer and the
    resource collector reuse instead of each walking the table again. (Unix
    sockets were fetched before and always discarded; "inet" skips them.)
    Process details come from utils.sysview.PROCESSES (filled by the process
    collector) instead of opening the process for every event.

    While the table does not change the poll backs off (x1.5 per quiet poll)
    up to `idle_max_interval`; any change returns to `poll_interval`.
    """

    QUIET_POLLS_BEFORE_BACKOFF = 3

    def __init__(
        self,
        dispatch:        Callable,
        machine_info: dict,
        poll_interval:   float = 2.0,
        track_bandwidth: bool  = True,
        idle_max_interval: Optional[float] = None,
        connections=None,
        process_cache=None,
        net_io: Callable = None,
        clock: Callable = time.monotonic,
    ):
        self._dispatch        = dispatch
        self._interval        = poll_interval
        self._idle_max        = max(poll_interval, idle_max_interval or poll_interval)
        self._cur_interval    = poll_interval
        self._quiet_polls     = 0
        self._track_bw        = track_bandwidth
        self._stop            = threading.Event()
        self._thread          = None
        self._seen_conns: Dict[Tuple, dict] = {}   # key → connection snapshot
        self._prev_net_io     = None
        self._prev_net_io_at  = None
        self._machine_info = machine_info
        self._conns   = connections if connections is not None else CONNECTIONS
        self._procs   = process_cache if process_cache is not None else PROCESSES
        self._net_io  = net_io or (lambda: psutil.net_io_counters(pernic=True))
        self._clock   = clock
        self._last_table = None            # the list object of the previous poll (identity = unchanged)

    @staticmethod
    def _conn_key(c) -> Tuple:
        
        try:
            if isinstance(c.laddr, str):
                laddr = ("unix", c.laddr)
                raddr = ("unix", c.raddr if isinstance(c.raddr, str) else "")
            else:
                laddr = (c.laddr.ip, c.laddr.port) if c.laddr else ("", 0)
                raddr = (c.raddr.ip, c.raddr.port) if c.raddr else ("", 0)
            
            return (c.family, c.type, laddr, raddr, c.pid)
        except Exception as e:
            
            return (c.family, c.type, ("error", 0), ("error", 0), c.pid)
 
        

    def _snapshot_conn(self, c) -> dict:
        try:
            
            if isinstance(c.laddr, str):
                # Unix domain socket
                laddr = ("unix", c.laddr)
                raddr = ("unix", c.raddr if isinstance(c.raddr, str) else "")
            else:
                # TCP/IP socket
                laddr = (c.laddr.ip, c.laddr.port) if c.laddr else ("", 0)
                raddr = (c.raddr.ip, c.raddr.port) if c.raddr else ("", 0)
            
            return {
                "family":  c.family,
                "type":    c.type,
                "laddr":   laddr,
                "raddr":   raddr,
                "status":  c.status,
                "pid":     c.pid,
            }
        except Exception as e:
            print(f"Error snapshotting connection: {e}")
            return {
                "family":  c.family,
                "type":    c.type,
                "laddr":   ("error", 0),
                "raddr":   ("error", 0),
                "status":  "error",
                "pid":     c.pid,
            }

    def _emit_connection(self, snap: dict, action: str):

        try:
            laddr  = snap["laddr"]
            raddr  = snap["raddr"]
            
            
            if laddr[0] == "unix" or raddr[0] == "unix":
                return
            
            dst_ip   = raddr[0]
            dst_port = raddr[1]
            
            
            if not isinstance(dst_port, int):
                return
            
            transport = "tcp" if snap["type"] == socket.SOCK_STREAM else "udp"
            protocol  = protocol_for_port(dst_port)
            
            
            direction = "outbound" if isinstance(laddr[1], int) and laddr[1] > 1024 else "inbound"
            severity  = severity_for_connection(dst_ip, dst_port)
 
            if dst_port == 0 and isinstance(laddr[1], int) and laddr[1] < 1024:
                direction = "inbound"
 
            tags = ["network"]
            if dst_port in SUSPICIOUS_PORTS:
                tags.append("suspicious_port")
            if dst_ip and not is_private_ip(dst_ip):
                tags.append("external")
 
            mitre_tech = None
            mitre_tact = None
            if dst_port in {4444, 31337, 1337}:
                mitre_tech = "T1571"  # Non-Standard Port
                mitre_tact = "Command and Control"
 
            # Instantiate flat schema instance directly
            event = NetworkEvent(
                action                    = action,
                outcome                   = EventOutcome.SUCCESS,
                severity                  = severity,
                tags                      = tags,
                mitre_tactic              = mitre_tact,
                mitre_technique           = mitre_tech,
                # Flattened Network properties
                network_direction         = direction,
                network_transport         = transport,
                network_protocol          = protocol,
                network_src_ip            = laddr[0] if laddr[0] != "error" else None,
                network_src_port          = laddr[1] if isinstance(laddr[1], int) else None,
                network_dst_ip            = dst_ip,
                network_dst_port          = dst_port,
                network_connection_status = snap.get("status"),
                network_is_private_ip     = is_private_ip(dst_ip) if dst_ip else None,
            )
 
            # Enrich with Flattened Process Context natively if PID exists
            pid = snap.get("pid")
            if pid:
                event.process_pid = pid
                info = self._procs.get(pid)
                if info:
                    event.process_ppid = info.get("ppid")
                    event.process_name = info.get("name") or None
                    # fields the OS refused stay absent, as before
                    if info.get("exe"):
                        event.process_executable   = info["exe"]
                        event.process_command_line = info.get("cmdline", "")
                        event.process_user         = info.get("username") or None
            self._dispatch(event.to_dict(), self._machine_info)
        except Exception as e:
            print(f"Error emitting connection event: {e}")
    def poll_once(self) -> bool:
        """One pass over the connection table. Returns True if it changed."""
        current = {}
        conns = self._conns.get(max_age=self._base_interval() / 2)
        if conns is self._last_table and self._seen_conns:
            return False                   # the shared table did not change since our last poll (Linux fast path)
        self._last_table = conns

        for c in conns:
            key = self._conn_key(c)
            current[key] = self._snapshot_conn(c)

        changed = False
        # New connections
        for key, snap in current.items():
            if key not in self._seen_conns:
                changed = True
                raddr = snap.get("raddr")
                if raddr and raddr[0]:  # remote address must exist
                    self._emit_connection(snap, "connect")

        # Closed connections
        for key, snap in list(self._seen_conns.items()):
            if key not in current:
                changed = True
                raddr = snap.get("raddr")
                if raddr and raddr[0]:
                    self._emit_connection(snap, "close")

        self._seen_conns = current
        return changed

    def _base_interval(self) -> float:
        return agent_perf.knob("NETWORK_POLL_SECONDS", self._interval)

    def _idle_max_now(self) -> float:
        return max(self._base_interval(), agent_perf.knob("NETWORK_IDLE_MAX_SECONDS", self._idle_max))

    def _next_interval(self, changed: bool) -> float:
        base = self._base_interval()
        if changed:
            self._quiet_polls = 0
            self._cur_interval = base
        else:
            self._quiet_polls += 1
            if self._quiet_polls >= self.QUIET_POLLS_BEFORE_BACKOFF:
                self._cur_interval = min(self._idle_max_now(), max(self._cur_interval, base) * 1.5)
        return self._cur_interval

    def _poll(self):
        while not self._stop.is_set():
            changed = True
            try:
                changed = self.poll_once()
                if self._track_bw:
                    self._emit_bandwidth_stats()
            except Exception as ex:
                print(f"Network poll error: {ex}")

            self._stop.wait(self._next_interval(changed))

    def _emit_bandwidth_stats(self):
        """Emit per-NIC I/O counters completely flattened out."""
        try:
            io = self._net_io()
            now = self._clock()
            if self._prev_net_io:
                elapsed = max(now - self._prev_net_io_at, 0.001)
                threshold = BANDWIDTH_SPIKE_BYTES * elapsed / BANDWIDTH_REFERENCE_SECONDS
                for nic, counters in io.items():
                    prev = self._prev_net_io.get(nic)
                    if not prev:
                        continue
                    delta_sent = counters.bytes_sent - prev.bytes_sent
                    delta_recv = counters.bytes_recv - prev.bytes_recv
                    
                    if delta_sent > threshold or delta_recv > threshold:  # > 1 MB per 2 s
                        event = NetworkEvent(
                            action             = "bandwidth_spike",
                            outcome            = EventOutcome.UNKNOWN,
                            severity           = Severity.MEDIUM,
                            network_bytes_sent = delta_sent,
                            network_bytes_recv = delta_recv,
                            tags               = ["bandwidth", nic],
                            notes              = f"NIC={nic} sent={delta_sent} recv={delta_recv}",
                        )
                        self._dispatch(event.to_dict(), self._machine_info)
            self._prev_net_io = io
            self._prev_net_io_at = now
        except Exception:
            pass

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._poll, daemon=True, name="net-monitor")
        self._thread.start()

    def stop(self):
        self._stop.set()


class LinuxDNSCollector:
    """
    Tails system paths tracking DNS logs mapping straight to a flat footprint layout.
    """
    def __init__(self, dispatch: Callable, machine_info: dict):
        self._dispatch = dispatch
        self._machine_info = machine_info

    def emit_dns_query(self, query: str, src_ip: str, response: list = None):
        event = NetworkEvent(
            action               = "dns_query",
            outcome              = EventOutcome.SUCCESS,
            severity             = Severity.INFO,
            network_protocol     = "dns",
            network_src_ip       = src_ip,
            network_dst_port     = 53,
            network_dns_query    = query,
            network_dns_response = response,
            tags                 = ["dns", "network"],
        )
        self._dispatch(event.to_dict(), self._machine_info)