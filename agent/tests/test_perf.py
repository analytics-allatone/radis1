"""Unit tests for the CPU-saving parts of the agent (v8.8): shared connection
snapshot, PID facts cache, hash cache, incremental process scan, network
back-off, file-event coalescing, Windows event-log tailing, USB change gate,
writer batching and the performance profile — and (v8.9) the agent's own CPU
accounting per collector, the self-limiting budget, the file watcher's
exclusions and hash policy, the fast Linux connection table, the shared
process scan, the log tailer and the ip-block counter gating.

    cd agent && python -m unittest tests.test_perf -v
"""
import os
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from collections import namedtuple
from queue import Queue

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import sysview                                  # noqa: E402
from config import perf                                    # noqa: E402

Addr = namedtuple("Addr", "ip port")
Conn = namedtuple("Conn", "fd family type laddr raddr status pid")


def conn(lport, rip, rport, pid=100, status="ESTABLISHED"):
    return Conn(-1, socket.AF_INET, socket.SOCK_STREAM, Addr("10.0.0.5", lport),
                Addr(rip, rport) if rip else (), status, pid)


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


# ───────────────────────────────────────────────────────────── sysview ──
class ConnectionSnapshotTest(unittest.TestCase):
    def test_reused_within_max_age_and_refreshed_after(self):
        clock = Clock()
        calls = []
        snap = sysview.ConnectionSnapshot(fetch=lambda: calls.append(1) or [conn(5000, "1.1.1.1", 443)], clock=clock)
        a = snap.get(max_age=1.0)
        clock.t += 0.5
        b = snap.get(max_age=1.0)
        self.assertIs(a, b)
        self.assertEqual(len(calls), 1)
        clock.t += 1.0
        snap.get(max_age=1.0)
        self.assertEqual(len(calls), 2)
        self.assertEqual((snap.refreshes, snap.hits), (2, 1))

    def test_a_caller_that_needs_a_fresher_table_gets_one(self):
        clock = Clock()
        calls = []
        snap = sysview.ConnectionSnapshot(fetch=lambda: calls.append(1) or [], clock=clock)
        snap.get(max_age=5.0)
        clock.t += 1.0
        snap.get(max_age=5.0)          # 1 s old is fine for this caller
        snap.get(max_age=0.5)          # … not for this one
        self.assertEqual(len(calls), 2)
        self.assertEqual(snap.age(), 0.0)


class ProcessInfoCacheTest(unittest.TestCase):
    def test_owner_entries_do_not_expire_and_are_not_overwritten(self):
        clock = Clock()
        fetched = []
        cache = sysview.ProcessInfoCache(ttl=10, clock=clock,
                                         fetch=lambda pid: fetched.append(pid) or {"pid": pid, "name": "fetched"})
        cache.put(7, {"pid": 7, "name": "owner"})
        clock.t += 1000
        self.assertEqual(cache.get(7)["name"], "owner")
        self.assertEqual(fetched, [])

    def test_miss_is_fetched_once_then_expires(self):
        clock = Clock()
        fetched = []
        cache = sysview.ProcessInfoCache(ttl=10, clock=clock,
                                         fetch=lambda pid: fetched.append(pid) or {"pid": pid, "name": "x"})
        cache.get(8)
        cache.get(8)
        self.assertEqual(fetched, [8])
        clock.t += 11
        cache.get(8)
        self.assertEqual(fetched, [8, 8])

    def test_evict_and_gone_process(self):
        cache = sysview.ProcessInfoCache(fetch=lambda pid: None)
        cache.put(9, {"pid": 9})
        cache.evict([9])
        self.assertIsNone(cache.get(9))
        self.assertIsNone(cache.get(0))


class HashCacheTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "f.bin")
        with open(self.path, "wb") as f:
            f.write(b"a" * 1000)

    def test_unchanged_file_is_not_read_again(self):
        hc = sysview.HashCache()
        h1 = hc.get(self.path)
        h2 = hc.get(self.path)
        self.assertEqual(h1, h2)
        self.assertEqual((hc.computed, hc.hits), (1, 1))
        self.assertEqual(len(h1["sha256"]), 64)

    def test_changed_file_is_hashed_again(self):
        hc = sysview.HashCache()
        h1 = hc.get(self.path)
        with open(self.path, "ab") as f:
            f.write(b"b")
        h2 = hc.get(self.path)
        self.assertNotEqual(h1["sha256"], h2["sha256"])
        self.assertEqual(hc.computed, 2)

    def test_same_size_rewrite_restoring_mtime_is_detected_on_posix(self):
        if sys.platform == "win32":
            self.skipTest("POSIX ctime")
        hc = sysview.HashCache()
        st = os.stat(self.path)
        h1 = hc.get(self.path)
        time.sleep(0.01)
        with open(self.path, "r+b") as f:
            f.write(b"Z")
        os.utime(self.path, ns=(st.st_atime_ns, st.st_mtime_ns))     # hide the write
        self.assertNotEqual(hc.get(self.path)["sha256"], h1["sha256"])

    def test_size_limit_and_missing_file(self):
        hc = sysview.HashCache()
        self.assertIsNone(hc.get(self.path, max_bytes=10)["sha256"])
        self.assertEqual(hc.computed, 0)
        self.assertIsNone(hc.get(os.path.join(self.dir, "nope"))["sha256"])


# ─────────────────────────────────────────────────── process collector ──
class ProcessCollectorTest(unittest.TestCase):
    def make(self, pids, facts, fail=()):
        from collectors.process_collector import ProcessCollector
        events = []
        opened = []

        def snapshot(pid):
            opened.append(pid)
            if pid in fail:
                return None
            f = facts[pid]
            return {"pid": pid, "ppid": f.get("ppid", 1), "name": f["name"], "exe": "", "cmdline": f["name"],
                    "username": "u", "cwd": "/", "created_at": "", "status": "running"}

        cache = sysview.ProcessInfoCache(fetch=lambda pid: None)
        pc = ProcessCollector(lambda ev, mi: events.append(ev), {}, process_cache=cache,
                              hash_cache=sysview.HashCache(), list_pids=lambda: list(pids), snapshot=snapshot)
        return pc, events, opened, cache

    def test_only_new_pids_are_opened(self):
        pids = {1, 2}
        facts = {1: {"name": "init", "ppid": 0}, 2: {"name": "sshd"}, 3: {"name": "bash", "ppid": 2}}
        pc, events, opened, cache = self.make(pids, facts)
        pc.poll_once()
        self.assertEqual(sorted(e["process_pid"] for e in events if e["action"] == "start"), [1, 2])
        opened.clear()
        events.clear()
        pc.poll_once()                       # nothing changed: nothing opened, nothing emitted
        self.assertEqual((opened, events), ([], []))
        pids.add(3)
        pc.poll_once()
        self.assertEqual(opened, [3])
        self.assertEqual([(e["action"], e["process_pid"]) for e in events], [("start", 3)])
        self.assertIn("parent:sshd", events[0]["tags"])
        self.assertEqual(cache.peek(3)["name"], "bash")      # shared with the network collector

    def test_exit_reported_from_remembered_facts_and_evicted(self):
        pids = {1, 5}
        facts = {1: {"name": "init"}, 5: {"name": "nc", "ppid": 1}}
        pc, events, opened, cache = self.make(pids, facts)
        pc.poll_once()
        events.clear()
        pids.discard(5)
        pc.poll_once()
        self.assertEqual(len(events), 1)
        ev = events[0]
        self.assertEqual((ev["action"], ev["process_pid"], ev["process_name"]), ("stop", 5, "nc"))
        self.assertIn("lolbin", ev["tags"])
        self.assertIsNone(cache.peek(5))

    def test_unreadable_pid_is_retried_a_bounded_number_of_times(self):
        pids = {1, 6}
        facts = {1: {"name": "init"}}
        pc, events, opened, cache = self.make(pids, facts, fail={6})
        for _ in range(6):
            pc.poll_once()
        self.assertEqual(opened.count(6), pc.MAX_SNAPSHOT_TRIES)
        pids.discard(6)
        pc.poll_once()
        self.assertNotIn(6, pc._failed)


# ─────────────────────────────────────────────────── network collector ──
class NetworkCollectorTest(unittest.TestCase):
    def make(self, table, interval=2.0, idle_max=8.0, net_io=None, clock=None):
        from collectors.network_collector import NetworkCollector
        events = []
        snap = sysview.ConnectionSnapshot(fetch=lambda: list(table), clock=clock or Clock())
        procs = sysview.ProcessInfoCache(fetch=lambda pid: {"pid": pid, "ppid": 1, "name": "curl",
                                                            "exe": "/usr/bin/curl", "cmdline": "curl x",
                                                            "username": "bob"})
        nc = NetworkCollector(lambda ev, mi: events.append(ev), {}, poll_interval=interval,
                              idle_max_interval=idle_max, connections=snap, process_cache=procs,
                              net_io=net_io, clock=clock or Clock())
        return nc, events, snap

    def test_connect_and_close_with_process_from_cache(self):
        table = [conn(40000, "93.184.216.34", 443)]
        nc, events, _ = self.make(table)
        self.assertTrue(nc.poll_once())
        self.assertEqual(len(events), 1)
        ev = events[0]
        self.assertEqual((ev["action"], ev["network_dst_port"], ev["process_name"], ev["process_user"]),
                         ("connect", 443, "curl", "bob"))
        self.assertIn("external", ev["tags"])
        table.clear()
        nc._conns._at = None                 # force a fresh table
        self.assertTrue(nc.poll_once())
        self.assertEqual(events[-1]["action"], "close")

    def test_backoff_while_quiet_and_reset_on_change(self):
        nc, _, _ = self.make([], interval=2.0, idle_max=8.0)
        seq = [nc._next_interval(False) for _ in range(8)]
        self.assertEqual(seq[:2], [2.0, 2.0])
        self.assertEqual(max(seq), 8.0)
        self.assertTrue(all(b >= a for a, b in zip(seq, seq[1:])))
        self.assertEqual(nc._next_interval(True), 2.0)

    def test_bandwidth_threshold_is_a_rate(self):
        Io = namedtuple("Io", "bytes_sent bytes_recv")
        clock = Clock()
        sent = {"v": 0}
        nc, events, _ = self.make([], net_io=lambda: {"eth0": Io(sent["v"], 0)}, clock=clock)
        nc._emit_bandwidth_stats()
        clock.t += 2.0
        sent["v"] += 900_000                 # 900 KB in 2 s: under 1 MB / 2 s
        nc._emit_bandwidth_stats()
        self.assertEqual(events, [])
        clock.t += 4.0
        sent["v"] += 1_500_000               # 1.5 MB in 4 s: 375 KB/s, still under
        nc._emit_bandwidth_stats()
        self.assertEqual(events, [])
        clock.t += 2.0
        sent["v"] += 1_200_000               # 1.2 MB in 2 s: spike
        nc._emit_bandwidth_stats()
        self.assertEqual([e["action"] for e in events], ["bandwidth_spike"])


# ───────────────────────────────────── shared snapshot: network + AI policy ──
class SharedSnapshotTest(unittest.TestCase):
    def test_network_collector_and_ai_observer_share_one_table_walk(self):
        from collectors import ai_policy
        from collectors.network_collector import NetworkCollector

        clock = Clock()
        table = [conn(40001, "104.18.1.1", 443, pid=4242), conn(40002, "8.8.8.8", 53)]
        walks = []
        snap = sysview.ConnectionSnapshot(fetch=lambda: walks.append(1) or list(table), clock=clock)
        procs = sysview.ProcessInfoCache(fetch=lambda pid: {"pid": pid, "ppid": 1, "name": "chrome.exe",
                                                            "exe": "C:/chrome.exe", "cmdline": "",
                                                            "username": "ACME\\bob"})
        saved = (sysview.CONNECTIONS, sysview.PROCESSES, ai_policy.pick_backend)
        sysview.CONNECTIONS, sysview.PROCESSES = snap, procs

        class _NoFirewall:
            name = "test"

            def clear(self):
                pass

        ai_policy.pick_backend = lambda: _NoFirewall()
        try:
            net_events, ai_events = [], []
            nc = NetworkCollector(lambda ev, mi: net_events.append(ev), {}, poll_interval=2.0,
                                  connections=snap, process_cache=procs)
            enf = ai_policy.AiPolicyEnforcer(lambda ev, mi: ai_events.append(ev), {})
            enf._policy = {"version": 3, "mode": "observe", "allowed_processes": []}
            enf._targets = {"OpenAI": ["104.18.0.0/16"]}
            enf._ip_provider = {"104.18.0.0": "OpenAI"}
            enf._applied_at = time.time()
            enf.watch_seconds = 2.0

            nc.poll_once()                    # network collector walks the table
            clock.t += 1.0                    # observer runs a second later
            enf._stop.wait = lambda timeout=None: enf._stop.set()      # one loop iteration
            enf._watch()

            self.assertEqual(len(walks), 1, "the AI observer must reuse the network collector's table")
            self.assertEqual(len(ai_events), 1)
            ev = ai_events[0]
            self.assertEqual((ev["category"], ev["action"], ev["provider_name"], ev["process_name"],
                              ev["user_name"], ev["remote_port"]),
                             ("ai_block", "observed", "OpenAI", "chrome.exe", "ACME\\bob", 443))
            self.assertEqual(len(net_events), 2)
        finally:
            sysview.CONNECTIONS, sysview.PROCESSES, ai_policy.pick_backend = saved


# ──────────────────────────────────────────────────────── file collector ──
class _Ev:
    def __init__(self, src, dest=None, is_directory=False):
        self.src_path, self.dest_path, self.is_directory = src, dest, is_directory


class FileDebounceTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "grow.ps1")      # a hashed extension (v8.9 policy: logs are not)
        with open(self.path, "w") as f:
            f.write("start\n")

    def make(self, debounce, hash_max=0):
        from collectors.file_collector import SentinelFileHandler
        self.events = []
        self.clock = Clock()
        self.hc = sysview.HashCache()
        return SentinelFileHandler(lambda ev, mi: self.events.append(ev), {}, [], debounce=debounce,
                                   hash_max_bytes=hash_max, hash_cache=self.hc, clock=self.clock)

    def test_burst_of_writes_becomes_one_update_per_window(self):
        h = self.make(1.0)
        for i in range(50):
            with open(self.path, "a") as f:
                f.write(f"line {i}\n")
            h.on_modified(_Ev(self.path))
        self.assertEqual(self.events, [])
        self.assertEqual(h.flush_due(), 0)            # window not over yet
        self.clock.t += 1.0
        self.assertEqual(h.flush_due(), 1)
        self.assertEqual([e["action"] for e in self.events], ["update"])
        self.assertEqual(self.hc.computed, 1)
        with open(self.path) as f:
            self.assertIn("line 49", f.read())       # hashed the final content

    def test_delete_flushes_pending_update_first(self):
        h = self.make(5.0)
        h.on_modified(_Ev(self.path))
        os.remove(self.path)
        h.on_deleted(_Ev(self.path))
        self.assertEqual([e["action"] for e in self.events], ["update", "delete"])
        self.assertIsNone(h.next_due_in())

    def test_without_debounce_every_write_is_immediate_but_hashed_once_per_change(self):
        h = self.make(0)
        h.on_modified(_Ev(self.path))
        h.on_modified(_Ev(self.path))                 # duplicate notification, unchanged file
        self.assertEqual([e["action"] for e in self.events], ["update"])   # dedup by hash, as before
        self.assertEqual(self.hc.computed, 1)

    def test_large_file_reported_without_hash(self):
        h = self.make(0, hash_max=3)
        h.on_created(_Ev(self.path))
        ev = self.events[0]
        self.assertEqual(ev["action"], "create")
        self.assertNotIn("file_sha256", ev)
        self.assertEqual(ev["file_size_bytes"], 6)

    def test_flusher_thread_emits_and_stops(self):
        h = self.make(0.05)
        h.clock = time.monotonic
        stop = threading.Event()
        t = threading.Thread(target=h.run_flusher, args=(stop,), daemon=True)
        t.start()
        h.on_modified(_Ev(self.path))
        deadline = time.time() + 3
        while not self.events and time.time() < deadline:
            time.sleep(0.02)
        stop.set()
        h._kick.set()
        t.join(3)
        self.assertEqual([e["action"] for e in self.events], ["update"])
        self.assertFalse(t.is_alive())

    def test_agent_folders_are_ignored(self):
        from collectors.file_collector import FileCollector
        dirs = FileCollector._agent_dirs()
        self.assertTrue(any(d.endswith("retry_cache") for d in dirs))


# ─────────────────────────────────────────────── Windows event log tail ──
class _Rec:
    def __init__(self, n, eid=4625):
        self.RecordNumber = n
        self.EventID = eid
        self.StringInserts = [""] * 5 + [f"user{n}", "", "", "3"] + [""] * 9 + ["203.0.113.7"]
        self.TimeGenerated = types.SimpleNamespace(isoformat=lambda: "2026-10-30T10:00:00")


class FakeEvtlog:
    EVENTLOG_BACKWARDS_READ = 8
    EVENTLOG_SEQUENTIAL_READ = 1

    def __init__(self):
        self.records = []
        self.reads = 0

    def OpenEventLog(self, server, name):
        return {"pos": None}

    def CloseEventLog(self, h):
        pass

    def GetOldestEventLogRecord(self, h):
        return self.records[0].RecordNumber if self.records else 0

    def GetNumberOfEventLogRecords(self, h):
        return len(self.records)

    def ReadEventLog(self, h, flags, offset):
        self.reads += 1
        if h["pos"] is None:
            h["pos"] = len(self.records)
        chunk = self.records[max(0, h["pos"] - 3):h["pos"]][::-1]      # newest first, 3 per read
        h["pos"] = max(0, h["pos"] - 3)
        return chunk


class WindowsAuthTailTest(unittest.TestCase):
    def test_only_new_records_in_order_and_never_twice(self):
        from collectors.auth_collector import WindowsAuthCollector
        evt = FakeEvtlog()
        evt.records = [_Rec(n, 4624 if n % 2 else 4625) for n in range(1, 101)]
        events = []
        wc = WindowsAuthCollector(lambda ev, mi: events.append(ev), {})
        wc._last_record = 100                       # agent started here
        self.assertEqual(wc.poll_once(evt), 0)
        reads_idle = evt.reads
        self.assertEqual(reads_idle, 0)              # nothing new: the log is not read at all
        evt.records += [_Rec(101, 4625), _Rec(102, 4720), _Rec(103, 9999), _Rec(104, 4625)]
        self.assertEqual(wc.poll_once(evt), 4)
        self.assertEqual([e["user_name"] for e in events], ["user101", "user102", "user104"])
        self.assertEqual(events[0]["action"], "login_failed")
        self.assertEqual(wc.poll_once(evt), 0)
        self.assertEqual(len(events), 3)

    def test_cleared_log_starts_over(self):
        from collectors.auth_collector import WindowsAuthCollector
        evt = FakeEvtlog()
        events = []
        wc = WindowsAuthCollector(lambda ev, mi: events.append(ev), {})
        wc._last_record = 500
        evt.records = [_Rec(1, 4625), _Rec(2, 4625)]
        self.assertEqual(wc.poll_once(evt), 2)
        self.assertEqual(len(events), 2)


# ─────────────────────────────────────────────────────────── USB gating ──
class UsbGateTest(unittest.TestCase):
    def test_full_enumeration_only_when_the_fingerprint_changes(self):
        from collectors import usb_collector as U
        sig = {"v": "mounts-1"}
        enumerations = []
        Part = namedtuple("Part", "device mountpoint fstype opts")
        saved = (U._removable_signature, U.psutil.disk_partitions, U._is_removable_partition)
        U._removable_signature = lambda: sig["v"]
        U.psutil.disk_partitions = lambda all=True: enumerations.append(1) or [Part("/dev/sdb1", "/media/x", "vfat", "rw")]
        U._is_removable_partition = lambda p: True
        try:
            c = U.USBCollector(lambda ev, mi: None, {}, poll_interval=3, full_rescan_interval=60)
            for _ in range(5):
                parts = c._removable_partitions()
            self.assertEqual(len(enumerations), 1)
            self.assertEqual(parts[0].mountpoint, "/media/x")
            sig["v"] = "mounts-2"                     # a stick was plugged in
            c._removable_partitions()
            self.assertEqual(len(enumerations), 2)
            c._full_at -= 61                          # safety net: periodic full rescan
            c._removable_partitions()
            self.assertEqual(len(enumerations), 3)
            U._removable_signature = lambda: None     # no fingerprint: every poll enumerates
            c._removable_partitions()
            c._removable_partitions()
            self.assertEqual(len(enumerations), 5)
        finally:
            U._removable_signature, U.psutil.disk_partitions, U._is_removable_partition = saved


# ─────────────────────────────────────────────────────────────── writer ──
class WriterBatchTest(unittest.TestCase):
    def test_take_batch_drains_in_order(self):
        from output import writer as W
        d = W.EventDispatcher.__new__(W.EventDispatcher)
        d._queue = Queue()
        for i in range(W.BATCH_MAX + 5):
            d._queue.put({"event": {"n": i}})
        b1 = d._take_batch(0.1)
        b2 = d._take_batch(0.1)
        self.assertEqual([e["event"]["n"] for e in b1], list(range(W.BATCH_MAX)))
        self.assertEqual([e["event"]["n"] for e in b2], list(range(W.BATCH_MAX, W.BATCH_MAX + 5)))

    def test_offline_batch_is_one_transaction_in_order(self):
        import diskcache
        from output import writer as W
        d = W.EventDispatcher.__new__(W.EventDispatcher)
        d._cache_lock = threading.Lock()
        d._retry_cache = diskcache.Cache(tempfile.mkdtemp())
        d._cache_note_at = time.monotonic()           # no log line in the test output
        d._cached_since_note = 0
        d._save_many([{"event": {"n": i}} for i in range(30)])
        keys = list(d._retry_cache.iterkeys())
        self.assertEqual(len(keys), 30)
        import json
        self.assertEqual([json.loads(d._retry_cache[k])["event"]["n"] for k in keys], list(range(30)))
        d._retry_cache.close()


# ───────────────────────────────────────────────────── performance profile ──
class PerfProfileTest(unittest.TestCase):
    def test_default_is_balanced_with_the_previous_intervals(self):
        s = perf.load({})
        self.assertEqual(s["profile"], "balanced")
        # v8.9 defaults: process 1.5 s, network 2 s (idle up to 10 s), USB 10 s, heavy scan every 3rd snapshot
        self.assertEqual((s["PROCESS_POLL_SECONDS"], s["NETWORK_POLL_SECONDS"], s["NETWORK_IDLE_MAX_SECONDS"],
                          s["USB_POLL_SECONDS"], s["RESOURCE_POLL_SECONDS"], s["AUTH_POLL_SECONDS"],
                          s["RESOURCE_HEAVY_EVERY"], s["AGENT_CPU_BUDGET_PERCENT"], s["FILE_HASH_ENABLED"]),
                         (1.5, 2.0, 10.0, 10.0, 10.0, 5.0, 3, 4.0, 1))
        self.assertEqual(s["warnings"], [])
        self.assertIsNone(s["FILE_HASH_EXTENSIONS"])
        self.assertEqual(s["FILE_IGNORE_PATTERNS"], [])

    def test_profiles_and_aliases(self):
        self.assertEqual(perf.load({"AGENT_PERF_PROFILE": "LOW"})["NETWORK_POLL_SECONDS"], 5.0)
        mv = perf.load({"AGENT_PERF_PROFILE": "max"})
        self.assertEqual(mv["profile"], "max-visibility")
        self.assertEqual((mv["FILE_DEBOUNCE_SECONDS"], mv["FILE_HASH_MAX_MB"]), (0.0, 0.0))
        bad = perf.load({"AGENT_PERF_PROFILE": "turbo"})
        self.assertEqual(bad["profile"], "balanced")
        self.assertTrue(bad["warnings"])

    def test_overrides_are_clamped_and_validated(self):
        s = perf.load({"NETWORK_POLL_SECONDS": "0.01", "PROCESS_POLL_SECONDS": "abc",
                       "RESOURCE_HEAVY_EVERY": "2.6", "NETWORK_IDLE_MAX_SECONDS": "1",
                       "FILE_IGNORE_DIRS": r"C:\Users\x\AppData\Local\Temp; /srv/cache ;"})
        self.assertEqual(s["NETWORK_POLL_SECONDS"], 0.5)
        self.assertEqual(s["PROCESS_POLL_SECONDS"], 1.5)
        self.assertEqual(s["RESOURCE_HEAVY_EVERY"], 3)
        self.assertEqual(s["NETWORK_IDLE_MAX_SECONDS"], 1.0)
        self.assertEqual(s["FILE_IGNORE_DIRS"], [r"C:\Users\x\AppData\Local\Temp", "/srv/cache"])
        self.assertEqual(len(s["warnings"]), 2)
        self.assertIn("overrides", perf.summary(s))

    def test_summary_names_the_profile(self):
        self.assertTrue(perf.summary(perf.load({})).startswith("performance profile: balanced"))


# ═══════════════════════════════════════════════════════ v8.9 ═══════════════
from utils import agent_perf                               # noqa: E402


class ThreadAccountingTest(unittest.TestCase):
    def test_thread_names_map_to_collectors(self):
        for name, group in [("proc-lifecycle", "process"), ("proc-resources", "process"), ("net-monitor", "network"),
                            ("InotifyBuffer:Thread-3", "file"), ("Observer:Thread-1 (…)", "file"), ("file-debounce", "file"),
                            ("sentinel-dispatcher", "writer"), ("asyncio_0", "writer"), ("ip-block", "ip_block"),
                            ("software-block", "ip_block"), ("apm-web", "apm"), ("MainThread", "main"),
                            ("call-dispatcher", "commands"), ("Timer:Thread-9", "commands"), ("weird", "other")]:
            self.assertEqual(agent_perf.collector_of(name), group, name)

    def test_breakdown_is_percent_of_one_core_and_exited_threads_go_to_other(self):
        clock = Clock()
        times = {1: 0.0, 2: 0.0}
        total = {"v": 0.0}
        acct = agent_perf.ThreadAccounting(clock=clock, times=lambda: dict(times),
                                           names=lambda: {1: "proc-lifecycle", 2: "net-monitor"},
                                           process_cpu=lambda: total["v"])
        self.assertEqual(acct.sample()["core_percent"], 0.0)           # primes only
        clock.t += 10.0
        times[1] += 0.2                      # 2 % of one core
        times[2] += 0.05                     # 0.5 %
        total["v"] += 0.35                   # + 0.1 s from a thread that already exited
        s = acct.sample()
        self.assertEqual(s["core_percent"], 3.5)
        self.assertEqual(s["breakdown"], {"process": 2.0, "other": 1.0, "network": 0.5})
        self.assertEqual(s["machine_percent"], round(3.5 / acct._cpu_count, 2))


class BudgetTest(unittest.TestCase):
    def make(self, percent=4.0):
        clock = Clock(0.0)
        logs = []
        b = agent_perf.Budget(percent=percent, clock=clock, log=logs.append)
        clock.t = agent_perf.GRACE_SECONDS           # start-up grace is over
        return b, clock, logs

    def feed(self, b, clock, value, seconds, step=10.0):
        msgs = []
        end = clock.t + seconds
        while clock.t < end:
            clock.t += step
            m = b.observe(value)
            if m:
                msgs.append(m)
        return msgs

    def test_grace_period_then_one_step_per_minute_up_to_the_last_step(self):
        b, clock, logs = self.make()
        clock.t = 10.0
        for _ in range(12):
            clock.t += 10
            self.assertIsNone(b.observe(50.0))     # inside the grace period: ignored
        self.assertEqual(b.level, 0)
        clock.t = agent_perf.GRACE_SECONDS
        self.feed(b, clock, 9.0, 60)               # first full window above budget
        self.assertEqual(b.level, 1)
        self.feed(b, clock, 9.0, 30)
        self.assertEqual(b.level, 1)               # at most one notch per minute
        self.feed(b, clock, 9.0, 600)
        self.assertEqual(b.level, len(agent_perf.STEPS))
        st = b.state()
        self.assertEqual(st["level"], len(agent_perf.STEPS))
        self.assertEqual(len(st["reduced"]), len(agent_perf.STEPS))
        self.assertTrue(all("budget" in m and "reducing" in m for m in logs))

    def test_knobs_only_move_towards_cheaper(self):
        b, clock, _ = self.make()
        self.assertEqual(b.knob("PROCESS_POLL_SECONDS", 2.0), 2.0)
        self.feed(b, clock, 9.0, 60)                                   # level 1
        self.assertEqual(b.knob("PROCESS_POLL_SECONDS", 2.0), 3.0)
        self.assertEqual(b.knob("PROCESS_POLL_SECONDS", 5.0), 5.0)     # a slower profile stays slower
        self.assertEqual(b.knob("NETWORK_IDLE_MAX_SECONDS", 10), 30)
        self.assertEqual(b.knob("FILE_HASH_MAX_MB", 64), 8)
        self.assertEqual(b.knob("FILE_HASH_MAX_MB", 0), 8)             # 0 = no limit → limited now
        self.assertEqual(b.knob("FILE_HASH_MAX_MB", 4), 4)
        self.assertEqual(b.knob("FILE_HASH_ENABLED", 1), 1)
        self.feed(b, clock, 9.0, 130)                                  # level 3: hashing off
        self.assertEqual(b.level, 3)
        self.assertEqual(b.knob("FILE_HASH_ENABLED", 1), 0)
        self.assertEqual(b.knob("NETWORK_POLL_SECONDS", 3.0), 10.0)

    def test_steps_back_up_after_ten_quiet_minutes(self):
        b, clock, logs = self.make()
        self.feed(b, clock, 9.0, 130)
        self.assertEqual(b.level, 2)
        self.feed(b, clock, 1.0, 9 * 60)           # quiet, but not yet 10 minutes (+ one window to judge)
        self.assertEqual(b.level, 2)
        self.feed(b, clock, 1.0, 3 * 60)
        self.assertEqual(b.level, 1)
        self.feed(b, clock, 3.5, 20 * 60)          # under budget but above 70 % of it: holds
        self.assertEqual(b.level, 1)
        self.feed(b, clock, 1.0, 11 * 60)
        self.assertEqual(b.level, 0)
        self.assertIsNone(b.state())
        self.assertTrue(any("restoring" in m for m in logs))

    def test_disabled_budget_never_throttles(self):
        b, clock, _ = self.make(percent=0)
        self.feed(b, clock, 90.0, 600)
        self.assertEqual(b.level, 0)
        self.assertEqual(b.knob("PROCESS_POLL_SECONDS", 2.0), 2.0)


class ProfileCommandTest(unittest.TestCase):
    def test_profile_names_the_hottest_thread_and_its_functions(self):
        stop = threading.Event()

        def burn():
            x = 0
            while not stop.is_set():
                x = (x * 31 + 7) % 1000003
        t = threading.Thread(target=burn, daemon=True, name="proc-lifecycle")
        t.start()
        try:
            res = agent_perf.profile(1.0)
        finally:
            stop.set()
            t.join(2)
        self.assertTrue(res["success"])
        self.assertEqual(res["hottest_thread"], "proc-lifecycle")
        self.assertEqual(res["hottest_collector"], "process")
        self.assertGreater(res["agent_cpu_breakdown"].get("process", 0), 10)     # % of one core; the box may be busy
        self.assertIn("burn", [t["function"] for t in res["top"][:3]])
        self.assertIn("samples", res)


# ──────────────────────────────────────────────── file watcher: policy ──
class FilePolicyTest(unittest.TestCase):
    def setUp(self):
        from collectors.file_collector import SentinelFileHandler, FileCollector
        self.dir = tempfile.mkdtemp()
        self.events = []
        self.hc = sysview.HashCache()
        self.h = SentinelFileHandler(lambda ev, mi: self.events.append(ev), {}, [os.path.join(self.dir, "ignored")],
                                     debounce=0, hash_cache=self.hc, clock=Clock(),
                                     ignore_patterns=FileCollector._default_patterns() + [os.path.join(self.dir, "cache*", "*")],
                                     ignore_names=FileCollector._default_names())

    def write(self, rel, data=b"x" * 100):
        p = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_ignored_folders_patterns_and_names(self):
        for rel in ("ignored/a.exe", "ignored/deep/b.sh", "cache2/c.bin", "work/tmpfile.tmp", "work/core.1234"):
            self.h.on_created(_Ev(self.write(rel)))
        self.assertEqual(self.events, [])
        self.assertEqual(self.h.ignored, 5)
        self.h.on_created(_Ev(self.write("work/run.sh")))
        self.assertEqual([e["file_name"] for e in self.events], ["run.sh"])

    def test_default_linux_patterns_cover_the_churn_folders(self):
        from collectors.file_collector import SentinelFileHandler, FileCollector
        h = SentinelFileHandler(lambda ev, mi: None, {}, [], ignore_patterns=FileCollector._default_patterns(),
                                ignore_names=FileCollector._default_names())
        for p in ("/home/bob/.cache/mozilla/firefox/x/cache2/entries/ABC", "/var/log/journal/abc/system.journal",
                  "/home/bob/.config/google-chrome/Default/Cache/f_0001", "/tmp/systemd-private-123-x/tmp/y",
                  "/home/bob/project/node_modules/x/index.js", "/var/log/wtmp", "/home/bob/.cache/pip/x"):
            self.assertTrue(h._is_ignored(p), p)
        for p in ("/home/bob/Documents/report.docx", "/etc/passwd", "/var/log/nginx/access.log", "/tmp/evil.sh",
                  "/home/bob/.ssh/authorized_keys", "/home/bob/.bashrc"):
            self.assertFalse(h._is_ignored(p), p)

    def test_windows_patterns_match_the_profile_churn_and_spare_user_documents(self):
        import fnmatch
        import re
        from collectors.file_collector import DEFAULT_IGNORE_PATTERNS_WINDOWS, DEFAULT_IGNORE_NAMES_WINDOWS
        rx = re.compile("|".join(fnmatch.translate(p.lower()) for p in DEFAULT_IGNORE_PATTERNS_WINDOWS))
        nrx = re.compile("|".join(fnmatch.translate(n) for n in DEFAULT_IGNORE_NAMES_WINDOWS))
        for p in (r"c:\users\bob\appdata\local\google\chrome\user data\default\cache\f_0001",
                  r"c:\users\bob\appdata\local\temp\x.tmp", r"c:\users\bob\onedrive - acme\x.docx",
                  r"c:\users\bob\appdata\local\microsoft\teams\current\teams.exe",
                  r"c:\users\bob\appdata\local\packages\microsoft.windows.x\localstate\a",
                  r"c:\users\bob\appdata\local\microsoft\outlook\bob.ost",
                  r"c:\windows\system32\winevt\logs\security.evtx", r"c:\windows\system32\config\system.log1",
                  r"c:\programdata\microsoft\windows defender\scans\x"):
            self.assertTrue(rx.match(p), p)
        for p in (r"c:\users\bob\documents\a.docx", r"c:\users\bob\downloads\setup.exe",
                  r"c:\users\bob\appdata\roaming\microsoft\windows\start menu\programs\startup\evil.lnk",
                  r"c:\windows\system32\drivers\etc\hosts", r"c:\programdata\acme\config.ini",
                  r"c:\users\bob\appdata\local\temp"):      # the folder itself is a pattern; files under it match
            self.assertFalse(rx.match(p) and not p.endswith("temp"), p)
        for n in ("ntuser.dat.log1", "usrclass.dat", "~$report.docx", "x.tmp", "thumbs.db", "mail.ost"):
            self.assertTrue(nrx.match(n), n)
        for n in ("report.docx", "setup.exe", "run.ps1", "notes.txt"):
            self.assertFalse(nrx.match(n), n)

    def test_hash_policy_by_extension_and_signature_dedup_for_the_rest(self):
        from collectors.file_collector import should_hash
        self.assertTrue(should_hash("/x/a.exe", ".exe"))
        self.assertTrue(should_hash("/x/a.docx", ".docx"))
        self.assertTrue(should_hash("/etc/hosts", ""))
        self.assertFalse(should_hash("/var/log/nginx/access.log", ".log"))
        self.assertFalse(should_hash("/var/log/lastlog", ""))
        self.assertFalse(should_hash("/x/a.sqlite", ".sqlite"))
        self.assertTrue(should_hash("/x/a.foo", ".foo", {".foo"}))     # FILE_HASH_EXTENSIONS override
        log = self.write("app/app.log", b"line1\n")
        self.h.on_created(_Ev(log))
        self.assertNotIn("file_sha256", self.events[-1])
        self.assertEqual(self.hc.computed, 0)
        self.h.on_modified(_Ev(log))                   # nothing changed: same size + mtime → suppressed
        self.assertEqual(len(self.events), 1)
        self.assertEqual(self.h.suppressed, 1)
        time.sleep(0.01)
        with open(log, "ab") as f:
            f.write(b"line2\n")
        self.h.on_modified(_Ev(log))
        self.assertEqual([e["action"] for e in self.events], ["create", "update"])
        exe = self.write("app/tool.exe", b"MZ" * 50)
        self.h.on_created(_Ev(exe))
        self.assertEqual(len(self.events[-1]["file_sha256"]), 64)
        self.assertEqual(self.hc.computed, 1)

    def test_hashing_off_knob_reports_without_hashes(self):
        from collectors.file_collector import SentinelFileHandler
        h = SentinelFileHandler(lambda ev, mi: self.events.append(ev), {}, [], hash_cache=self.hc, hash_enabled=False)
        h.on_created(_Ev(self.write("w/x.exe")))
        self.assertNotIn("file_sha256", self.events[-1])
        self.assertEqual(self.hc.computed, 0)


# ──────────────────────────────────────────── fast Linux connection table ──
class LinuxConnectionsTest(unittest.TestCase):
    """A fake procfs: /proc/net/tcp + /proc/<pid>/fd symlinks."""

    def setUp(self):
        if sys.platform == "win32":
            self.skipTest("Linux /proc")
        self.proc = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.proc, "net"))
        for n in ("tcp6", "udp", "udp6"):
            with open(os.path.join(self.proc, "net", n), "w") as f:
                f.write("header\n")
        self.rows = {}                                   # inode -> (laddr, raddr, st)

    def table(self):
        lines = ["  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"]
        for i, (ino, (la, ra, st)) in enumerate(self.rows.items()):
            lines.append(f"{i}: {la} {ra} {st} 00000000:00000000 00:00000000 00000000 0 0 {ino} 1 0 0 0 0")
        with open(os.path.join(self.proc, "net", "tcp"), "w") as f:
            f.write("\n".join(lines) + "\n")

    def owner(self, pid, ino, fd=5):
        d = os.path.join(self.proc, str(pid), "fd")
        os.makedirs(d, exist_ok=True)
        os.symlink(f"socket:[{ino}]", os.path.join(d, str(fd)))

    def test_unchanged_table_is_free_and_only_new_inodes_cost_fd_walks(self):
        self.rows["111"] = ("0500000A:1388", "22D8B893:01BB", "01")       # 10.0.0.5:5000 -> 147.184.216.34:443
        self.table()
        self.owner(300, "111")
        self.owner(200, "999")                                         # unrelated socket
        lc = sysview.LinuxConnections(procfs=self.proc)
        a = lc.fetch()
        self.assertEqual(len(a), 1)
        c = a[0]
        self.assertEqual((c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port, c.status, c.pid),
                         ("10.0.0.5", 5000, "147.184.216.34", 443, "ESTABLISHED", 300))
        walks = lc.fd_walks
        self.assertGreaterEqual(walks, 1)
        b = lc.fetch()
        self.assertIs(a, b)                                            # unchanged → same object, no work
        self.assertEqual(lc.fd_walks, walks)
        self.assertEqual(lc.unchanged, 1)
        self.rows["222"] = ("0500000A:1389", "0100007F:1F90", "02")       # a new SYN_SENT socket, owner pid 400
        self.table()
        self.owner(400, "222")
        c2 = lc.fetch()
        self.assertEqual(sorted((x.pid, x.status) for x in c2), [(300, "ESTABLISHED"), (400, "SYN_SENT")])
        self.assertLessEqual(lc.fd_walks - walks, 3)                   # newest pid first: 400 then 300 at most
        del self.rows["111"]
        self.table()
        c3 = lc.fetch()
        self.assertEqual([x.pid for x in c3], [400])
        self.assertNotIn("111", lc._inode_pid)                         # closed socket evicted from the cache

    def test_unknown_owner_is_reported_as_pid_none(self):
        self.rows["5"] = ("00000000:0016", "00000000:0000", "0A")          # 0.0.0.0:22 LISTEN, no readable owner
        self.table()
        lc = sysview.LinuxConnections(procfs=self.proc)
        c = lc.fetch()[0]
        self.assertEqual((c.laddr.port, c.raddr, c.status, c.pid), (22, (), "LISTEN", None))


class ProcessScanTest(unittest.TestCase):
    def test_cpu_percent_from_deltas_and_pid_reuse(self):
        clock = Clock()
        rows = [(1, "init", 100.0, 10.0, 1 << 20), (2, "miner", 200.0, 50.0, 1 << 30)]
        ps = sysview.ProcessScan(clock=clock, source=lambda: list(rows))
        first = ps.get(max_age=0)
        self.assertEqual([r[2] for r in first], [0.0, 0.0])
        self.assertIs(ps.get(max_age=5), first)                        # cached
        clock.t += 10
        rows[1] = (2, "miner", 200.0, 59.5, 1 << 30)                   # 9.5 s of CPU in 10 s
        rows[0] = (1, "init", 300.0, 0.1, 1 << 20)                     # pid 1 reused: a new process → 0, not negative
        s = ps.get(max_age=0)
        self.assertEqual([(r[0], r[2]) for r in s], [(1, 0.0), (2, 95.0)])
        self.assertEqual(s[1][3], 1 << 30)
        self.assertEqual(ps.scans, 2)


class TailerTest(unittest.TestCase):
    def test_partial_lines_rotation_and_truncation(self):
        from utils.tailer import Tailer
        d = tempfile.mkdtemp()
        p = os.path.join(d, "a.log")
        with open(p, "w") as f:
            f.write("old\n")
        t = Tailer(p)
        self.assertEqual(t.read(), [])                                 # starts at the end
        with open(p, "a") as f:
            f.write("one\ntwo\npart")
        self.assertEqual(t.read(), ["one", "two"])
        with open(p, "a") as f:
            f.write("ial\r\n")
        self.assertEqual(t.read(), ["partial"])
        os.remove(p)
        with open(p, "w") as f:
            f.write("new1\nnew2\n")
        self.assertEqual(t.read(), ["new1", "new2"])                   # rotated: read from the start
        with open(p, "w") as f:
            f.write("x\n")
        self.assertEqual(t.read(), ["x"])                              # truncated
        os.remove(p)
        self.assertEqual((t.read(), t.error), ([], "missing"))
        t.close()


class IpBlockCounterGateTest(unittest.TestCase):
    def test_counters_are_read_on_hits_or_once_a_minute(self):
        from collectors import ip_block as IB

        class FakeBackend:
            name = "fake"

            def __init__(self):
                self.reads = 0

            def counters(self):
                self.reads += 1
                return {}

            def clear(self):
                pass

        be = FakeBackend()
        enf = IB.IpBlockEnforcer(lambda ev, mi: None, {}, backend=be)
        enf._entries = [{"ip": "1.2.3.4", "direction": "both"}]
        enf._klog = None
        enf.collect()                                                  # first poll: read once
        enf.collect()
        enf.collect()
        self.assertEqual(be.reads, 1)
        enf._pending = [{"direction": "outbound", "remote_ip": "1.2.3.4", "local_port": 1, "remote_port": 443,
                         "protocol": "tcp", "uid": None, "pid": None}]
        enf.collect()                                                  # a kernel-log record: read now
        self.assertEqual(be.reads, 2)
        enf._last_counters -= IB.COUNTER_SECONDS + 1
        enf.collect()                                                  # a minute later: safety-net read
        self.assertEqual(be.reads, 3)


if __name__ == "__main__":
    unittest.main()
