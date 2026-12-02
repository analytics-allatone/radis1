"""collectors/endpoint_protection.py - endpoint protection on the machine itself (v9.20.0).

Three things, all driven by one policy the server sends (`epp_policy` command; asked for with an `epp_policy_request`
event when the agent starts, kept in epp_policy.json so protection is there before the server answers):

  1. Scan on write.  Every file the file collector reports as created / changed / renamed is checked against
       * the hash blocklist of the policy                               (engine "hash")
       * RADIS pattern rules - text / hex / regex strings, any|all|N    (engine "pattern", always available)
       * YARA rules, when the yara module is in this agent              (engine "yara")
       * static heuristics - packer names, injection API sets, encoded script payloads, double extensions.
         A transparent score with its reasons. It is NOT a trained machine-learning model and never acts
         on its own: it only reports                                    (engine "heuristic")
     A hash / pattern / YARA hit is quarantined when the policy says so (collectors/file_quarantine.py).

  2. Ransomware behaviour.  From the same file events, inside a sliding window:
       * a guard file (canary) was changed, renamed or deleted,
       * many files renamed to one new, unusual extension,
       * many files whose content no longer matches their type (a .pdf that no longer starts %PDF,
         a text file that turned into random bytes),
       * ransom notes appearing in several folders,
     and from process events: commands that delete shadow copies / backups.
     The policy decides: report only, kill the suspected process, or kill it and isolate the machine
     (collectors/host_isolation.py, with its automatic release).

  3. On-demand scan of a file or folder (`epp_scan`).

Never touched: this agent, PID 1, system-critical programs (the same refusals as Kill process).
Every finding is one `epp_detection` event. Nothing here raises into the agent.
"""
from __future__ import annotations

import binascii
import hashlib
import json
import math
import os
import queue
import re
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Callable, Optional

from utils.commands import register

try:                                    # optional native engine
    import yara as _yara
except Exception:  # noqa: BLE001
    _yara = None

IS_WIN = sys.platform == "win32"
POLICY_FILE = "epp_policy.json"
SEV = {1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical"}
DEDUP_SECONDS = 600
QUEUE_MAX = 2000
POLICY_RECHECK_SECONDS = 600
HEAD_BYTES = 1024 * 1024          # how much of a file the pattern / heuristic engines read
DEFAULT_POLICY = {
    "version": 0,
    "scan": {"enabled": False, "action": "detect", "max_mb": 32, "exclude_paths": [], "exclude_hashes": []},
    "hashes": [], "rules": [],
    "heuristic": {"enabled": False, "threshold": 70},
    "ransomware": {"enabled": False, "action": "detect", "files": 30, "seconds": 30, "canaries": False, "isolate_minutes": 240, "exclude_processes": []},
}
NOTE_RX = re.compile(r"(decrypt|recover|restore|how[_\- ]?to|read[_\- ]?me|help)[^/\\]*(file|instruction|decrypt|recover|back|!+)[^/\\]*\.(txt|html?|hta)$|"
                     r"^(readme|read_me|how_to_decrypt|decrypt_instructions?|recover_files|restore_files)[^/\\]*\.(txt|html?|hta)$", re.I)
SHADOW_RX = re.compile(r"vssadmin(\.exe)?\s+.*delete\s+shadows|wmic(\.exe)?\s+.*shadowcopy\s+.*delete|wbadmin(\.exe)?\s+.*delete\s+(catalog|systemstatebackup|backup)|"
                       r"bcdedit(\.exe)?\s+.*recoveryenabled\s+no|bcdedit(\.exe)?\s+.*bootstatuspolicy\s+ignoreallfailures|"
                       r"get-wmiobject\s+win32_shadowcopy.*delete|vssadmin(\.exe)?\s+.*resize\s+shadowstorage", re.I)
MAGIC = {".pdf": (b"%PDF",), ".png": (b"\x89PNG",), ".jpg": (b"\xff\xd8",), ".jpeg": (b"\xff\xd8",), ".gif": (b"GIF8",),
         ".zip": (b"PK",), ".docx": (b"PK",), ".xlsx": (b"PK",), ".pptx": (b"PK",), ".odt": (b"PK",), ".ods": (b"PK",),
         ".doc": (b"\xd0\xcf\x11\xe0",), ".xls": (b"\xd0\xcf\x11\xe0",), ".ppt": (b"\xd0\xcf\x11\xe0",), ".rtf": (b"{\\rt",),
         ".gz": (b"\x1f\x8b",), ".7z": (b"7z\xbc\xaf",), ".sqlite": (b"SQLite",)}
TEXT_EXT = {".txt", ".csv", ".log", ".json", ".xml", ".html", ".htm", ".sql", ".md", ".py", ".js", ".ini", ".conf", ".cfg", ".yml", ".yaml", ".php", ".java", ".c", ".h", ".sh", ".ps1"}
KNOWN_EXT = set(MAGIC) | TEXT_EXT | {".exe", ".dll", ".sys", ".msi", ".tmp", ".bak", ".old", ".part", ".crdownload", ".swp", ".lock", ".pyc", ".so", ".o", ".jar",
                                     ".war", ".class", ".mp3", ".mp4", ".avi", ".mkv", ".mov", ".wav", ".bmp", ".svg", ".ico", ".tar", ".bz2", ".xz", ".rar",
                                     ".iso", ".db", ".dat", ".bin", ".pem", ".key", ".crt", ".eml", ".msg", ".pst", ".ost", ".lnk", ".url", ".bat", ".cmd", ".vbs", ""}
PACKERS = (b"UPX0", b"UPX1", b"UPX!", b".aspack", b".themida", b"MPRESS1", b".vmp0", b".enigma", b"PEtite", b".nsp0")
INJECT = (b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread", b"NtUnmapViewOfSection", b"QueueUserAPC", b"SetWindowsHookEx")
SCRIPT_BAD = (b"frombase64string", b"downloadstring", b"invoke-expression", b"iex(", b"iex (", b"-encodedcommand", b"bypass", b"hidden", b"invoke-webrequest",
              b"/dev/tcp/", b"base64 -d", b"eval(", b"wscript.shell", b"powershell -e")
EXEC_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".vbs", ".hta", ".ps1", ".lnk", ".jar", ".msi"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".jpeg", ".png", ".zip", ".rtf", ".csv"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def app_dir() -> str:
    return os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def sha256_of(path: str, limit: int) -> Optional[str]:
    try:
        if os.path.getsize(path) > limit:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(262144), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def merge_policy(p: Optional[dict]) -> dict:
    """The policy with every key present and sane (unknown keys dropped, numbers clamped)."""
    p = p or {}
    out = json.loads(json.dumps(DEFAULT_POLICY))
    out["version"] = int(p.get("version") or 0)
    out["mode"] = str(p.get("mode") or "")[:16]
    for sect in ("scan", "heuristic", "ransomware"):
        for k, dv in out[sect].items():
            v = (p.get(sect) or {}).get(k, dv)
            if isinstance(dv, bool):
                v = bool(v)
            elif isinstance(dv, int):
                try:
                    v = int(v)
                except (TypeError, ValueError):
                    v = dv
            elif isinstance(dv, list):
                v = [str(x) for x in v][:500] if isinstance(v, list) else []
            out[sect][k] = v
    if out["scan"]["action"] not in ("detect", "quarantine"):
        out["scan"]["action"] = "detect"
    if out["ransomware"]["action"] not in ("detect", "kill", "kill_isolate"):
        out["ransomware"]["action"] = "detect"
    out["scan"]["max_mb"] = min(max(out["scan"]["max_mb"], 1), 512)
    out["ransomware"]["files"] = min(max(out["ransomware"]["files"], 5), 5000)
    out["ransomware"]["seconds"] = min(max(out["ransomware"]["seconds"], 5), 600)
    out["heuristic"]["threshold"] = min(max(out["heuristic"]["threshold"], 10), 100)
    out["hashes"] = [h for h in (p.get("hashes") or []) if isinstance(h, dict) and re.fullmatch(r"[0-9a-fA-F]{64}", str(h.get("sha256") or ""))][:20000]
    out["rules"] = [r for r in (p.get("rules") or []) if isinstance(r, dict) and r.get("kind") in ("pattern", "yara") and r.get("body")][:2000]
    return out


# ── pattern rules (pure Python, always there) ────────────────────────────────
class PatternRule:
    """body = {"strings": [{"text": ".."} | {"hex": "4d5a"} | {"regex": ".."}], "condition": "any" | "all" | N,
               "nocase": bool, "extensions": [".ps1", ...]}"""

    def __init__(self, rule: dict):
        self.id, self.name, self.severity = rule.get("id"), rule.get("name") or "rule", int(rule.get("severity") or 4)
        body = rule["body"] if isinstance(rule["body"], dict) else json.loads(rule["body"])
        self.nocase = bool(body.get("nocase"))
        self.exts = {e.lower() for e in body.get("extensions") or []}
        cond = body.get("condition", "any")
        self.tests: list[Callable[[bytes, bytes], bool]] = []
        for s in body.get("strings") or []:
            if "text" in s and s["text"]:
                needle = str(s["text"]).encode("utf-8")
                if self.nocase:
                    self.tests.append(lambda d, low, n=needle.lower(): n in low)
                else:
                    self.tests.append(lambda d, low, n=needle: n in d)
            elif "hex" in s and s["hex"]:
                needle = binascii.unhexlify(re.sub(r"\s+", "", str(s["hex"])))
                self.tests.append(lambda d, low, n=needle: n in d)
            elif "regex" in s and s["regex"]:
                rx = re.compile(str(s["regex"]).encode("utf-8"), re.I if self.nocase else 0)
                self.tests.append(lambda d, low, r=rx: r.search(d) is not None)
        if not self.tests:
            raise ValueError("a pattern rule needs at least one string")
        self.need = len(self.tests) if cond == "all" else 1 if cond == "any" else min(max(int(cond), 1), len(self.tests))

    def match(self, data: bytes, low: bytes, ext: str) -> bool:
        if self.exts and ext not in self.exts:
            return False
        hits = 0
        for t in self.tests:
            if t(data, low):
                hits += 1
                if hits >= self.need:
                    return True
        return False


def heuristic(path: str, data: bytes) -> tuple[int, list[str]]:
    """A transparent static score 0..100 with the reasons. Not a trained model."""
    score, why = 0, []
    name = os.path.basename(path).lower()
    parts = name.rsplit(".", 2)
    ext = "." + parts[-1] if len(parts) > 1 else ""
    low_dir = os.path.dirname(path).lower().replace("\\", "/")
    is_pe, is_elf = data[:2] == b"MZ", data[:4] == b"\x7fELF"
    if len(parts) == 3 and "." + parts[1] in DOC_EXT and ext in EXEC_EXT:
        score += 35; why.append(f"double extension (.{parts[1]}{ext})")
    if (is_pe or is_elf) and ext in DOC_EXT:
        score += 35; why.append(f"a program named as a document ({ext})")
    if is_pe or is_elf:
        if any(p in data[:8192] or p in data for p in PACKERS):
            score += 25; why.append("packed (packer section names)")
        e = entropy(data[:262144])
        if e > 7.3:
            score += 20; why.append(f"very high entropy ({e:.2f})")
        inj = [a.decode() for a in INJECT if a in data]
        if len(inj) >= 3:
            score += 30; why.append("process-injection API set (" + ", ".join(inj[:4]) + ")")
        if any(seg in low_dir for seg in ("/tmp", "/dev/shm", "/temp", "/appdata/local/temp", "/downloads", "/var/tmp")):
            score += 15; why.append("a program in a temporary / download folder")
    else:
        low = data[:262144].lower()
        bad = [b.decode() for b in SCRIPT_BAD if b in low]
        if ext in (".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".sh", ".py", "") and bad:
            score += min(45, 15 * len(bad)); why.append("script download / decode / hide commands (" + ", ".join(bad[:4]) + ")")
        if re.search(rb"[A-Za-z0-9+/=]{2000,}", data[:262144]) and (bad or ext in (".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd")):
            score += 25; why.append("a long encoded block inside a script")
    return min(score, 100), why


def content_mismatch(path: str) -> Optional[str]:
    """Why this file no longer looks like its type (the mark encryption leaves), or None."""
    ext = os.path.splitext(path)[1].lower()
    if ext not in MAGIC and ext not in TEXT_EXT:
        return None
    try:
        with open(path, "rb") as f:
            head = f.read(65536)
    except OSError:
        return None
    if len(head) < 256:
        return None
    if ext in MAGIC:
        return None if head.startswith(MAGIC[ext]) else f"{ext} file does not start like a {ext[1:]} file"
    return f"text file with random content (entropy {entropy(head):.2f})" if entropy(head) > 7.2 else None


# ── the engine ───────────────────────────────────────────────────────────────
class EndpointProtection:
    def __init__(self, dispatch: Callable, machine_info: dict, policy_path: Optional[str] = None,
                 quarantine: Optional[Callable] = None, isolate: Optional[Callable] = None, killer: Optional[Callable] = None,
                 canary_dirs: Optional[Callable] = None):
        self._dispatch, self._mi = dispatch, machine_info
        self._policy_path = policy_path or os.path.join(app_dir(), POLICY_FILE)
        self._quarantine, self._isolate, self._killer = quarantine, isolate, killer
        self._canary_dirs = canary_dirs or default_canary_dirs
        self._lock = threading.RLock()
        self._q: "queue.Queue[tuple]" = queue.Queue(maxsize=QUEUE_MAX)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._seen: dict = {}                       # (path, rule) -> time, de-duplication
        self._window: deque = deque()               # (t, kind, path, detail)
        self._last_ransom = 0.0
        self._canaries: dict[str, float] = {}       # path -> when we wrote it
        self.stats = {"scanned": 0, "detections": 0, "quarantined": 0, "dropped": 0, "errors": 0, "ransomware": 0}
        self.rule_errors: list[str] = []
        self._patterns: list[PatternRule] = []
        self._yara = None
        self._hashes: dict[str, str] = {}
        self.policy = merge_policy(None)
        self._load_saved()

    # policy ------------------------------------------------------------------
    def _load_saved(self) -> None:
        try:
            with open(self._policy_path) as f:
                self._compile(merge_policy(json.load(f)))
        except (OSError, ValueError):
            pass

    def request_policy(self) -> None:
        self._dispatch({"category": "epp_policy_request", "version": self.policy.get("version", 0), "severity": "info", "timestamp": _now()}, self._mi)

    def _compile(self, pol: dict) -> None:
        errors, patterns, sources = [], [], {}
        for r in pol["rules"]:
            try:
                if r["kind"] == "pattern":
                    patterns.append(PatternRule(r))
                elif _yara is not None:
                    _yara.compile(source=str(r["body"]))              # each rule alone first: one bad rule must not lose the rest
                    sources[f"r{r.get('id')}"] = str(r["body"])
            except Exception as e:  # noqa: BLE001
                errors.append(f"{r.get('name') or r.get('id')}: {str(e)[:200]}")
        compiled = None
        if sources and _yara is not None:
            try:
                compiled = _yara.compile(sources=sources)
            except Exception as e:  # noqa: BLE001
                errors.append(f"YARA rules together: {str(e)[:200]}")
        with self._lock:
            self.policy, self._patterns, self._yara, self.rule_errors = pol, patterns, compiled, errors
            self._yara_meta = {f"r{r.get('id')}": r for r in pol["rules"] if r["kind"] == "yara"}
            self._hashes = {h["sha256"].lower(): f"Blocklisted file ({h.get('name') or 'no name'})"[:255] for h in pol["hashes"]}
            self._excl_hash = {h.lower() for h in pol["scan"]["exclude_hashes"]}
            self._excl_path = [os.path.normcase(p) for p in pol["scan"]["exclude_paths"] if p]

    def apply_policy(self, policy: dict) -> dict:
        pol = merge_policy(policy)
        self._compile(pol)
        try:
            with open(self._policy_path, "w") as f:
                json.dump(pol, f)
        except OSError:
            pass
        self._sync_canaries()
        return self.status()

    def status(self) -> dict:
        with self._lock:
            return {"success": True, "version": self.policy["version"], "scan": self.policy["scan"]["enabled"], "scan_action": self.policy["scan"]["action"],
                    "ransomware": self.policy["ransomware"]["enabled"], "ransomware_action": self.policy["ransomware"]["action"],
                    "heuristic": self.policy["heuristic"]["enabled"], "mode": self.policy.get("mode"), "yara_available": _yara is not None,
                    "yara_version": getattr(_yara, "__version__", None), "pattern_rules": len(self._patterns),
                    "yara_rules": len(getattr(self, "_yara_meta", {})) if self._yara is not None else 0, "hashes": len(self._hashes),
                    "rule_errors": list(self.rule_errors), "canaries": sorted(self._canaries), "queue": self._q.qsize(), "stats": dict(self.stats), "at": _now()}

    # event tap ---------------------------------------------------------------
    def observe(self, ev: dict) -> None:
        """Called for every event the agent dispatches. Must be cheap and never raise."""
        try:
            cat = ev.get("category")
            if cat == "file":
                self._observe_file(ev)
            elif cat == "process" and self.policy["ransomware"]["enabled"]:
                cl = ev.get("process_command_line") or ""
                if cl and SHADOW_RX.search(cl):
                    self._ransom("RANSOM-SHADOW-DELETE", "Shadow copies / backups deleted from the command line", [cl[:300]],
                                 pids=[ev.get("process_pid")] if ev.get("process_pid") else [], paths=[])
        except Exception:  # noqa: BLE001
            self.stats["errors"] += 1

    def _excluded(self, path: str) -> bool:
        n = os.path.normcase(path)
        if n == os.path.normcase(self._policy_path):          # our own policy file holds every rule's strings
            return True
        return any(n.startswith(p) for p in self._excl_path) or n.startswith(os.path.normcase(app_dir()))

    def _observe_file(self, ev: dict) -> None:
        action, path = ev.get("action"), ev.get("file_path")
        if not path:
            return
        # the file collector reports a rename as file_path = the name it HAD and file_old_path = the name it HAS now
        was, now_at = (path, ev.get("file_old_path") or path) if action == "rename" else (None, path)
        pol = self.policy
        if pol["ransomware"]["enabled"]:
            self._ransom_file(action, now_at, was)
        if pol["scan"]["enabled"] and action in ("create", "update", "rename") and not self._excluded(now_at) and now_at not in self._canaries:
            try:
                self._q.put_nowait((now_at, ev.get("file_sha256") if action != "rename" else None))
            except queue.Full:
                self.stats["dropped"] += 1

    # scanning ----------------------------------------------------------------
    def scan_file(self, path: str, sha: Optional[str] = None) -> list[dict]:
        """Every engine's verdict on one file: [{engine, rule_id, rule_name, severity, score, detail}]."""
        pol = self.policy
        limit = pol["scan"]["max_mb"] * 1024 * 1024
        try:
            if not os.path.isfile(path) or os.path.islink(path):
                return []
            size = os.path.getsize(path)
            if size == 0 or size > limit:
                return []
            with open(path, "rb") as f:
                data = f.read(HEAD_BYTES)
        except OSError:
            return []
        self.stats["scanned"] += 1
        sha = (sha or sha256_of(path, limit) or "").lower()
        if sha and sha in self._excl_hash:
            return []
        out = []
        if sha and sha in self._hashes:
            out.append({"engine": "hash", "rule_id": "HASH-BLOCKLIST", "rule_name": self._hashes[sha], "severity": 5, "score": 100, "detail": f"SHA-256 {sha} is on the blocklist"})
        ext, low = os.path.splitext(path)[1].lower(), data.lower()
        for r in self._patterns:
            try:
                if r.match(data, low, ext):
                    out.append({"engine": "pattern", "rule_id": f"RULE-{r.id}", "rule_name": r.name, "severity": r.severity, "score": 100, "detail": f"pattern rule '{r.name}' matched"})
            except Exception:  # noqa: BLE001
                self.stats["errors"] += 1
        if self._yara is not None:
            try:
                for m in self._yara.match(path, timeout=10, fast=True):
                    meta = self._yara_meta.get(m.namespace) or {}
                    out.append({"engine": "yara", "rule_id": f"RULE-{meta.get('id')}", "rule_name": meta.get("name") or m.rule, "severity": int(meta.get("severity") or 4),
                                "score": 100, "detail": f"YARA rule {m.rule} matched"})
            except Exception:  # noqa: BLE001
                self.stats["errors"] += 1
        if pol["heuristic"]["enabled"]:
            score, why = heuristic(path, data)
            if score >= pol["heuristic"]["threshold"]:
                out.append({"engine": "heuristic", "rule_id": "HEURISTIC-STATIC", "rule_name": "Static heuristics", "severity": 3 if score < 85 else 4, "score": score,
                            "detail": "; ".join(why)})
        for d in out:
            d["file_sha256"] = sha or None
        return out

    def handle(self, path: str, sha: Optional[str] = None, act: Optional[bool] = None) -> list[dict]:
        """Scan + report (+ quarantine when the policy says so). Returns the reported detections."""
        found = self.scan_file(path, sha)
        if not found:
            return []
        now = time.monotonic()
        reported, hard = [], [d for d in found if d["engine"] != "heuristic"]
        do_q = (self.policy["scan"]["action"] == "quarantine") if act is None else bool(act)
        qres = None
        if hard and do_q and self._quarantine is not None:
            try:
                qres = self._quarantine({"mode": "quarantine", "path": path, "sha256": hard[0].get("file_sha256") or None,
                                         "reason": f"endpoint protection: {hard[0]['rule_name']}"})
            except Exception as e:  # noqa: BLE001
                qres = {"ok": False, "error": str(e)}
            if qres.get("ok"):
                self.stats["quarantined"] += 1
        for d in found:
            key = (path, d["rule_id"], d.get("file_sha256"))
            if now - self._seen.get(key, -1e9) < DEDUP_SECONDS:
                continue
            self._seen[key] = now
            action = "detected"
            if d["engine"] != "heuristic" and qres is not None:
                action = "quarantined" if qres.get("ok") else "quarantine_failed"
            ev = self._event(d, path, action)
            if qres is not None and d["engine"] != "heuristic":
                ev["quarantine_id"] = qres.get("quarantine_id")
                if not qres.get("ok"):
                    ev["detail"] += f" | quarantine failed: {qres.get('error')}"
            self._dispatch(ev, self._mi)
            self.stats["detections"] += 1
            reported.append(ev)
        if len(self._seen) > 5000:
            for k in [k for k, t in self._seen.items() if now - t > DEDUP_SECONDS]:
                self._seen.pop(k, None)
        return reported

    def _event(self, d: dict, path: Optional[str], action: str, **extra) -> dict:
        return {"category": "epp_detection", "timestamp": _now(), "severity": SEV.get(int(d.get("severity") or 4), "high"), "engine": d["engine"],
                "rule_id": str(d["rule_id"])[:64], "rule_name": str(d["rule_name"])[:255], "score": int(d.get("score") or 0), "action": action,
                "file_path": path, "file_name": os.path.basename(path) if path else None, "file_sha256": d.get("file_sha256"), "detail": str(d.get("detail") or "")[:1800],
                "policy_version": self.policy["version"], **extra}

    def _worker(self) -> None:
        asked = time.monotonic()
        while not self._stop.is_set():
            if time.monotonic() - asked > POLICY_RECHECK_SECONDS:
                # a change made while this machine was offline: the server answers only when its version differs
                asked = time.monotonic()
                try:
                    self.request_policy()
                except Exception:  # noqa: BLE001
                    pass
            try:
                path, sha = self._q.get(timeout=1.0)
            except queue.Empty:
                continue
            t0 = time.monotonic()
            try:
                self.handle(path, sha)
            except Exception:  # noqa: BLE001
                self.stats["errors"] += 1
            # self-limit: rest three times as long as the scan took, so scanning stays near a quarter of one core
            self._stop.wait(min(3 * (time.monotonic() - t0), 2.0))

    def scan_path(self, args: dict) -> dict:
        """Console command `epp_scan`: {"path": file or folder, "quarantine": bool, "max_files": 2000}."""
        path = (args or {}).get("path")
        if not path or not os.path.exists(path):
            return {"ok": False, "error": f"nothing at {path}", "at": _now()}
        cap, deadline = min(int(args.get("max_files") or 2000), 20000), time.monotonic() + 90
        files, truncated = [], False
        if os.path.isfile(path):
            files = [path]
        else:
            for root, dirs, names in os.walk(path):
                for n in names:
                    files.append(os.path.join(root, n))
                    if len(files) >= cap:
                        truncated = True
                        break
                if truncated:
                    break
        found, n = [], 0
        for f in files:
            if time.monotonic() > deadline:
                truncated = True
                break
            if self._excluded(f):
                continue
            n += 1
            for ev in self.handle(f, None, act=bool(args.get("quarantine")) if "quarantine" in args else None):
                found.append({k: ev.get(k) for k in ("file_path", "file_sha256", "engine", "rule_name", "score", "action", "detail")})
        return {"ok": True, "files": n, "detections": found, "truncated": truncated, "yara_available": _yara is not None, "at": _now()}

    # ransomware --------------------------------------------------------------
    def _ransom_file(self, action: str, path: str, old_path: Optional[str]) -> None:
        """path = where the file is now; old_path = its name before a rename."""
        now, rw = time.monotonic(), self.policy["ransomware"]
        for c in (path, old_path):
            if c and c in self._canaries and now - self._canaries[c] > 5:        # not our own write
                self._ransom("RANSOM-CANARY", "A guard file was changed", [f"{action} {c}"], pids=[], paths=[c])
                return
        ext = os.path.splitext(path)[1].lower()
        if action == "rename" and old_path:
            old_ext = os.path.splitext(old_path)[1].lower()
            if ext != old_ext and ext not in KNOWN_EXT and (old_ext in MAGIC or old_ext in TEXT_EXT):
                self._window.append((now, "rename:" + ext, path, f"{old_path} -> {path}"))
        elif action in ("create", "update"):
            if action == "create" and NOTE_RX.search(os.path.basename(path)):
                self._window.append((now, "note", path, path))
            if action == "create" and ext not in KNOWN_EXT and os.path.splitext(os.path.splitext(path)[0])[1].lower() in (set(MAGIC) | TEXT_EXT):
                self._window.append((now, "rename:" + ext, path, f"new file {path}"))        # report.pdf.locked written beside the original
            why = content_mismatch(path)
            if why:
                self._window.append((now, "content", path, f"{path}: {why}"))
        while self._window and now - self._window[0][0] > rw["seconds"]:
            self._window.popleft()
        if not self._window or now - self._last_ransom < 300:
            return
        kinds: dict[str, list] = {}
        for _, k, p, d in self._window:
            kinds.setdefault(k, []).append((p, d))
        need = rw["files"]
        for k, items in kinds.items():
            if k.startswith("rename:") and len(items) >= need:
                return self._ransom("RANSOM-MASS-RENAME", f"{len(items)} files renamed to '{k[7:]}' in {rw['seconds']} s", [d for _, d in items[:8]], pids=[], paths=[p for p, _ in items])
        if len(kinds.get("content", [])) >= need:
            items = kinds["content"]
            return self._ransom("RANSOM-MASS-ENCRYPT", f"{len(items)} files no longer match their type in {rw['seconds']} s", [d for _, d in items[:8]], pids=[], paths=[p for p, _ in items])
        notes = kinds.get("note", [])
        if len({os.path.dirname(p) for p, _ in notes}) >= 3:
            return self._ransom("RANSOM-NOTES", f"Ransom-note files appeared in {len({os.path.dirname(p) for p, _ in notes})} folders", [d for _, d in notes[:8]], pids=[], paths=[p for p, _ in notes])

    def _ransom(self, rule_id: str, title: str, evidence: list[str], pids: list, paths: list[str]) -> None:
        now = time.monotonic()
        if now - self._last_ransom < 300 and rule_id != "RANSOM-CANARY":
            return
        self._last_ransom = now
        self._window.clear()
        self.stats["ransomware"] += 1
        action_cfg = self.policy["ransomware"]["action"]
        actions, killed = [], []
        if action_cfg in ("kill", "kill_isolate") and self._killer is not None:
            try:
                killed = self._killer(pids, paths, self.policy["ransomware"]["exclude_processes"]) or []
            except Exception as e:  # noqa: BLE001
                actions.append(f"kill failed: {e}")
            actions += [f"killed {k}" for k in killed]
            if not killed:
                actions.append("no process could be tied to it; nothing was killed")
        iso = None
        if action_cfg == "kill_isolate" and self._isolate is not None:
            try:
                iso = self._isolate({"mode": "isolate", "auto_release_minutes": self.policy["ransomware"]["isolate_minutes"], "reason": f"ransomware behaviour: {title}"})
                actions.append("machine isolated" if iso.get("isolated") else f"isolation failed: {iso.get('error')}")
            except Exception as e:  # noqa: BLE001
                actions.append(f"isolation failed: {e}")
        act = "isolated" if (iso or {}).get("isolated") else "killed" if killed else "detected"
        d = {"engine": "ransomware", "rule_id": rule_id, "rule_name": title, "severity": 5, "score": 100,
             "detail": title + " | " + " ; ".join(evidence)[:1200] + (" | " + "; ".join(actions) if actions else "")}
        ev = self._event(d, paths[0] if paths else None, act, process_name=", ".join(killed)[:255] or None,
                         isolated=bool((iso or {}).get("isolated")), auto_release_at=(iso or {}).get("auto_release_at"))
        self._dispatch(ev, self._mi)
        self.stats["detections"] += 1

    # canaries ----------------------------------------------------------------
    def _sync_canaries(self) -> None:
        want = self.policy["ransomware"]["enabled"] and self.policy["ransomware"]["canaries"]
        if not want:
            for p in list(self._canaries):
                try:
                    os.remove(p)
                except OSError:
                    pass
                self._canaries.pop(p, None)
            return
        for d in self._canary_dirs():
            p = os.path.join(d, CANARY_NAME)
            if p in self._canaries and os.path.exists(p):
                continue
            try:
                self._canaries[p] = time.monotonic()
                with open(p, "wb") as f:
                    f.write(CANARY_BODY)
                if IS_WIN:
                    import subprocess
                    subprocess.run(["attrib", "+h", "+s", p], capture_output=True, timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except OSError:
                self._canaries.pop(p, None)

    # lifecycle ---------------------------------------------------------------
    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._worker, name="epp-scan", daemon=True)
        self._thread.start()
        try:
            self._sync_canaries()
            self.request_policy()
        except Exception:  # noqa: BLE001
            pass

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)


CANARY_NAME = ".radis-guard.docx"
CANARY_BODY = b"PK\x03\x04" + b"RADIS guard file. Do not change or delete: the RADIS agent watches it to notice ransomware.\n" * 8


def default_canary_dirs() -> list[str]:
    out = []
    try:
        if IS_WIN:
            base = os.path.join(os.environ.get("SystemDrive", "C:") + "\\", "Users")
            for u in os.listdir(base):
                d = os.path.join(base, u, "Documents")
                if os.path.isdir(d) and u.lower() not in ("public", "default", "default user", "all users"):
                    out.append(d)
        else:
            for u in os.listdir("/home"):
                d = os.path.join("/home", u)
                if os.path.isdir(d):
                    out.append(os.path.join(d, "Documents") if os.path.isdir(os.path.join(d, "Documents")) else d)
            if os.path.isdir("/root"):
                out.append("/root")
    except OSError:
        pass
    return out[:50]


def kill_suspects(pids: list, paths: list[str], exclude=()) -> list[str]:
    """Kill the process(es) behind a ransomware finding: the given pids, else every process that holds one of the
    affected files (or a file in their folders) open for writing. The agent, PID 1 and system-critical programs
    are refused exactly like Kill process; so is every process name in `exclude` (the policy's exclusions). Returns ["name (pid N)", ...] of what was killed."""
    import psutil
    from collectors import response_actions as RA
    own = RA.own_pids()
    dirs = {os.path.dirname(p) for p in paths if p}
    skip = {str(x).lower() for x in exclude or ()}
    targets = []
    for pid in pids or []:
        try:
            targets.append(psutil.Process(int(pid)))
        except (psutil.Error, ValueError, TypeError):
            continue
    if not targets and dirs:
        for p in psutil.process_iter(["pid"]):
            try:
                if p.pid in own:
                    continue
                for f in p.open_files():
                    if os.path.dirname(f.path) in dirs and getattr(f, "mode", "w") not in ("r",):
                        targets.append(p)
                        break
            except (psutil.Error, OSError):
                continue
    killed = []
    for p in targets[:5]:
        try:
            if RA.refusal(p, own) or p.name().lower() in skip:
                continue
            label = f"{p.name()} (pid {p.pid})"
            p.kill()
            killed.append(label)
        except (psutil.Error, OSError):
            continue
    return killed


_instance: Optional[EndpointProtection] = None


def get() -> Optional[EndpointProtection]:
    return _instance


def create(dispatch: Callable, machine_info: dict) -> EndpointProtection:
    global _instance
    from collectors import file_quarantine, host_isolation
    _instance = EndpointProtection(dispatch, machine_info, quarantine=file_quarantine.quarantine_file,
                                   isolate=host_isolation.isolate_host, killer=kill_suspects)
    return _instance


def tap(dispatch: Callable) -> Callable:
    """Wrap the agent's dispatch so the protection engine sees every event before it is sent."""
    def tapped(event_dict: dict, machine_info):
        inst = _instance
        if inst is not None and event_dict.get("category") in ("file", "process"):
            inst.observe(event_dict)
        dispatch(event_dict, machine_info)
    return tapped


def _need(fn: str):
    def run(args):
        inst = _instance
        if inst is None:
            return {"success": False, "ok": False, "error": "endpoint protection is not running on this agent"}
        return getattr(inst, fn)(args) if fn != "status" else inst.status()
    return run


register("epp_policy", _need("apply_policy"))
register("epp_status", _need("status"))
register("epp_scan", _need("scan_path"))
