"""
config/perf.py — how often each collector works (CPU budget vs. visibility).

One switch in the agent's .env picks a profile:

    AGENT_PERF_PROFILE=balanced        # default
    AGENT_PERF_PROFILE=low             # servers / VDI where the agent must stay out of the way
    AGENT_PERF_PROFILE=max-visibility  # incident response: shortest intervals, no coalescing

and any single value can be overridden with its own key (clamped to the bounds below):

    key                          balanced  low    max-vis  bounds       meaning
    PROCESS_POLL_SECONDS         1.5       3.0    1.0      0.5 – 30     new/exited process check (cheap: PID list diff; a process must live this long to be seen)
    PROCESS_RESOURCE_SECONDS     30        60     15       5 – 600      CPU/RAM spike scan over all processes (shared with the snapshot's top process)
    NETWORK_POLL_SECONDS         2.0       5.0    1.0      0.5 – 60     connection table poll (unchanged table: no per-process work)
    NETWORK_IDLE_MAX_SECONDS     10        15     1.0      = – 120      back-off ceiling while the table does not change
    USB_POLL_SECONDS             10        15     2.0      1 – 60       removable-drive check
    USB_FULL_RESCAN_SECONDS      120       300    15       10 – 3600    full partition enumeration even if nothing changed
    AUTH_POLL_SECONDS            5.0       10     2.0      1 – 60       Windows Security log poll
    AUTH_TAIL_SECONDS            0.5       1.0    0.25     0.1 – 5      Linux auth log tail sleep when idle
    AI_POLICY_WATCH_SECONDS      2.0       5.0    1.0      0.5 – 60     AI policy observe loop (reads the network collector's table, never walks it itself)
    AI_POLICY_COUNTER_SECONDS    10        30     2.0      1 – 300      firewall drop-counter read (enforce mode)
    RESOURCE_POLL_SECONDS        10        30     10       5 – 600      resource_snapshot event
    RESOURCE_HEAVY_EVERY         3         3      1        1 – 60       connections + top-process scan every Nth snapshot
    APM_WEB_POLL_SECONDS         1.0       2.0    1.0      0.25 – 10    access-log tail
    FILE_DEBOUNCE_SECONDS        1.0       3.0    0        0 – 30       at most one "update" per file per window
    FILE_HASH_MAX_MB             64        16     0        0 – 4096     larger files are reported without hashes (0 = no limit)
    FILE_HASH_ENABLED            1         1      1        0 – 1        0 = never hash watched files (executables started are still hashed)
    AGENT_CPU_BUDGET_PERCENT     4         3      0        0 – 100      self-limit: mean CPU (% of one core, 60 s) above which the
                                                                        agent steps collectors down (utils/agent_perf.py); 0 = off
    FILE_DEFAULT_IGNORES         1         1      1        0 – 1        0 = do not apply the built-in churn-folder exclusions below
    FILE_IGNORE_DIRS             (empty)                                extra folders the file watcher skips, ";"-separated
    FILE_IGNORE_PATTERNS         (empty)                                extra glob patterns (full path, case-insensitive) it skips
    FILE_HASH_EXTENSIONS         built-in list                          which extensions get sha256/sha1/md5 (executables, scripts,
                                                                        installers, documents, archives, keys, configs); other files are
                                                                        reported without hashes and change-detected by size+mtime

The file watcher skips, by default, the folders that only ever churn (browser
and app caches, Temp, OneDrive/Teams sync and cache stores, UWP package state,
thumbnail/notification/INetCache, crash dumps, registry hive logs on Windows;
~/.cache, Trash, journald, wtmp/btmp/lastlog, systemd private temp on Linux) —
see collectors/file_collector.py DEFAULT_IGNORE_PATTERNS / DEFAULT_IGNORE_NAMES.

Everything here is read once at start; the agent prints the active values.
"""
from __future__ import annotations

import os
from typing import Dict, Tuple

from config import unique_info as _ui  # noqa: F401  (loads the .env next to the binary first)

DEFAULT_PROFILE = "balanced"

# key: (balanced, low, max-visibility, min, max)
_TABLE: Dict[str, Tuple[float, float, float, float, float]] = {
    "PROCESS_POLL_SECONDS":      (1.5, 3.0, 1.0, 0.5, 30),
    "PROCESS_RESOURCE_SECONDS":  (30, 60, 15, 5, 600),
    "NETWORK_POLL_SECONDS":      (2.0, 5.0, 1.0, 0.5, 60),
    "NETWORK_IDLE_MAX_SECONDS":  (10, 15, 1.0, 0.5, 120),
    "USB_POLL_SECONDS":          (10, 15, 2.0, 1, 60),
    "USB_FULL_RESCAN_SECONDS":   (120, 300, 15, 10, 3600),
    "AUTH_POLL_SECONDS":         (5.0, 10, 2.0, 1, 60),
    "AUTH_TAIL_SECONDS":         (0.5, 1.0, 0.25, 0.1, 5),
    "AI_POLICY_WATCH_SECONDS":   (2.0, 5.0, 1.0, 0.5, 60),
    "AI_POLICY_COUNTER_SECONDS": (10, 30, 2.0, 1, 300),
    "RESOURCE_POLL_SECONDS":     (10, 30, 10, 5, 600),
    "RESOURCE_HEAVY_EVERY":      (3, 3, 1, 1, 60),
    "APM_WEB_POLL_SECONDS":      (1.0, 2.0, 1.0, 0.25, 10),
    "FILE_DEBOUNCE_SECONDS":     (1.0, 3.0, 0, 0, 30),
    "FILE_HASH_MAX_MB":          (64, 16, 0, 0, 4096),
    "FILE_HASH_ENABLED":         (1, 1, 1, 0, 1),
    "FILE_DEFAULT_IGNORES":      (1, 1, 1, 0, 1),
    "AGENT_CPU_BUDGET_PERCENT":  (4, 3, 0, 0, 100),
}
PROFILES = ("balanced", "low", "max-visibility")
_ALIASES = {"max": "max-visibility", "maxvisibility": "max-visibility", "max_visibility": "max-visibility",
            "visibility": "max-visibility", "default": "balanced", "normal": "balanced", "minimal": "low"}
_INT_KEYS = {"RESOURCE_HEAVY_EVERY", "FILE_HASH_ENABLED", "FILE_DEFAULT_IGNORES"}


def _profile_name(raw) -> Tuple[str, str | None]:
    name = (raw or "").strip().lower()
    if not name:
        return DEFAULT_PROFILE, None
    name = _ALIASES.get(name, name)
    if name not in PROFILES:
        return DEFAULT_PROFILE, f"unknown AGENT_PERF_PROFILE={raw!r} — using {DEFAULT_PROFILE}"
    return name, None


def load(env=None) -> dict:
    """Resolve the profile and every override. `env` defaults to os.environ.
    Returns {"profile": name, "warnings": [...], "overrides": [...], <KEY>: value, ...}."""
    env = os.environ if env is None else env
    name, warn = _profile_name(env.get("AGENT_PERF_PROFILE"))
    col = PROFILES.index(name)
    out: dict = {"profile": name, "warnings": [warn] if warn else [], "overrides": []}
    for key, row in _TABLE.items():
        val = row[col]
        lo, hi = row[3], row[4]
        raw = env.get(key)
        if raw not in (None, ""):
            try:
                v = float(str(raw).strip())
                if v != v:                              # NaN
                    raise ValueError
                clamped = min(max(v, lo), hi)
                if clamped != v:
                    out["warnings"].append(f"{key}={raw} is outside {lo:g}–{hi:g}; using {clamped:g}")
                val = clamped
                out["overrides"].append(key)
            except ValueError:
                out["warnings"].append(f"{key}={raw!r} is not a number — using the profile value {val:g}")
        out[key] = int(round(val)) if key in _INT_KEYS else float(val)
    # the back-off ceiling can never be shorter than the base poll
    out["NETWORK_IDLE_MAX_SECONDS"] = max(out["NETWORK_IDLE_MAX_SECONDS"], out["NETWORK_POLL_SECONDS"])
    out["FILE_IGNORE_DIRS"] = [p.strip() for p in (env.get("FILE_IGNORE_DIRS") or "").split(";") if p.strip()]
    out["FILE_IGNORE_PATTERNS"] = [p.strip() for p in (env.get("FILE_IGNORE_PATTERNS") or "").split(";") if p.strip()]
    raw_ext = (env.get("FILE_HASH_EXTENSIONS") or "").strip()
    out["FILE_HASH_EXTENSIONS"] = None if not raw_ext else sorted(
        {("." + e.strip().lstrip(".").lower()) for e in raw_ext.replace(",", ";").split(";") if e.strip()})
    return out


def summary(s: dict) -> str:
    """One line for the agent log."""
    def g(k):
        return f"{s[k]:g}"
    hash_cap = "no limit" if not s["FILE_HASH_MAX_MB"] else f"{g('FILE_HASH_MAX_MB')} MB"
    parts = [
        f"process {g('PROCESS_POLL_SECONDS')}s (spikes {g('PROCESS_RESOURCE_SECONDS')}s)",
        f"network {g('NETWORK_POLL_SECONDS')}s (idle up to {g('NETWORK_IDLE_MAX_SECONDS')}s)",
        f"usb {g('USB_POLL_SECONDS')}s (full rescan {g('USB_FULL_RESCAN_SECONDS')}s)",
        f"auth {g('AUTH_POLL_SECONDS')}s",
        f"ai-policy {g('AI_POLICY_WATCH_SECONDS')}s (counters {g('AI_POLICY_COUNTER_SECONDS')}s)",
        f"resource {g('RESOURCE_POLL_SECONDS')}s (heavy every {s['RESOURCE_HEAVY_EVERY']})",
        f"file debounce {g('FILE_DEBOUNCE_SECONDS')}s, hash limit {hash_cap}"
        + ("" if s["FILE_HASH_ENABLED"] else " (hashing off)"),
        f"cpu budget {g('AGENT_CPU_BUDGET_PERCENT')}% of one core" if s["AGENT_CPU_BUDGET_PERCENT"] else "cpu budget off",
    ]
    extra = f"; overrides: {', '.join(s['overrides'])}" if s["overrides"] else ""
    return f"performance profile: {s['profile']} — " + ", ".join(parts) + extra


_settings: dict | None = None


def settings() -> dict:
    """The agent-wide settings (resolved once)."""
    global _settings
    if _settings is None:
        _settings = load()
    return _settings
