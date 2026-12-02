"""
collectors/profiler/commands.py - code-level profiling commands (v9.6.2), registered through
utils/commands.py:

    apm_profile_targets  {sample?: seconds}            the applications on this host that can be profiled
                         -> {success, os, targets: [{key, language, label, pids, processes, user, cpu_percent,
                             rss_mb, cmdline, container, tool: {name, path, ready, hint, mode}}], languages}
    apm_profile_start    {session_id, key, duration_s, hz?}   start an on-demand profile (5 s - 1 h)
    apm_profile_status   {session_id, after?}          state, progress and the slices after seq `after`
    apm_profile_cancel   {session_id}
    apm_profile_pull     {targets: [{key, hz?, every_s?, slice_s?}], after: {key: seq}}
                         the always-on list the server wants + hand over the buffered slices

A slice: {seq, start, end, seconds, samples, interval_ms, tool, language, label, pids, notes,
truncated, stacks: {"root;...;leaf": samples}}. See runtime.py for how sessions and the
always-on sampler work, samplers.py for what each tool does to the process (nothing is
installed, changed or restarted).
"""
import sys

from utils.commands import register
from collectors.profiler import detect
from collectors.profiler.runtime import RT


def apm_profile_targets(args: dict) -> dict:
    try:
        sample = max(0.0, min(1.0, float((args or {}).get("sample") or 0.3)))
    except (TypeError, ValueError):
        sample = 0.3
    rows = detect.targets(sample)
    for r in rows:
        r.pop("exe", None)
        r["pids"] = r["pids"][:50]
    return {"success": True, "os": "windows" if sys.platform == "win32" else sys.platform, "targets": rows,
            "languages": list(detect.LANGUAGES), "max_pids": detect.MAX_PIDS}


register("apm_profile_targets", apm_profile_targets)
register("apm_profile_start", RT.start)
register("apm_profile_status", RT.status)
register("apm_profile_cancel", RT.cancel)
register("apm_profile_pull", RT.pull)
