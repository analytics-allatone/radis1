"""The real agent backup / restore code as a helper process for the server's end-to-end tests (v9.6.0).

    python3 tests/agent_shim.py <path to agent/>     reads {"command", "args"} JSON lines on stdin, answers one JSON line each

The agent's packages (collectors, utils) have the same names as the server's, so they cannot be imported into the
test process. GLX_SHIM_SERVICES = {"service name": {engine, host, port, dbname}} stands in for the database
services the agent's inspector knows.
"""
import json
import os
import sys

sys.path.insert(0, sys.argv[1])
real_stdout = sys.stdout
sys.stdout = sys.stderr                      # the agent's own prints must not mix with the answers

from collectors import apm_db  # noqa: E402
from collectors import backup_agent as BA  # noqa: E402
from collectors import backup_restore as BR  # noqa: E402

SERVICES = json.loads(os.environ.get("GLX_SHIM_SERVICES") or "{}")
apm_db.find_service = lambda name, engine=None: ((SERVICES[name].get("engine") or engine, name, dict(SERVICES[name])) if name in SERVICES else None)
CMDS = {"backup_run": BA.backup_run, "backup_status": BA.backup_status, "backup_upload": BA.backup_upload, "backup_cancel": BA.backup_cancel,
        "backup_restore": BR.backup_restore, "backup_restore_status": BR.backup_restore_status, "backup_restore_cancel": BR.backup_restore_cancel}

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    fn = CMDS.get(req.get("command"))
    try:
        if fn:
            res = fn(req.get("args") or {})
        else:                                    # v9.6.2: every other command through the agent's own registry
            from utils import commands as _registry
            res = _registry.dispatch(req.get("command"), req.get("args") or {})
            if res is None:
                res = {"success": False, "error": f"unsupported command {req.get('command')!r}"}
    except Exception as e:  # noqa: BLE001
        res = {"success": False, "error": f"shim: {e!r}"}
    real_stdout.write(json.dumps({"request_id": "shim", "command": req.get("command"), "result": res}, default=str) + "\n")
    real_stdout.flush()
