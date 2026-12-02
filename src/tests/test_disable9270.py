"""v9.27.0 - Disable permanently: the server side of the agent command `software_disable`.

    cd src && python -m pytest tests/test_disable9270.py -q
"""
import asyncio
import os
import sys

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)

from response import actions as RA  # noqa: E402

PATH = "/home/applmgr/.ch7314/kafkaui-agent"


class _Db:
    def __init__(self):
        self.rows = []

    def add(self, row):
        self.rows.append(row)

    async def flush(self):
        pass


def _run(reply, mode="apply", args=None):
    sent = []

    async def request(agent, command, a=None, timeout=None):
        sent.append((agent, command, a, timeout))
        return reply

    db = _Db()
    row, res = asyncio.run(RA.disable(db, agent_name="oracleebsprod2", mode=mode, args=args or {"path": PATH, "items": ["a1"]}, reason="miner",
                                      actor="soc@allatone.in", mqtt_request=request))
    return row, res, sent, db


def test_kind_is_listed():
    assert "disable" in RA.KINDS


def test_summaries():
    assert RA.disable_summary("scan", {"success": True, "findings": [1], "processes": [1, 2], "launchers": []}) == ("ok", "scan: 2 running, 0 launcher(s), 1 start entry")
    assert RA.disable_summary("apply", {"success": True, "done": 4, "failed": 0}) == ("ok", "4 step(s) done")
    assert RA.disable_summary("apply", {"success": True, "done": 2, "failed": 1, "still_running": [1], "remaining": [1, 2]}) == \
        ("partial", "2 step(s) done, 1 failed; 1 still running; 2 start entries left")
    assert RA.disable_summary("apply", {"success": True, "done": 0, "failed": 2})[0] == "failed"
    assert RA.disable_summary("undo", {"success": True, "done": 2, "failed": 0}) == ("ok", "2 step(s) undone")
    assert RA.disable_summary("scan", {"success": False, "error": "refused: sshd is a system-critical program"})[0] == "refused"
    assert RA.disable_summary("scan", {"success": False, "error": "give the program's full path (it starts with /)"})[0] == "failed"


def test_apply_is_sent_and_recorded():
    reply = {"result": {"success": True, "id": "048275d011", "path": PATH, "done": 4, "failed": 0, "steps": [{"step": "kill", "ok": True, "detail": "killed"}],
                        "still_running": [], "remaining": []}}
    row, res, sent, db = _run(reply)
    agent, command, args, timeout = sent[0]
    assert (agent, command, timeout) == ("oracleebsprod2", "software_disable", RA.DISABLE_TIMEOUT)
    assert args == {"path": PATH, "items": ["a1"], "mode": "apply"}
    assert res["result"] == "ok" and res["summary"] == "4 step(s) done" and res["id"] == "048275d011"
    assert row is db.rows[0] and row.kind == "disable" and row.result == "ok" and row.actor == "soc@allatone.in"
    assert row.target == {"path": PATH, "mode": "apply"} and row.summary == "apply: 4 step(s) done" and row.reason == "miner"
    assert row.target_label == "kafkaui-agent"


def test_a_scan_changes_nothing_and_is_not_recorded():
    row, res, sent, db = _run({"result": {"success": True, "findings": [], "processes": [], "launchers": []}}, mode="scan", args={"path": PATH})
    assert row is None and db.rows == [] and res["result"] == "ok"
    assert sent[0][2] == {"path": PATH, "mode": "scan"}


def test_offline_agent_and_old_agent():
    row, res, _, _ = _run(None)
    assert row.result == "offline" and "nothing was changed" in res["summary"]
    row, res, _, _ = _run({"result": {"success": False, "error": "unsupported command 'software_disable' (category None)"}})
    assert row.result == "failed" and "older than 9.27.0" in res["summary"] and res["success"] is False


def test_undo_keeps_the_id():
    row, res, sent, _ = _run({"result": {"success": True, "id": "048275d011", "path": PATH, "done": 2, "failed": 0, "steps": []}}, mode="undo", args={"id": "048275d011"})
    assert sent[0][2] == {"id": "048275d011", "mode": "undo"}
    assert row.target == {"path": PATH, "mode": "undo", "disable_id": "048275d011"} and row.summary == "undo: 2 step(s) undone"


def test_access_control_covers_the_endpoints():
    from auth import rbac
    for path in ("/response/software-disable/scan", "/response/software-disable/apply", "/response/software-disable/undo"):
        covered, module = rbac.module_for(path)
        assert covered and module == "response", path
        assert rbac.level_for("POST", path) == "write"


def test_request_models():
    from pydantic import ValidationError
    from api.v1.response_api import DisableApplyIn, DisableUndoIn
    a = DisableApplyIn(agent_name="srv", path=PATH)
    assert a.items == [] and a.kill is True and a.lock_file is True
    with pytest.raises(ValidationError):
        DisableApplyIn(agent_name="srv", path=PATH, items=["x"] * 201)
    with pytest.raises(ValidationError):
        DisableUndoIn(agent_name="srv", id="../../etc")
    assert DisableUndoIn(agent_name="srv", id="048275d011").id == "048275d011"
