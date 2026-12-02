"""v9.4.1: a Windows upgrade that times out says why for the agent's version (no database needed)."""
import os
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _job(to="9.4.0"):
    t = datetime.now(timezone.utc) - timedelta(minutes=11)
    return SimpleNamespace(state="verifying", agent_name="w1", to_version=to, sent_at=t, last_event_at=t,
                           helper_log=None, error=None, finished_at=None, steps=[], events=[])


def _run(version, monkeypatch):
    from agent_updates import service as S
    j = _job()
    a = SimpleNamespace(os="windows", agent_version=version, update_report=None, last_seen_at=datetime.now(timezone.utc))
    monkeypatch.setattr(S, "_step", lambda job, step, detail="", t=None: None)   # the step log is not under test
    S._verify([j], {"w1": a}, datetime.now(timezone.utc))
    return j


def test_windows_934_to_940_mentions_the_queued_task_and_battery(monkeypatch):
    j = _run("9.3.4", monkeypatch)
    assert j.state == "failed" and "within 10 minutes" in j.error
    assert "battery" in j.error and "schtasks /Query /TN GuardLynx-Update-9.4.0" in j.error


def test_windows_before_934_keeps_the_manual_install_hint(monkeypatch):
    j = _run("9.2.1", monkeypatch)
    assert "before 9.3.4" in j.error and "battery" not in j.error


def test_windows_942_has_no_hint(monkeypatch):
    j = _run("9.4.2", monkeypatch)
    assert j.error.endswith("(it reports 9.4.2)")
