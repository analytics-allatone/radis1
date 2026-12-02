"""v9.6.0 agent: incremental file backups with their file list, ransomware signals, binary log / WAL helpers, the
restore's safety checks and a file restore through backup_restore (objects served over HTTP).

    cd agent && python -m pytest tests/test_backup_incr960.py -q
"""
import functools
import hashlib
import http.server
import io
import os
import sys
import tarfile
import threading
import time
from datetime import datetime, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import backup_agent as BA  # noqa: E402
from collectors import backup_incr as BI  # noqa: E402
from collectors import backup_restore as BR  # noqa: E402


def _wait(fn, job_id, busy):
    for _ in range(400):
        st = fn({"job_id": job_id})
        if st["state"] not in busy:
            return st
        time.sleep(0.05)
    raise AssertionError("timeout")


def _backup(job_id, src, staging, btype, prev=None, run_id=1):
    r = BA.backup_run({"job_id": job_id, "kind": "app", "source": {"paths": [src], "staging_dir": staging, "min_free_gb": 0.001},
                       "options": {"compression": "gzip"}, "backup_type": btype, "policy": 9, "run_id": run_id,
                       "previous": prev or {}})
    assert r["success"], r
    st = _wait(BA.backup_status, job_id, ("dumping",))
    assert st["state"] == "ready", st
    path = BA.JOBS[job_id]["artifact"]["path"]
    data = open(path, "rb").read()
    BA.JOBS[job_id]["state"] = "batch_done"
    BA.backup_cancel({"job_id": job_id, "cleanup_only": True})          # the server confirmed the upload: state is saved
    return st["artifact"], data


def test_file_chain_and_restore(tmp_path):
    src, staging, bucket = tmp_path / "site", tmp_path / "staging", tmp_path / "bucket"
    (src / "sub").mkdir(parents=True)
    bucket.mkdir()
    for i in range(30):
        (src / f"f{i}.txt").write_text(f"file {i}\n" * 200)
    (src / "sub" / "keep.conf").write_text("a=1\n")
    a1, d1 = _backup("glx-1", str(src), str(staging), "full")
    assert a1["backup_type"] == "full" and a1["files"] == 31 and a1["source_bytes"] > a1["size"]
    # state folders are not job folders: the stale-job cleanup must never remove them
    assert os.path.isdir(staging / BI.STATE_DIR) and not BI.STATE_DIR.startswith("glx-") and not BI.WAL_DIR.startswith("glx-")
    time.sleep(0.02)
    (src / "f1.txt").write_text("changed\n")
    (src / "new.txt").write_text("new\n")
    os.remove(src / "f2.txt")
    a2, d2 = _backup("glx-2", str(src), str(staging), "incremental", {"run_id": 1}, run_id=2)
    assert a2["backup_type"] == "incremental" and a2["files"] == 2 and a2["position"]["deleted"] == 1 and not a2["ransomware"]["suspected"]
    with tarfile.open(fileobj=io.BytesIO(d2)) as tf:
        names = [m.name for m in tf]
    assert len(names) == 3 and BI.MANIFEST_NAME in names
    # the server names a previous backup the agent has no file list for: a full backup, with the reason
    a3, _ = _backup("glx-3", str(src), str(staging), "incremental", {"run_id": 77}, run_id=3)
    assert a3["backup_type"] == "full" and "file list of the previous backup" in a3["type_reason"]

    # restore full + incremental into a new folder
    for n, d in (("full.tar.gz", d1), ("inc.tar.gz", d2)):
        (bucket / n).write_bytes(d)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(bucket)))
    srv.RequestHandlerClass.log_message = lambda *a: None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    items = [{"role": "full", "run_id": 1, "name": "app-full.tar.gz", "url": f"{base}/full.tar.gz", "size": len(d1), "sha256": hashlib.sha256(d1).hexdigest()},
             {"role": "incremental", "run_id": 2, "name": "app-incremental.tar.gz", "url": f"{base}/inc.tar.gz", "size": len(d2), "sha256": hashlib.sha256(d2).hexdigest()}]
    out = tmp_path / "restored"
    try:
        r = BR.backup_restore({"job_id": "rst-1", "kind": "app", "items": items, "target_time": datetime.now(timezone.utc).isoformat(),
                               "target": {"dir": str(out)}, "space_factor": 0.001})
        assert r["success"], r
        st = _wait(BR.backup_restore_status, "rst-1", ("downloading", "restoring"))
        assert st["state"] == "done", st
        tree = os.path.join(st["result"]["files_dir"], str(src).lstrip("/"))
        got = sorted(os.listdir(tree))
        assert "new.txt" in got and "f2.txt" not in got and open(os.path.join(tree, "f1.txt")).read() == "changed\n" and len(got) == 31
        assert not os.path.exists(os.path.join(st["result"]["files_dir"], BI.MANIFEST_NAME)) and not os.path.exists(out / "download")
        assert all("url" not in i for i in BR.JOBS["rst-1"]["items"])              # links are forgotten when the job ends
        BR.backup_restore_cancel({"job_id": "rst-1"})
        # the same folder again: refused (never into an existing folder)
        again = BR.backup_restore({"job_id": "rst-2", "kind": "app", "items": items, "target_time": "2026-11-13T00:00:00Z", "target": {"dir": str(out)}})
        assert not again["success"] and "not empty" in again["error"]
        # an object that is not the one recorded: refused before anything is unpacked
        bad = [dict(items[0], sha256="0" * 64)]
        r = BR.backup_restore({"job_id": "rst-3", "kind": "app", "items": bad, "target_time": "2026-11-13T00:00:00Z",
                               "target": {"dir": str(tmp_path / "bad")}, "space_factor": 0.001})
        st = _wait(BR.backup_restore_status, "rst-3", ("downloading", "restoring"))
        assert st["state"] == "failed" and "CHECKSUM MISMATCH" in st["error"] and not os.path.exists(tmp_path / "bad" / "files")
    finally:
        srv.shutdown()


def test_ransomware_signals(tmp_path):
    prev = {str(tmp_path / f"d{i}.txt"): [10, 1] for i in range(100)}
    calm = BI.ransomware_signals({"changed": list(prev)[:5], "new": [], "deleted": []}, len(prev))
    assert not calm["suspected"] and calm["changed_pct"] == 5.0
    mass = BI.ransomware_signals({"changed": list(prev)[:40], "new": [], "deleted": []}, len(prev))
    assert mass["suspected"] and "40.0% of the files changed" in mass["reasons"][0]
    assert not BI.ransomware_signals({"changed": list(prev)[:40], "new": [], "deleted": []}, len(prev), threshold_pct=50)["suspected"]
    ext = BI.ransomware_signals({"changed": [], "new": [str(tmp_path / f"a{i}.docx.lockbit") for i in range(3)], "deleted": []}, len(prev))
    assert ext["suspected"] and ext["ransom_ext"] == 3
    note = BI.ransomware_signals({"changed": [], "new": [str(tmp_path / "README_TO_RESTORE_FILES.txt")], "deleted": []}, len(prev))
    assert note["suspected"] and note["notes"] == 1
    # text files that turned into random bytes
    files = []
    for i in range(8):
        p = tmp_path / f"t{i}.csv"
        p.write_bytes(os.urandom(4096))
        files.append(str(p))
    enc = BI.ransomware_signals({"changed": files, "new": [], "deleted": []}, 1000)
    assert enc["suspected"] and enc["high_entropy"] == 8 and "look encrypted" in enc["reasons"][0]
    for i in range(8):
        (tmp_path / f"t{i}.csv").write_text("id,name\n" + "1,alpha\n" * 400)
    assert not BI.ransomware_signals({"changed": files, "new": [], "deleted": []}, 1000)["suspected"]
    assert BI.entropy(b"") == 0.0 and BI.entropy(bytes(range(256)) * 4) == 8.0


def test_log_helpers():
    files = ["binlog.000003", "binlog.000004", "binlog.000005"]                   # the last one is still open
    assert BI.binlog_after(files, None, "binlog.000003") == ["binlog.000003", "binlog.000004"]
    assert BI.binlog_after(files, "binlog.000003", None) == ["binlog.000004"]
    assert BI.binlog_after(files, "binlog.000004", None) == []
    assert BI.seg_number("000000010000000000000009") + 1 == BI.seg_number("00000001000000000000000A")
    assert BI.seg_number("0000000100000000000000FF") + 1 == BI.seg_number("000000010000000100000000")
    assert BI.slot_name("42") == "glx_42" and BI.slot_name("My Policy!") == "glx_my_policy_"
    cmd = BI.build_pg_receivewal("pg_receivewal", {"host": "h", "port": 5433, "user": "u"}, "/w", "glx_1", "0/1000")
    assert cmd[cmd.index("-E") + 1] == "0/1000" and "-S" in cmd and "-n" in cmd and "--no-password" in cmd
    assert "--incremental=/m" in BI.build_pg_basebackup("pg_basebackup", {}, "/o", "l", "/m") and "-X" in BI.build_pg_basebackup("pg_basebackup", {}, "/o", "l")
    assert BI.build_mariabackup("mariabackup", "/c", "/t", "123")[-1] == "--incremental-lsn=123"
    assert "INCREMENTAL LEVEL 1" in BI.rman_script("incremental", "/r") and "ARCHIVELOG ALL NOT BACKED UP" in BI.rman_script("log", "/r")
    assert BA.POINT_IN_TIME >= BA.INCREMENTAL and ("postgresql", "pg_dump") not in BA.INCREMENTAL


def test_restore_safety(tmp_path):
    assert "absolute" in BR.target_problem("restore")
    assert "too close to the root" in BR.target_problem("/")
    full = tmp_path / "full"
    full.mkdir()
    (full / "x").write_text("x")
    assert "not empty" in BR.target_problem(str(full)) and "is a file" in BR.target_problem(str(full / "x"))
    assert BR.target_problem(str(tmp_path / "new")) is None
    (tmp_path / "empty").mkdir()
    assert BR.target_problem(str(tmp_path / "empty")) is None
    # archives that try to leave the folder are refused
    for name, link in (("../evil.txt", None), ("/etc/evil", None), ("ok/../../evil", None), ("lnk", "/etc/passwd")):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            ti = tarfile.TarInfo(name)
            if link:
                ti.type, ti.linkname = tarfile.LNKTYPE, link
            else:
                ti.size = 1
            tf.addfile(ti, io.BytesIO(b"x") if not link else None)
        p = tmp_path / "evil.tar"
        p.write_bytes(buf.getvalue())
        with pytest.raises(RuntimeError, match="unsafe"):
            BR.extract(str(p), str(tmp_path / "out"))
    assert not os.path.exists(tmp_path / "evil.txt")
    lines = BR.pg_conf_lines("/r/wal", datetime(2026, 11, 13, 5, 12, 7, 250000, tzinfo=timezone.utc), 5544, "/r")
    assert "recovery_target_time = '2026-11-13 05:12:07.250000+00'" in lines and "restore_command = 'cp \"/r/wal/%f\" \"%p\"'" in lines
    assert "port = 5544" in lines and "recovery_target_action = 'promote'" in lines and "archive_mode = off" in lines
    assert not any(x.startswith("recovery_target_time =") for x in BR.pg_conf_lines("/r/wal", None, 5544, "/r"))
    assert BR.binlog_start({"binlog_file": "binlog.000007", "binlog_pos": 889}) == ("binlog.000007", 889)
    assert BR.parse_time("2026-11-13T10:42:07+05:30") == datetime(2026, 11, 13, 5, 12, 7, tzinfo=timezone.utc)
    for mod in (BR, BI):
        src = open(mod.__file__, encoding="utf-8").read()
        assert all(ord(ch) < 128 for ch in src), mod.__name__
