"""v9.3: APM error-log discovery is OS-aware — Windows servers are never told to look in /var/log."""
import importlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load(monkeypatch, name):
    monkeypatch.setattr(os, "name", name)
    import collectors.apm_evidence as E
    return importlib.reload(E)


def test_windows_candidates_come_from_the_exe_and_windows_defaults(monkeypatch):
    E = _load(monkeypatch, "nt")
    try:
        c = E.web_error_candidates({"engine": "nginx", "exe_path": "D:/web/nginx-1.26/nginx.exe"})
        assert c[0].replace("\\", "/") == "D:/web/nginx-1.26/logs/error.log"
        assert not any(p.startswith("/var/") for p in c)
        a = E.web_error_candidates({"engine": "apache", "exe_path": "C:/Apache24/bin/httpd.exe"})
        assert a[0].replace("\\", "/") == "C:/Apache24/logs/error.log"
        assert not any(p.startswith("/var/") for p in a)
        assert all(not p.startswith("/var/") for _, p in E.DB_LOG_GLOBS) and all(not p.startswith("/") for p in E.APP_LOG_GLOBS)
    finally:
        monkeypatch.setattr(os, "name", "posix")
        importlib.reload(E)


def test_linux_candidates_unchanged_and_no_windows_paths(monkeypatch):
    E = _load(monkeypatch, "posix")
    c = E.web_error_candidates({"engine": "nginx", "exe_path": "/usr/sbin/nginx"})
    assert "/var/log/nginx/error.log" in c and not any(p.startswith("C:") for p in c)


def test_discover_finds_the_log_next_to_the_exe(tmp_path, monkeypatch):
    E = _load(monkeypatch, "posix")
    exe = tmp_path / "nginx" / "sbin" / "nginx"
    exe.parent.mkdir(parents=True)
    exe.write_text("")
    log = tmp_path / "nginx" / "logs" / "error.log"
    log.parent.mkdir(parents=True)
    log.write_text("2026/11/06 10:00:00 [error] 1#1: boom\n")
    found = E.discover(web_servers=[{"engine": "nginx", "exe_path": str(exe)}])
    assert ("web", str(log), "web_error") in found["logs"]
