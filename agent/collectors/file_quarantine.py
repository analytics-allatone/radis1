"""collectors/file_quarantine.py - move a suspect file into a protected vault on this endpoint (v9.19.0).

The console command `quarantine_file` takes a file out of harm's way without deleting it: it is moved into a vault
folder next to the agent, stripped of its execute permission, and recorded with where it came from and its SHA-256,
so it can be restored byte-for-byte later (false positives happen). The file never leaves the endpoint - nothing is
uploaded to the server.

    args = {"mode": "quarantine" | "restore" | "list" | "delete",
            "path": "/home/u/evil.sh",        # for quarantine
            "sha256": "ab12...",              # optional: refuse if the file's hash is not this (it changed under us)
            "quarantine_id": "q_ab12cd",      # for restore / delete
            "restore_path": "...",            # restore somewhere other than the original path (optional)
            "overwrite": false,               # restore even if a file is at the target (optional)
            "reason": "..."}

Never quarantined: the agent's own program, a directory, a symlink, PID-1-critical system files (a short deny-list of
paths whose removal would break the OS). The vault keeps the original mode and owner so a restore is exact.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import sys
import time
from datetime import datetime, timezone
from typing import Optional

from utils.commands import register

IS_WIN = sys.platform == "win32"
VAULT_NAME = "quarantine"
SIDECAR = "entry.json"
MAX_BYTES = 2 * 1024 * 1024 * 1024        # 2 GB - do not try to move something enormous

# removing one of these would break the machine; refuse even if a rule names it
CRITICAL = {
    "/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/lib", "/lib64", "/etc", "/boot", "/proc", "/sys", "/dev",
    "/bin/sh", "/bin/bash", "/sbin/init", "/usr/lib/systemd/systemd", "/etc/passwd", "/etc/shadow", "/etc/fstab",
}
CRITICAL_WIN_PREFIX = ("c:\\windows\\system32", "c:\\windows\\syswow64", "c:\\windows\\winsxs")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _vault_dir(vault: Optional[str] = None) -> str:
    if vault:
        return vault
    base = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
    return os.path.join(base, VAULT_NAME)


def _agent_exe() -> str:
    return os.path.abspath(sys.executable if getattr(sys, "frozen", False) else sys.argv[0] or "")


def _sha256(path: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 256), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path)) if IS_WIN else os.path.abspath(path)


def critical_reason(path: str) -> Optional[str]:
    n = _norm(path)
    low = n.lower()
    if _agent_exe() and os.path.normcase(_agent_exe()) == os.path.normcase(n):
        return "this is the RADIS agent's own program"
    if IS_WIN:
        if any(low.startswith(p) for p in CRITICAL_WIN_PREFIX):
            return "a Windows system file"
    else:
        if n in CRITICAL or n.rstrip("/") in CRITICAL:
            return "a system-critical file"
    return None


def _meta(path: str) -> dict:
    try:
        st = os.lstat(path)
    except OSError:
        return {}
    out = {"size_bytes": st.st_size, "permissions": oct(stat.S_IMODE(st.st_mode))}
    try:
        if not IS_WIN:
            import grp
            import pwd
            out["owner"] = f"{pwd.getpwuid(st.st_uid).pw_name}:{grp.getgrgid(st.st_gid).gr_name}"
            out["uid"], out["gid"] = st.st_uid, st.st_gid
    except Exception:  # noqa: BLE001
        pass
    return out


def _entry_dir(vault: str, qid: str) -> str:
    return os.path.join(vault, qid)


def _valid_qid(qid) -> bool:
    """Ids are made here ("q_" + 12 hex). Anything else (a path, "..") is never joined to the vault path."""
    return isinstance(qid, str) and re.fullmatch(r"q_[0-9a-f]{12}", qid) is not None


def _write_sidecar(vault: str, qid: str, data: dict) -> None:
    with open(os.path.join(_entry_dir(vault, qid), SIDECAR), "w") as f:
        json.dump(data, f)


def _read_sidecar(vault: str, qid: str) -> Optional[dict]:
    try:
        with open(os.path.join(_entry_dir(vault, qid), SIDECAR)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _quarantine(args: dict, vault: str) -> dict:
    path = args.get("path")
    if not path:
        return {"ok": False, "error": "give the path of the file to quarantine", "at": _now()}
    src = os.path.abspath(path)
    if not os.path.exists(src):
        return {"ok": False, "error": f"no file at {src}", "at": _now()}
    if os.path.islink(src):
        return {"ok": False, "error": "that is a symlink, not a file", "at": _now()}
    if os.path.isdir(src):
        return {"ok": False, "error": "that is a directory, not a file", "at": _now()}
    why = critical_reason(src)
    if not why and os.path.commonpath([os.path.realpath(src), os.path.realpath(vault)]) == os.path.realpath(vault):
        why = "it is already inside the quarantine vault"
    if why:
        return {"ok": False, "error": f"refused: {why}", "at": _now()}
    meta = _meta(src)
    if meta.get("size_bytes", 0) > MAX_BYTES:
        return {"ok": False, "error": f"the file is larger than {MAX_BYTES // (1024 * 1024)} MB", "at": _now()}
    sha = _sha256(src)
    want = (args.get("sha256") or "").lower().strip()
    if want and sha and want != sha:
        return {"ok": False, "error": f"the file's hash is {sha}, not the {want} expected - it changed; not quarantined", "at": _now()}
    qid = "q_" + hashlib.sha256(f"{src}:{time.time()}".encode()).hexdigest()[:12]
    edir = _entry_dir(vault, qid)
    try:
        os.makedirs(edir, exist_ok=True)
        if not IS_WIN:
            os.chmod(edir, 0o700)
        dest = os.path.join(edir, "blob")
        shutil.move(src, dest)
        if not IS_WIN:
            try:
                os.chmod(dest, 0o600)          # strip execute: it cannot run from the vault
            except OSError:
                pass
    except (OSError, shutil.Error) as e:
        hint = " (it may be running or locked - stop or kill it first)" if IS_WIN else ""
        return {"ok": False, "error": f"could not move the file: {e}{hint}", "at": _now()}
    entry = {"quarantine_id": qid, "original_path": src, "file_name": os.path.basename(src), "sha256": sha,
             "reason": args.get("reason"), "quarantined_at": _now(), "status": "quarantined", **meta}
    _write_sidecar(vault, qid, entry)
    return {"ok": True, **entry, "at": _now()}


def _restore(args: dict, vault: str) -> dict:
    qid = args.get("quarantine_id")
    if not qid:
        return {"ok": False, "error": "give the quarantine_id to restore", "at": _now()}
    entry = _read_sidecar(vault, qid) if _valid_qid(qid) else None
    if entry is None:
        return {"ok": False, "error": "no such quarantine entry on this machine", "at": _now()}
    if entry.get("status") != "quarantined":
        return {"ok": False, "error": f"this entry is {entry.get('status')}, not restorable", "at": _now()}
    blob = os.path.join(_entry_dir(vault, qid), "blob")
    if not os.path.exists(blob):
        return {"ok": False, "error": "the vault copy is missing", "at": _now()}
    target = os.path.abspath(args.get("restore_path") or entry["original_path"])
    if os.path.exists(target) and not args.get("overwrite"):
        return {"ok": False, "error": f"a file is already at {target}; pass overwrite to replace it", "at": _now()}
    try:
        os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
        shutil.move(blob, target)
        perm = entry.get("permissions")
        if perm and not IS_WIN:
            try:
                os.chmod(target, int(perm, 8))
            except (OSError, ValueError):
                pass
            if entry.get("uid") is not None:
                try:
                    os.chown(target, entry["uid"], entry.get("gid", -1))
                except OSError:
                    pass
    except (OSError, shutil.Error) as e:
        return {"ok": False, "error": f"could not restore the file: {e}", "at": _now()}
    entry["status"] = "restored"
    entry["restored_at"] = _now()
    entry["restored_to"] = target
    _write_sidecar(vault, qid, entry)
    return {"ok": True, "quarantine_id": qid, "restored_to": target, "sha256_after": _sha256(target), "at": _now()}


def _list(vault: str) -> dict:
    out = []
    try:
        for qid in sorted(os.listdir(vault)):
            e = _read_sidecar(vault, qid)
            if e:
                out.append({k: e.get(k) for k in ("quarantine_id", "original_path", "file_name", "sha256", "size_bytes",
                                                  "permissions", "owner", "status", "reason", "quarantined_at", "restored_at")})
    except OSError:
        pass
    return {"ok": True, "entries": out, "at": _now()}


def _delete(args: dict, vault: str) -> dict:
    qid = args.get("quarantine_id")
    entry = _read_sidecar(vault, qid) if _valid_qid(qid) else None
    if entry is None:
        return {"ok": False, "error": "no such quarantine entry", "at": _now()}
    try:
        shutil.rmtree(_entry_dir(vault, qid), ignore_errors=True)
    except OSError as e:
        return {"ok": False, "error": str(e), "at": _now()}
    return {"ok": True, "quarantine_id": qid, "deleted": True, "at": _now()}


def quarantine_file(args: dict, vault: Optional[str] = None) -> dict:
    """Console command `quarantine_file`. See the module docstring."""
    args = args or {}
    vault = _vault_dir(vault)
    try:
        os.makedirs(vault, exist_ok=True)
        if not IS_WIN:
            os.chmod(vault, 0o700)
    except OSError as e:
        return {"ok": False, "error": f"cannot open the quarantine vault: {e}", "at": _now()}
    mode = (args.get("mode") or "quarantine").lower()
    if mode == "quarantine":
        return _quarantine(args, vault)
    if mode == "restore":
        return _restore(args, vault)
    if mode == "list":
        return _list(vault)
    if mode == "delete":
        return _delete(args, vault)
    return {"ok": False, "error": f"unknown mode {mode!r} (quarantine, restore, list or delete)", "at": _now()}


register("quarantine_file", quarantine_file)
