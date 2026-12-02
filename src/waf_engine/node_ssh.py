"""v9.13.0 - the console reaches a gateway host over SSH: fixed, read-only actions (containers, a
container's log, inspect, journalctl) and the container restart used by the Restart button.

* The console signs in with its OWN key pair (models.waf_ops_model.WafSshIdentity). The keys under
  Cloud & SSH keys are administrators' public keys - RADIS never had their private halves - so
  they cannot be used to sign in. The console's private key is Fernet-encrypted, never returned by
  the API and never logged.
* No free-form command exists: `build()` turns an action name and validated arguments into one of
  the command lines below; nothing a user types reaches a shell unquoted.
* The host's key is stored at the first Test and compared on every later connection.
"""
from __future__ import annotations

import asyncio
import json
import re
import shlex
from datetime import datetime, timezone
from typing import Optional

try:
    import asyncssh
    HAVE_SSH = True
except Exception:                                         # noqa: BLE001 - optional dependency
    asyncssh = None
    HAVE_SSH = False

READ_ACTIONS = ("ps", "logs", "inspect", "journal")
UPDATE_WRAPPER = "/usr/local/sbin/radis-gateway-update"     # v9.15: made by the setup lines; runs update-gateway.sh in the gateway folder
UPDATE_LOG = "radis-gateway-update.log"
UPDATE_EXIT = "RADIS-UPDATE-EXIT="
# The root-owned script on a gateway host that the update button starts (written by the setup lines, or by the
# console itself when it signs in with a key that has full sudo). It first takes the console's current
# update-gateway.sh: an older copy on the host may not know how to update that host.
WRAPPER_BODY = r"""#!/bin/bash
[ -r /etc/sentinel-waf/gateway.env ] && . /etc/sentinel-waf/gateway.env
D=${GATEWAY_DIR:-}
if [ -z "$D" ] || [ ! -f "$D/update-gateway.sh" ]; then for c in /root/gateway /opt/gateway /opt/sentinel-waf/gateway /home/*/gateway /root/*/gateway /home/*/*/gateway; do [ -f "$c/update-gateway.sh" ] && { D=$c; break; }; done; fi
[ -n "$D" ] && [ -f "$D/update-gateway.sh" ] || { echo "the gateway folder with update-gateway.sh was not found: run sudo bash update-gateway.sh once by hand in it (that records the folder)"; echo "RADIS-UPDATE-EXIT=2"; exit 2; }
if [ -n "${URL:-}" ] && [ -n "${TOKEN:-}" ] && command -v curl >/dev/null 2>&1; then
  T=$(mktemp); O=(); [ "${INSECURE:-0}" = 1 ] && O+=(-k); [ -n "${CA:-}" ] && O+=(--cacert "$CA")
  if curl -fsS "${O[@]}" --max-time 60 -H "X-Gateway-Token: $TOKEN" -o "$T" "$URL/api/v1/waf-gateway/update-script" 2>/dev/null && bash -n "$T" 2>/dev/null && grep -q sentinel-waf "$T"; then
    cp -f "$T" "$D/update-gateway.sh" && echo "using the update script of the console"
  fi
  rm -f "$T"
fi
cd "$D" && bash update-gateway.sh; rc=$?
echo "RADIS-UPDATE-EXIT=$rc"; exit $rc"""
MAX_OUTPUT = 400_000
TAIL_MIN, TAIL_MAX, TAIL_DEFAULT = 10, 2000, 200
CONNECT_TIMEOUT, RUN_TIMEOUT = 10.0, 25.0
UNITS = ("sentinel-waf-ha", "keepalived", "container-sentinel-waf", "docker", "podman")

_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-:]{0,253}[A-Za-z0-9])?$")
_USER = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,127}$")
_SECRET_KV = re.compile(r"(?i)\b([A-Z0-9_]*(?:TOKEN|PASSWORD|PASSWD|SECRET|APIKEY|API_KEY|PRIVATE_KEY|CRED)[A-Z0-9_]*)\s*([=:])\s*(\"[^\"]*\"|'[^']*'|\S+)")
_SECRET_NAME = re.compile(r"(?i)TOKEN|PASSWORD|PASSWD|SECRET|APIKEY|API_KEY|PRIVATE_KEY|CRED")


class SshError(Exception):
    """A sentence for the person at the console (never contains key material)."""

    def __init__(self, message: str, code: str = "ssh"):
        super().__init__(message)
        self.code = code


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── the console's key pair ───────────────────────────────────────────────────
def generate_identity() -> dict:
    """A new ed25519 key pair: {"public_key", "fingerprint", "private"} (private = OpenSSH text)."""
    if not HAVE_SSH:
        raise SshError("the SSH library (asyncssh) is not installed on the RADIS server: pip install asyncssh", "no_library")
    key = asyncssh.generate_private_key("ssh-ed25519", comment="guardlynx-console")
    return {"public_key": key.export_public_key("openssh").decode().strip(), "fingerprint": key.get_fingerprint("sha256"),
            "private": key.export_private_key("openssh").decode()}


async def get_identity(db, create: bool = False, actor: Optional[str] = None):
    from sqlalchemy import select
    from models.waf_ops_model import WafSshIdentity
    from utils.crypto import encrypt
    row = (await db.execute(select(WafSshIdentity).order_by(WafSshIdentity.id.desc()))).scalars().first()
    if row or not create:
        return row
    k = generate_identity()
    row = WafSshIdentity(public_key=k["public_key"], fingerprint=k["fingerprint"], private_enc=encrypt(k["private"]), created_by=actor)
    db.add(row)
    await db.flush()
    return row


async def identity_for(db, acc):
    """The key the console signs in to this host with: the stored key chosen for the host (v9.15.1 - the key that
    was attached when the machine was created), else the console's own. An object with public_key and
    private_enc, or None when there is none (or the chosen key's private half was removed)."""
    kid = getattr(acc, "ssh_key_id", None)
    if not kid:
        return await get_identity(db)
    from models.cloud_model import SshKeys
    k = await db.get(SshKeys, kid)
    return k if k is not None and k.private_enc else None


def no_key_reason(acc) -> str:
    if getattr(acc, "ssh_key_id", None):
        return ("the private key chosen for this host is no longer stored (Cloud & SSH keys): add it again, or choose another key "
                "under Host logs > SSH access")
    return "SSH access to this host is not set up: store host and user, then press Test"


def load_private_key(text: str, passphrase: Optional[str] = None) -> dict:
    """A pasted private key -> {"private": unencrypted OpenSSH text, "fingerprint": "SHA256:..."}.
    Raises SshError with a sentence; the key text is never part of it."""
    if not HAVE_SSH:
        raise SshError("the SSH library (asyncssh) is not installed on the RADIS server: pip install asyncssh", "no_library")
    t = (text or "").strip()
    if "PRIVATE KEY" not in t:
        raise SshError("this is not a private key: it must start with -----BEGIN ... PRIVATE KEY-----", "invalid")
    if "PuTTY-User-Key-File" in t:
        raise SshError("this is a PuTTY .ppk file: export it in PuTTYgen with Conversions > Export OpenSSH key", "invalid")
    try:
        k = asyncssh.import_private_key(t + "\n", passphrase or None)
    except asyncssh.KeyEncryptionError:
        raise SshError("the key is protected by a passphrase: enter it" if not passphrase else "the passphrase is not the one of this key", "passphrase") from None
    except Exception as e:                                 # noqa: BLE001 - never echo key material
        low = str(e).lower()
        if "passphrase must be specified" in low:
            raise SshError("the key is protected by a passphrase: enter it", "passphrase") from None
        if "bcrypt" in low:
            raise SshError("this key is protected by a passphrase and the RADIS server lacks the bcrypt library to open it. On the server: "
                           "pip install bcrypt, then restart RADIS - or save a copy of the key without passphrase (ssh-keygen -p -N \"\" -f COPY) "
                           "and paste that", "no_bcrypt") from None
        raise SshError("the private key could not be read: paste the whole file, from -----BEGIN to -----END", "invalid") from None
    return {"private": k.export_private_key("openssh").decode(), "fingerprint": k.get_fingerprint("sha256")}


def default_user(provider: Optional[str], image: Optional[str] = None) -> str:
    """The user a cloud image puts the creation key on."""
    p, img = (provider or "oci").lower(), (image or "").lower()
    if p == "linode":
        return "root"
    if "ubuntu" in img:
        return "ubuntu"
    if p == "azure":
        return "azureuser"
    if p == "aws":
        return "ec2-user"
    if p == "gcp":
        return "radis"
    return "opc"


def identity_out(row) -> Optional[dict]:
    """What the API may show: never the private key."""
    if not row:
        return None
    return {"public_key": row.public_key, "fingerprint": row.fingerprint, "created_by": row.created_by,
            "created_at": row.created_at.isoformat() if row.created_at else None}


# ── validation and the fixed command lines ───────────────────────────────────
def validate_access(host: str, port: int, username: str, container: str, allow_root: bool = False) -> dict:
    host, username, container = (host or "").strip(), (username or "").strip(), (container or "").strip() or "sentinel-waf"
    if not _HOST.match(host):
        raise SshError("the host must be an IP address or a host name (letters, digits, dots, dashes)", "invalid")
    if not 1 <= int(port) <= 65535:
        raise SshError("the port must be between 1 and 65535", "invalid")
    if not _USER.match(username):
        raise SshError("the user name may hold lower-case letters, digits, _ and - (at most 32 characters)", "invalid")
    if username == "root" and not allow_root:
        raise SshError("signing in as root is not allowed with the console's own key: use an ordinary user that may run the "
                       "container tool (see the setup lines on this page). Root is accepted only with the key that was "
                       "attached when the machine was created, where root is the machine's only user.", "invalid")
    if not _NAME.match(container):
        raise SshError("the container name may hold letters, digits, _ . and -", "invalid")
    return {"host": host, "port": int(port), "username": username, "container": container}


def clamp_tail(tail) -> int:
    try:
        n = int(tail)
    except (TypeError, ValueError):
        n = TAIL_DEFAULT
    return max(TAIL_MIN, min(TAIL_MAX, n))


def _rt(acc) -> str:
    rt = acc.runtime if acc.runtime in ("docker", "podman") else "podman"
    return ("sudo -n " if acc.use_sudo else "") + rt


def detect_command(acc) -> str:
    """Which container tool holds the gateway container (podman first: setup-waf.sh prefers it)."""
    sudo = "sudo -n " if acc.use_sudo else ""
    name = shlex.quote(acc.container)
    return ("for r in podman docker; do command -v $r >/dev/null 2>&1 || continue; "
            f"if {sudo}$r ps -a --format '{{{{.Names}}}}' 2>/dev/null | grep -qx {name}; then echo found:$r; exit 0; fi; echo has:$r; done; "
            f"{sudo}true 2>&1 | head -1")


def _unit_or(acc, verb: str, direct: str) -> str:
    """stop / start through the container's systemd unit when it has one (setup-waf.sh makes
    container-<name>.service for podman; stopped any other way, systemd starts it again)."""
    sudo = "sudo -n " if acc.use_sudo else ""
    unit = shlex.quote(f"container-{acc.container}.service")
    return f"if systemctl cat {unit} >/dev/null 2>&1; then {sudo}systemctl {verb} {unit}; else {direct}; fi"


def build(action: str, acc, container: Optional[str] = None, unit: Optional[str] = None, tail=None, hard: bool = False) -> str:
    """The one command line of an action. Raises SshError for anything not on the list.
    restart / stop / start always act on the gateway container of the access (never a chosen one)."""
    c = (container or acc.container or "").strip()
    if action in ("restart", "stop", "start"):
        c = (acc.container or "").strip()
    if action in ("logs", "inspect", "restart", "stop", "start") and not _NAME.match(c):
        raise SshError("the container name may hold letters, digits, _ . and -", "invalid")
    if action == "ps":
        return f"{_rt(acc)} ps -a --format '{{{{.Names}}}}|{{{{.Image}}}}|{{{{.Status}}}}'"
    if action == "logs":
        return f"{_rt(acc)} logs --timestamps --tail {clamp_tail(tail)} {shlex.quote(c)} 2>&1"
    if action == "inspect":
        return f"{_rt(acc)} inspect {shlex.quote(c)}"
    if action == "journal":
        u = (unit or "").strip()
        if not _UNIT.match(u):
            raise SshError("the unit name may hold letters, digits, @ _ . : and -", "invalid")
        return f"{'sudo -n ' if acc.use_sudo else ''}journalctl -u {shlex.quote(u)} -n {clamp_tail(tail)} --no-pager -o short-iso 2>&1"
    if action == "restart":
        return f"{_rt(acc)} restart {'-t 0 ' if hard else ''}{shlex.quote(c)}"
    if action == "stop":                                   # v9.14
        return _unit_or(acc, "stop", f"{_rt(acc)} {'kill' if hard else 'stop'} {shlex.quote(c)}") if not hard \
            else f"{_unit_or(acc, 'kill', 'true')}; {_rt(acc)} kill {shlex.quote(c)} 2>/dev/null; {_unit_or(acc, 'stop', 'true')}"
    if action == "update":                                 # v9.15: update-gateway.sh, detached so that a lost connection cannot stop it half-way
        sudo = "sudo -n " if acc.use_sudo else ""
        allowed = f"sudo -n -l {UPDATE_WRAPPER} >/dev/null 2>&1 || {{ echo radis-update:not-allowed; exit 4; }}; " if acc.use_sudo else ""
        return (f"test -x {UPDATE_WRAPPER} || {{ echo radis-update:no-wrapper; exit 3; }}; {allowed}"
                f"if pgrep -f '[u]pdate-gateway.sh' >/dev/null 2>&1; then echo radis-update:already-running; exit 5; fi; "
                f": > \"$HOME/{UPDATE_LOG}\"; (setsid nohup {sudo}{UPDATE_WRAPPER} >> \"$HOME/{UPDATE_LOG}\" 2>&1 < /dev/null &) ; echo radis-update:started")
    if action == "update_prepare":                         # v9.15.1: write the root-owned update script (a user with full sudo, or root)
        sudo = "sudo -n " if acc.use_sudo else ""
        return (f"{sudo}tee {UPDATE_WRAPPER} >/dev/null <<'RADIS_EOF'\n{WRAPPER_BODY}\nRADIS_EOF\n"
                f"{sudo}chown root:root {UPDATE_WRAPPER} && {sudo}chmod 755 {UPDATE_WRAPPER} && echo radis-update:prepared")
    if action == "update_log":                             # v9.15
        return f"tail -n 80 \"$HOME/{UPDATE_LOG}\" 2>&1"
    if action == "start":                                  # v9.14
        return _unit_or(acc, "start", f"{_rt(acc)} start {shlex.quote(c)}")
    raise SshError(f"'{action}' is not an action RADIS runs on a host", "invalid")


# ── output: secrets never leave the server ───────────────────────────────────
def redact(text: str) -> str:
    return _SECRET_KV.sub(lambda m: f"{m.group(1)}{m.group(2)}***", text or "")


def _scrub(o):
    if isinstance(o, dict):
        return {k: ("***" if _SECRET_NAME.search(str(k)) and isinstance(v, (str, int, float)) and v not in ("", None) else _scrub(v))
                for k, v in o.items()}
    if isinstance(o, list):
        return [_scrub(x) for x in o]
    if isinstance(o, str):
        return redact(o)
    return o


def inspect_view(raw: str) -> dict:
    """The parts of `inspect` worth reading, with every environment value that looks like a secret
    replaced by ***. {"summary": {...}, "json": <the scrubbed document as text>}"""
    try:
        doc = json.loads(raw)
    except ValueError:
        return {"summary": None, "json": redact(raw)[:MAX_OUTPUT]}
    one = doc[0] if isinstance(doc, list) and doc else doc if isinstance(doc, dict) else {}
    cfg, st, hc = one.get("Config") or {}, one.get("State") or {}, one.get("HostConfig") or {}
    env = []
    for e in cfg.get("Env") or []:
        k, _, v = str(e).partition("=")
        env.append(f"{k}=***" if _SECRET_NAME.search(k) else f"{k}={v}")
    if isinstance(cfg.get("Env"), list):
        cfg = {**cfg, "Env": env}
        one = {**one, "Config": cfg}
    one = _scrub(one)
    health = (st.get("Health") or st.get("Healthcheck") or {})
    summary = {"name": str(one.get("Name") or "").lstrip("/"), "image": cfg.get("Image") or one.get("ImageName"),
               "status": st.get("Status"), "running": st.get("Running"), "started_at": st.get("StartedAt"),
               "finished_at": st.get("FinishedAt"), "exit_code": st.get("ExitCode"), "oom_killed": st.get("OOMKilled"),
               "restart_count": one.get("RestartCount"), "error": st.get("Error") or None,
               "health": health.get("Status") if isinstance(health, dict) else None,
               "restart_policy": ((hc.get("RestartPolicy") or {}).get("Name")), "network_mode": hc.get("NetworkMode"),
               "env": env, "mounts": [f"{m.get('Source')} -> {m.get('Destination')}" for m in (one.get("Mounts") or []) if isinstance(m, dict)][:30]}
    return {"summary": summary, "json": json.dumps(one, indent=1)[:MAX_OUTPUT]}


def ps_rows(out: str) -> list[dict]:
    rows = []
    for ln in (out or "").splitlines():
        p = ln.split("|")
        if len(p) >= 3 and _NAME.match(p[0].strip()):
            rows.append({"name": p[0].strip(), "image": p[1].strip(), "status": "|".join(p[2:]).strip()})
    return rows


# ── the connection ───────────────────────────────────────────────────────────
def _known_hosts(acc):
    host = acc.host if int(acc.port) == 22 else f"[{acc.host}]:{acc.port}"
    return asyncssh.import_known_hosts(f"{host} {acc.host_key}\n")


def explain(e: Exception, acc) -> SshError:
    where = f"{acc.username}@{acc.host}:{acc.port}"
    if HAVE_SSH and isinstance(e, asyncssh.PermissionDenied):
        return SshError(f"{acc.host} refused the console's key for user {acc.username}. Add the console's public key (shown on this "
                        f"page) as one line to /home/{acc.username}/.ssh/authorized_keys on the host, then press Test again.", "denied")
    if HAVE_SSH and isinstance(e, (asyncssh.HostKeyNotVerifiable, asyncssh.KeyExchangeFailed)) and "ost key" in str(e):
        return SshError(f"the host key of {acc.host} is not the one stored at the first Test. If the host was reinstalled, press "
                        "'Forget the host key' and Test again; if it was not, do not continue - something answers in its place.", "host_key")
    if isinstance(e, (asyncio.TimeoutError, TimeoutError)):
        return SshError(f"no answer from {where} within {int(CONNECT_TIMEOUT)} s: the host is down, the port is closed in a firewall / "
                        "security list, or the address is wrong.", "timeout")
    if isinstance(e, ConnectionRefusedError):
        return SshError(f"{acc.host} refused the connection on port {acc.port}: no SSH server listens there.", "refused")
    if isinstance(e, OSError):
        return SshError(f"could not connect to {where}: {e.strerror or e}", "network")
    return SshError(f"SSH to {where} failed: {e.__class__.__name__}: {str(e)[:300]}", "ssh")


async def fetch_host_key(host: str, port: int) -> tuple[str, str]:
    """The host's public key as (openssh line without comment, SHA256 fingerprint)."""
    k = await asyncio.wait_for(asyncssh.get_server_host_key(host, port), CONNECT_TIMEOUT)
    if k is None:
        raise SshError(f"{host}:{port} did not present a host key", "ssh")
    return " ".join(k.export_public_key("openssh").decode().split()[:2]), k.get_fingerprint("sha256")


async def run(acc, private_key: str, command: str, timeout: float = RUN_TIMEOUT) -> dict:
    """Run one command line (from build / detect_command) on the host.
    {"exit": int, "out": str, "err": str, "truncated": bool}. Raises SshError with a sentence."""
    if not HAVE_SSH:
        raise SshError("the SSH library (asyncssh) is not installed on the RADIS server: pip install asyncssh", "no_library")
    if not acc.host_key:
        raise SshError("this host was not tested yet: press Test first, so its host key is stored", "untested")
    async def _go():
        key = asyncssh.import_private_key(private_key)
        async with asyncssh.connect(acc.host, port=int(acc.port), username=acc.username, client_keys=[key],
                                    known_hosts=_known_hosts(acc), agent_path=None, agent_forwarding=False,
                                    x11_forwarding=False, config=None, connect_timeout=CONNECT_TIMEOUT,
                                    preferred_auth="publickey", keepalive_interval=10) as conn:
            return await conn.run(command, check=False, timeout=timeout, term_type=None, encoding="utf-8", errors="replace")
    try:
        r = await asyncio.wait_for(_go(), CONNECT_TIMEOUT + timeout + 5)
    except SshError:
        raise
    except Exception as e:                                # noqa: BLE001 - every failure becomes a sentence
        if HAVE_SSH and isinstance(e, asyncssh.TimeoutError):
            raise SshError(f"the command did not finish within {int(timeout)} s on {acc.host}", "timeout") from None
        raise explain(e, acc) from None
    out, err = str(r.stdout or ""), str(r.stderr or "")
    trunc = len(out) > MAX_OUTPUT
    if trunc:
        out = out[-MAX_OUTPUT:]
    return {"exit": r.exit_status if r.exit_status is not None else -1, "out": out, "err": err[-4000:], "truncated": trunc}


def command_failure(action: str, acc, r: dict) -> Optional[str]:
    """A sentence when the command itself failed on the host, else None."""
    if r["exit"] == 0:
        return None
    text = (r["err"] or r["out"] or "").strip()
    low = text.lower()
    if "a password is required" in low or "a terminal is required" in low or "no tty present" in low:
        return (f"user {acc.username} may not run this without a password. Either let it use sudo without a password for the "
                "container tool and journalctl (the setup lines on this page), or untick 'use sudo' when the user is in the docker group.")
    if "command not found" in low or r["exit"] == 127:
        return f"the {acc.runtime or 'container'} tool was not found on {acc.host}: press Test, it looks for podman and docker."
    if "no such container" in low or "no such object" in low or "no container with name" in low:
        return f"there is no container of that name on {acc.host}: open Containers to see the names."
    if "permission denied" in low:
        return (f"user {acc.username} may not use the container tool: tick 'use sudo' (and allow it without a password), or add the "
                "user to the docker group.")
    return f"the command ended with exit {r['exit']}: {redact(text)[-600:] or 'no output'}"


async def test(db, acc, identity) -> dict:
    """Connect, store the host key at the first contact, and find the container tool. Updates acc."""
    from utils.crypto import decrypt
    if not HAVE_SSH:
        raise SshError("the SSH library (asyncssh) is not installed on the RADIS server: pip install asyncssh", "no_library")
    first = not acc.host_key
    try:
        if first:
            try:
                acc.host_key, acc.host_key_fp = await fetch_host_key(acc.host, int(acc.port))
            except SshError:
                raise
            except Exception as e:                        # noqa: BLE001
                raise explain(e, acc) from None
            acc.host_key_at = _now()
        r = await run(acc, decrypt(identity.private_enc), detect_command(acc), timeout=15)
        found = re.search(r"^found:(podman|docker)$", r["out"], re.M)
        has = re.findall(r"^has:(podman|docker)$", r["out"], re.M)
        acc.runtime = found.group(1) if found else (has[0] if has else None)
        note = None
        low = (r["out"] + r["err"]).lower()
        if acc.use_sudo and ("a password is required" in low or "a terminal is required" in low):
            note = (f"signed in, but user {acc.username} may not use sudo without a password - containers and logs will be refused "
                    "until the setup lines on this page are applied")
        elif not acc.runtime:
            note = "signed in, but neither podman nor docker was found on the host"
        elif not found:
            note = f"signed in; {acc.runtime} is installed but has no container named {acc.container}"
        acc.last_test_at, acc.last_test_ok, acc.last_test_error = _now(), note is None, note
        return {"ok": note is None, "note": note, "runtime": acc.runtime, "host_key_fingerprint": acc.host_key_fp,
                "host_key_first_seen": first, "container_found": bool(found)}
    except SshError as e:
        if first and e.code in ("denied",):
            pass                                          # the host answered: its key stays stored
        elif first:
            acc.host_key = acc.host_key_fp = acc.host_key_at = None
        acc.last_test_at, acc.last_test_ok, acc.last_test_error = _now(), False, str(e)
        raise


def setup_lines(username: str, public_key: str, container: str = "sentinel-waf") -> str:
    """What an administrator runs once on the gateway host (bash, as root)."""
    u = username if _USER.match(username or "") else "guardlynx"
    return "\n".join([
        "# bash, as root, on the gateway host - once",
        f"id {u} >/dev/null 2>&1 || useradd -m -s /bin/bash {u}",
        f"install -d -m 700 -o {u} -g {u} /home/{u}/.ssh",
        f"echo '{public_key}' >> /home/{u}/.ssh/authorized_keys",
        f"chown {u}:{u} /home/{u}/.ssh/authorized_keys && chmod 600 /home/{u}/.ssh/authorized_keys",
        "# the user may run the container tool and read the journal, nothing else, without a password",
        f"RT=$(command -v podman || command -v docker); JC=$(command -v journalctl)",
        f"SC=$(command -v systemctl); U=container-{container}.service",
        f"echo \"{u} ALL=(root) NOPASSWD: $RT ps *, $RT logs *, $RT inspect *, $RT restart {container}, $RT restart -t 0 {container}, "
        f"$RT stop {container}, $RT kill {container}, $RT start {container}, $SC stop $U, $SC start $U, $SC kill $U, "
        f"$JC -u *, {UPDATE_WRAPPER}, /usr/bin/true, /bin/true\" > /etc/sudoers.d/guardlynx-console",
        "chmod 440 /etc/sudoers.d/guardlynx-console && visudo -cf /etc/sudoers.d/guardlynx-console",
        "# the update button: a root-owned script that runs update-gateway.sh in the gateway folder",
        f"cat > {UPDATE_WRAPPER} <<'RADIS_EOF'",
        WRAPPER_BODY,
        "RADIS_EOF",
        f"chown root:root {UPDATE_WRAPPER} && chmod 755 {UPDATE_WRAPPER}",
    ])
