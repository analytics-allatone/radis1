"""One-time bootstrap codes and the scripts a new gateway node runs (v9.0).

A code is random (32 bytes, URL-safe), shown once, stored as its SHA-256 only, valid until
it expires (automatic nodes 2 h, manual one-liners 1–168 h, default 24 h) and burnt the first
time it is exchanged for the node's gateway token (POST /api/v1/waf-cloud/bootstrap). The
exchange also returns a short-lived bootstrap key used for progress reports and the GeoIP
download — so no token is ever pasted by hand.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import shlex
from datetime import datetime, timedelta, timezone
from typing import Optional

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts")
AUTOMATIC_HOURS = 2
MANUAL_HOURS_DEFAULT = 24
KEY_HOURS = 6                         # progress / GeoIP key after the code was used
GEOIP_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.mmdb$")


def now():
    return datetime.now(timezone.utc)


def sha(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()


def new_code() -> str:
    return "gbc_" + secrets.token_urlsafe(32)


def new_key() -> str:
    return "gbk_" + secrets.token_urlsafe(32)


def issue_code(node, hours: float) -> str:
    """Sets a fresh code on a WafCloudNodes row (hash + expiry, clears 'used') and returns it."""
    code = new_code()
    node.bootstrap_sha256 = sha(code)
    node.bootstrap_expires_at = now() + timedelta(hours=hours)
    node.bootstrap_used_at = None
    return code


def code_state(node) -> str:
    """valid | used | expired | none."""
    if not node.bootstrap_sha256:
        return "none"
    if node.bootstrap_used_at:
        return "used"
    if node.bootstrap_expires_at and node.bootstrap_expires_at <= now():
        return "expired"
    return "valid"


def _template(name: str) -> str:
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


def render(name: str, url: str, code: str) -> str:
    return _template(name).replace("@GL_URL@", shlex.quote(url.rstrip("/"))).replace("@GL_CODE@", shlex.quote(code))


def cloud_init(url: str, code: str) -> str:
    """cloud-init user data: only the RADIS URL and the one-time code."""
    return render("cloud-init.sh", url, code)


def installer(url: str, code: str) -> str:
    return render("install-gateway.sh", url, code)


def one_liner(url: str, code: str, ha_password: bool = False) -> str:
    """The command an admin pastes on a manual node. Active-passive nodes also need the
    shared VRRP password in WAF_HA_AUTH_PASS (it is never stored by RADIS)."""
    link = f"{url.rstrip('/')}/api/v1/waf-cloud/bootstrap.sh?code={code}"
    if ha_password:
        return (f"curl -fsSL '{link}' | sudo WAF_HA_AUTH_PASS='<VRRP password, 1-8 characters, the SAME on every node>' bash")
    return f"curl -fsSL '{link}' | sudo bash"


def env_answer(token: str, key: str, node_name: str, setup_args: list[str]) -> str:
    """The token exchange answer in shell form (sourced by the installer): only quoted
    assignments, one per line."""
    args = " ".join(shlex.quote(str(a)) for a in setup_args or [])
    return (f"GL_TOKEN={shlex.quote(token)}\nGL_KEY={shlex.quote(key)}\nGL_NODE_NAME={shlex.quote(node_name)}\n"
            f"GL_SETUP_ARGS=({args})\n")


def geoip_dirs() -> list[str]:
    """Where the server keeps GeoIP databases for new nodes: the shipped gateway/geoip folder
    (mount ./gateway/geoip at /app/gateway/geoip in docker compose), WAF_GEOIP_DIR, and the
    folder of GEOIP_DB_PATH."""
    from api.v1.waf_gateway_api import gateway_dir
    out = []
    d = gateway_dir()
    if d:
        out.append(os.path.join(d, "geoip"))
    for v in (os.environ.get("WAF_GEOIP_DIR"), os.path.dirname(os.environ.get("GEOIP_DB_PATH") or "") or None):
        if v:
            out.append(v)
    seen, res = set(), []
    for x in out:
        x = os.path.abspath(x)
        if x not in seen and os.path.isdir(x):
            seen.add(x)
            res.append(x)
    return res


def geoip_files() -> dict[str, str]:
    """{file name: path} of the .mmdb files the server can hand to new nodes."""
    files: dict[str, str] = {}
    for d in geoip_dirs():
        for n in sorted(os.listdir(d)):
            p = os.path.join(d, n)
            if GEOIP_NAME.match(n) and os.path.isfile(p) and n not in files:
                files[n] = p
    return files


def safe_args(args: Optional[list]) -> list[str]:
    """setup-waf.sh options RADIS itself generated (validated: options from an allow
    list, values without shell metacharacters)."""
    allowed = {"--ha-vip", "--ha-priority", "--ha-router-id", "--ha-interface", "--ha-peer", "--trusted-proxies",
               "--open-firewall", "--role", "--proxy-protocol"}          # v9.5: LB pair
    out, it = [], iter(args or [])
    for a in it:
        a = str(a)
        if a not in allowed:
            raise ValueError(f"setup option {a} is not allowed here")
        out.append(a)
        if a not in ("--open-firewall", "--proxy-protocol"):
            v = str(next(it, ""))
            if not re.fullmatch(r"[A-Za-z0-9_.:/,-]{1,200}", v):
                raise ValueError(f"invalid value for {a}")
            if a == "--role" and v not in ("waf", "lb"):
                raise ValueError("--role must be waf or lb")
            out.append(v)
    return out
