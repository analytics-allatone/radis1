"""
monitor_creds/service.py — validate a technology's form, map it onto credential_storage, build agent arguments (v9.3).

    form values ──normalize()──▶ Norm{columns, extra, password, secrets}
    Norm ──apply()──▶ credential_storage row (password_enc / secrets_enc Fernet-encrypted via utils.crypto)
    row ──from_row()──▶ Norm (secrets decrypted, only on the server, only to send to the agent)
    Norm ──agent_args()──▶ args for the agent's `start` (inspector) and `cred_test` commands
    row ──public()──▶ what the API returns: never a secret, only which secrets are set

Rows saved before 9.3 hold an argon2 hash in password_enc (the old /add-credential hashed it): the agent
cannot use that, so public() flags `password_reentry_required` and saving needs the password again.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from monitor_creds import catalog as CAT
from utils import crypto

NAME_RE = re.compile(r"^[A-Za-z0-9._@:-]{1,128}$")
URL_FIELDS = {"status_url", "admin_url", "reports_url"}


class CredError(ValueError):
    """A form value is missing or invalid (the API answers 422 with this message)."""


@dataclass
class Norm:
    tech: str
    engine: str
    name: str
    columns: Dict[str, Any] = field(default_factory=dict)       # host, port, user_name, dbname
    extra: Dict[str, Any] = field(default_factory=dict)         # non-secret technology fields
    password: Optional[str] = None
    secrets: Dict[str, str] = field(default_factory=dict)       # wallet_password, uri, ...


def is_legacy_hash(v: Optional[str]) -> bool:
    return bool(v) and str(v).startswith("$argon2")


def _clean(v):
    if isinstance(v, str):
        v = v.strip()
        return v if v != "" else None
    return v


def _bool(v) -> bool:
    return v is True or str(v).strip().lower() in ("1", "true", "yes", "on")


def _port(v, label) -> int:
    try:
        p = int(v)
    except (TypeError, ValueError):
        raise CredError(f"{label} must be a number") from None
    if not 1 <= p <= 65535:
        raise CredError(f"{label} must be between 1 and 65535")
    return p


def engine_for(tech: str, hint: Optional[str]) -> str:
    engines = CAT.BY_KEY[tech]["engines"]
    h = str(hint or "").strip().lower()
    return h if h in engines else engines[0]


def default_name(tech: str, columns: Dict[str, Any], extra: Dict[str, Any]) -> str:
    """Monitor name when the form leaves it blank. Oracle keeps the pre-9.3 convention (name = the Oracle
    service), so agents older than 9.3 still connect to the right service."""
    if tech == "oracle":
        base = extra.get("oracle_service_name") or extra.get("sid") or extra.get("tns_alias")
        if base:
            return re.sub(r"[^A-Za-z0-9._@:-]", "-", str(base))[:128]
    host = columns.get("host") or "local"
    if tech == "iis":
        host = extra.get("site_name") or "site"
    raw = f"{tech}-{host}"
    port = columns.get("port")
    defaults = {f["key"]: f.get("default") for f in CAT.BY_KEY[tech]["fields"]}
    if port and port != defaults.get("port"):
        raw += f"-{port}"
    return re.sub(r"[^A-Za-z0-9._@:-]", "-", str(raw))[:128]


def normalize(tech: str, values: Dict[str, Any], *, engine_hint: Optional[str] = None,
              existing: Optional[Norm] = None) -> Norm:
    """Validate the form of technology `tech` (catalog field rules: required, visible-if, number, select,
    URL). Secret fields left blank keep `existing`'s value (edit); a required secret with nothing stored
    is an error. Hidden fields are dropped."""
    if tech not in CAT.BY_KEY:
        raise CredError(f"unknown technology {tech!r}")
    t = CAT.BY_KEY[tech]
    fields = t["fields"]
    vals = {k: _clean(v) for k, v in (values or {}).items()}
    n = Norm(tech=tech, engine=engine_for(tech, engine_hint), name="")
    for f in fields:
        k = f["key"]
        if k == "name":
            continue
        if not CAT.visible(f, vals, fields):
            continue
        v = vals.get(k)
        if f["type"] == "checkbox":
            v = _bool(v) if v is not None else bool(f.get("default"))
        elif f["type"] == "number" and v is not None:
            v = _port(v, f["label"]) if k == "port" else v
        elif f["type"] == "select" and v is None:
            v = f.get("default")
        if f["type"] == "select" and v is not None and v not in [o["value"] for o in f["options"]]:
            raise CredError(f"{f['label']}: choose one of {', '.join(o['value'] for o in f['options'])}")
        if k in URL_FIELDS and v is not None and not re.match(r"^https?://[^\s/]+", str(v), re.I):
            raise CredError(f"{f['label']} must start with http:// or https://")
        if f.get("secret"):
            if v is None and existing is not None:
                v = existing.password if k == "password" else existing.secrets.get(k)
            if v is None and f["required"]:
                raise CredError(f"{f['label']} is required")
            if k == "password":
                n.password = v
            elif v is not None:
                n.secrets[k] = v
            continue
        if v is None and f.get("default") not in (None, "") and f["type"] != "checkbox":
            v = f["default"]                           # not sent: the form's default (port 1521, sslmode prefer ...)
        if v is None and f["required"]:
            raise CredError(f"{f['label']} is required")
        if v is None:
            continue
        if f.get("column"):
            n.columns[f["column"]] = v
        else:
            n.extra[k] = v
    # URL-based technologies: host / port columns come from the URL (the table needs a host)
    if "host" not in n.columns:
        url = n.extra.get("status_url") or n.extra.get("reports_url")
        if url:
            sp = urlsplit(url)
            n.columns["host"] = sp.hostname or "127.0.0.1"
            n.columns["port"] = sp.port or (443 if sp.scheme == "https" else 80)
        else:
            n.columns["host"] = "127.0.0.1"
    name = vals.get("name") or default_name(tech, n.columns, n.extra)
    if not NAME_RE.match(str(name)):
        raise CredError("Monitor name may contain letters, digits and . _ - @ : only (max 128)")
    n.name = str(name)
    return n


def apply(row, n: Norm, *, agent_name: str, user_email: Optional[str]) -> None:
    """Write a Norm onto a credential_storage row (encrypting the secrets)."""
    row.agent_name = agent_name
    row.engine = n.engine
    row.service_name = n.name
    row.host = n.columns.get("host") or "127.0.0.1"
    row.port = n.columns.get("port")
    row.user_name = n.columns.get("user_name")
    row.dbname = n.columns.get("dbname")
    row.extra = {"technology": n.tech, **n.extra}
    row.password_enc = crypto.encrypt(n.password) if n.password else None
    row.secrets_enc = crypto.encrypt(json.dumps(n.secrets)) if n.secrets else None
    row.updated_by = user_email


def from_row(row) -> Norm:
    """Stored row → Norm with the secrets decrypted (server-side only). A pre-9.3 argon2 password → None."""
    extra = dict(row.extra or {})
    tech = extra.pop("technology", None) or CAT.technology_for(row.engine) or row.engine
    pw = None if is_legacy_hash(row.password_enc) else crypto.decrypt(row.password_enc)
    secrets = json.loads(crypto.decrypt(row.secrets_enc)) if row.secrets_enc else {}
    cols = {"host": row.host, "port": row.port, "user_name": row.user_name, "dbname": row.dbname}
    if tech == "oracle" and not any(extra.get(k) for k in ("oracle_service_name", "sid", "tns_alias")) and row.service_name:
        extra.setdefault("connect_by", "service_name")       # pre-9.3 Oracle rows: the name was the service
        extra["oracle_service_name"] = row.service_name
    return Norm(tech=tech, engine=row.engine, name=row.service_name,
                columns={k: v for k, v in cols.items() if v is not None}, extra=extra, password=pw, secrets=secrets)


def agent_args(n: Norm) -> Dict[str, Any]:
    """Arguments for the agent: `cred_test` reads `technology`; the inspectors' `start` reads category /
    engine / service_name and passes the rest to the probe (collectors/dbprobe/connect.py names)."""
    t = CAT.BY_KEY.get(n.tech, {})
    a: Dict[str, Any] = {"technology": n.tech, "category": t.get("category"), "engine": n.engine,
                         "service_name": n.name, **n.columns, **n.extra, **n.secrets}
    if n.columns.get("user_name"):
        a["user"] = n.columns["user_name"]
    if n.password is not None:
        a["password"] = n.password
    if n.tech == "weblogic":
        a["admin_url"] = n.columns.get("host")
    a.pop("connect_by", None)
    a.pop("connect_with", None)
    return a


def public(row) -> Dict[str, Any]:
    """API view of a row: the form values (no secret), which secrets are set, status and last test."""
    extra = dict(row.extra or {})
    tech = extra.pop("technology", None) or CAT.technology_for(row.engine) or row.engine
    t = CAT.BY_KEY.get(tech)
    cols = {"host": row.host, "port": row.port, "user_name": row.user_name, "dbname": row.dbname}
    values: Dict[str, Any] = {}
    secret_keys: List[str] = []
    if t:
        for f in t["fields"]:
            if f.get("secret"):
                secret_keys.append(f["key"])
                continue
            if f["key"] == "name":
                values["name"] = row.service_name
            elif f.get("column"):
                values[f["key"]] = cols.get(f["column"])
            elif f["key"] in extra:
                values[f["key"]] = extra[f["key"]]
        if tech == "oracle" and not any(values.get(k) for k in ("oracle_service_name", "sid", "tns_alias")):
            values["connect_by"] = "service_name"
            values["oracle_service_name"] = row.service_name
    stored = {}
    try:
        stored = set(json.loads(crypto.decrypt(row.secrets_enc)).keys()) if row.secrets_enc else set()
    except Exception:  # noqa: BLE001 - a key mismatch must not break the list
        stored = set()
    secrets_set = {k: (bool(row.password_enc) if k == "password" else k in stored) for k in secret_keys}
    return {"id": row.id, "agent_name": row.agent_name, "technology": tech, "label": t["label"] if t else row.engine,
            "engine": row.engine, "name": row.service_name, "host": row.host, "port": row.port,
            "user_name": row.user_name, "dbname": row.dbname, "values": values, "secrets_set": secrets_set,
            "has_password": bool(row.password_enc),
            "password_reentry_required": is_legacy_hash(row.password_enc),
            "is_active": bool(row.is_active), "last_test": row.last_test,
            "inspector": bool(t and t.get("inspector")),
            "updated_by": row.updated_by,
            "updated_at": row.updated_at.isoformat() if getattr(row, "updated_at", None) else None,
            "created_at": row.created_at.isoformat() if getattr(row, "created_at", None) else None}


def summarize_test(reply: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The agent's cred_test answer → what the console shows (and stores as last_test). Never holds a secret:
    the agent's answer carries none, and only these keys are copied."""
    r = reply or {}
    if isinstance(r.get("result"), dict):
        r = r["result"]
    keys = ("success", "connected", "technology", "server_version", "latency_ms", "missing_privileges", "checks",
            "error", "hint")
    out = {k: r.get(k) for k in keys if k in r}
    if r.get("success") is False and "connected" not in r:
        out["connected"] = False
    if "unsupported command" in str(r.get("error") or ""):
        out["error"] = ("This agent is older than 9.3 and has no cred_test command - upgrade it (Administration -> "
                        "Agent updates) to test from here; Save still works.")
        out["agent_too_old"] = True
    return out
