"""v9.19.0 - threat hunting: a safe query across the endpoint telemetry the agents already send.

The operator picks a source (process / network / file / usb / auth), then conditions on a fixed set of fields with a
fixed set of operators. Nothing the operator types becomes SQL: a condition is turned into a SQLAlchemy column
comparison against an allow-listed column only, so there is no injection and no way to read another table.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import and_, func, or_, select

from models.event_model import AuthEvents, FileEvents, NetworkEvents, ProcessEvents, USBEvents

UTC = timezone.utc

# source id -> model, label, the time column, and the fields that can be queried / shown.
# each field: (column name, label, type).  type drives which operators are offered and how the value is parsed.
SOURCES = {
    "process": {
        "model": ProcessEvents, "label": "Processes", "time": "timestamp",
        "fields": [
            ("process_name", "Process name", "str"), ("process_executable", "Executable path", "str"),
            ("process_command_line", "Command line", "str"), ("process_user", "User", "str"),
            ("process_sha256", "SHA-256", "str"), ("process_pid", "PID", "int"), ("process_ppid", "Parent PID", "int"),
            ("action", "Action", "str"), ("severity", "Severity", "str"), ("risk_score", "Risk score", "num"),
            ("anomaly", "Anomaly", "bool"), ("ioc_match", "IOC match", "str"), ("mitre_technique", "ATT&CK technique", "str"),
            ("agent_name", "Machine", "str"), ("container_name", "Container", "str"),
        ],
        "show": ["timestamp", "agent_name", "process_name", "process_command_line", "process_user", "process_sha256", "severity", "risk_score"],
    },
    "network": {
        "model": NetworkEvents, "label": "Network", "time": "timestamp",
        "fields": [
            ("network_dst_ip", "Destination IP", "str"), ("network_dst_port", "Destination port", "int"),
            ("network_src_ip", "Source IP", "str"), ("network_direction", "Direction", "str"),
            ("network_transport", "Transport", "str"), ("network_dns_query", "DNS query", "str"),
            ("process_name", "Process name", "str"), ("process_pid", "PID", "int"), ("process_user", "User", "str"),
            ("action", "Action", "str"), ("risk_score", "Risk score", "num"), ("ioc_match", "IOC match", "str"),
            ("agent_name", "Machine", "str"),
        ],
        "show": ["timestamp", "agent_name", "process_name", "network_direction", "network_dst_ip", "network_dst_port", "network_dns_query", "ioc_match"],
    },
    "file": {
        "model": FileEvents, "label": "Files", "time": "timestamp",
        "fields": [
            ("file_path", "Path", "str"), ("file_name", "Name", "str"), ("file_extension", "Extension", "str"),
            ("file_sha256", "SHA-256", "str"), ("file_owner", "Owner", "str"), ("action", "Action", "str"),
            ("risk_score", "Risk score", "num"), ("ioc_match", "IOC match", "str"), ("agent_name", "Machine", "str"),
        ],
        "show": ["timestamp", "agent_name", "action", "file_path", "file_sha256", "file_owner", "ioc_match"],
    },
    "usb": {
        "model": USBEvents, "label": "USB devices", "time": "timestamp",
        "fields": [
            ("usb_vendor", "Vendor", "str"), ("usb_model", "Model", "str"), ("usb_serial_number", "Serial", "str"),
            ("usb_label", "Label", "str"), ("action", "Action", "str"), ("file_name", "File", "str"), ("agent_name", "Machine", "str"),
        ],
        "show": ["timestamp", "agent_name", "action", "usb_vendor", "usb_model", "usb_serial_number", "usb_label"],
    },
    "auth": {
        "model": AuthEvents, "label": "Sign-ins", "time": "timestamp",
        "fields": [
            ("username", "User", "str"), ("outcome", "Outcome", "str"), ("action", "Action", "str"),
            ("auth_source_ip", "Source IP", "str"), ("process_name", "Process", "str"), ("severity", "Severity", "str"),
            ("agent_name", "Machine", "str"),
        ],
        "show": ["timestamp", "agent_name", "username", "action", "outcome", "auth_source_ip", "severity"],
    },
}

OPS = {
    "str": [("eq", "is"), ("ne", "is not"), ("contains", "contains"), ("starts", "starts with"), ("ends", "ends with"),
            ("in", "is one of"), ("set", "is set"), ("unset", "is empty")],
    "int": [("eq", "="), ("ne", "≠"), ("gt", ">"), ("lt", "<"), ("gte", "≥"), ("lte", "≤"), ("set", "is set")],
    "num": [("gt", ">"), ("lt", "<"), ("gte", "≥"), ("lte", "≤"), ("eq", "=")],
    "bool": [("true", "is true"), ("false", "is false")],
}


def catalog() -> list[dict]:
    """What the hunt page shows: every source with its fields (and the operators each field allows)."""
    out = []
    for sid, s in SOURCES.items():
        out.append({"id": sid, "label": s["label"],
                    "fields": [{"name": n, "label": lbl, "type": t, "ops": [{"op": o, "label": ol} for o, ol in OPS[t]]} for n, lbl, t in s["fields"]],
                    "columns": s["show"]})
    return out


def _field(source: str, name: str):
    for n, lbl, t in SOURCES[source]["fields"]:
        if n == name:
            return n, t
    return None, None


class HuntError(ValueError):
    pass


def _condition(model, source: str, c: dict):
    name = (c or {}).get("field")
    op = (c or {}).get("op")
    value = (c or {}).get("value")
    fname, ftype = _field(source, name)
    if fname is None:
        raise HuntError(f"unknown field {name!r} for {source}")
    col = getattr(model, fname)
    if op in ("set", "unset"):
        return col.is_not(None) if op == "set" else col.is_(None)
    if ftype == "bool" or op in ("true", "false"):
        return col.is_(op == "true")
    if op == "in":
        vals = value if isinstance(value, list) else [v.strip() for v in str(value or "").split(",")]
        vals = [v for v in vals if v != ""]
        if not vals:
            raise HuntError("'is one of' needs at least one value")
        return col.in_(vals[:200])
    if ftype in ("int", "num"):
        try:
            num = float(value)
        except (TypeError, ValueError):
            raise HuntError(f"{name} needs a number")
        return {"eq": col == num, "ne": col != num, "gt": col > num, "lt": col < num, "gte": col >= num, "lte": col <= num}.get(op) \
            or _raise_op(op)
    v = "" if value is None else str(value)
    if op == "eq":
        return func.lower(col) == v.lower()
    if op == "ne":
        return or_(func.lower(col) != v.lower(), col.is_(None))
    if op == "contains":
        return col.ilike(f"%{_esc(v)}%")
    if op == "starts":
        return col.ilike(f"{_esc(v)}%")
    if op == "ends":
        return col.ilike(f"%{_esc(v)}")
    raise HuntError(f"operator {op!r} is not allowed on {name}")


def _esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _raise_op(op):
    raise HuntError(f"operator {op!r} is not valid here")


def validate(source: str, conditions: list, match: str) -> Optional[str]:
    if source not in SOURCES:
        return "choose a source: " + ", ".join(SOURCES)
    if match not in ("all", "any"):
        return "match is all or any"
    if not isinstance(conditions, list) or len(conditions) > 25:
        return "at most 25 conditions"
    model = SOURCES[source]["model"]
    for c in conditions:
        try:
            _condition(model, source, c)
        except HuntError as e:
            return str(e)
    return None


async def run(db, source: str, conditions: list, match: str = "all", hours: float = 24, start=None, end=None,
              agent: Optional[str] = None, limit: int = 200) -> dict:
    """Runs the query. Returns {columns, rows, count, truncated, source}. Raises HuntError on a bad condition."""
    if source not in SOURCES:
        raise HuntError("unknown source")
    s = SOURCES[source]
    model = s["model"]
    tcol = getattr(model, s["time"])
    since = start or (datetime.now(UTC) - timedelta(hours=hours))
    where = [tcol >= since]
    if end:
        where.append(tcol < end)
    if agent:
        where.append(model.agent_name == agent)
    parts = [_condition(model, source, c) for c in (conditions or [])]
    if parts:
        where.append(and_(*parts) if match == "all" else or_(*parts))
    cols = [getattr(model, f) for f in s["show"]]
    limit = max(1, min(int(limit or 200), 1000))
    rows = (await db.execute(select(model.id, *cols).where(*where).order_by(tcol.desc()).limit(limit + 1))).all()
    truncated = len(rows) > limit
    out = []
    for r in rows[:limit]:
        d = {"id": r[0]}
        for i, f in enumerate(s["show"]):
            v = r[i + 1]
            d[f] = v.isoformat() if hasattr(v, "isoformat") else v
        out.append(d)
    count = (await db.execute(select(func.count()).select_from(model).where(*where))).scalar() or 0
    return {"source": source, "columns": s["show"], "rows": out, "count": int(count), "returned": len(out), "truncated": truncated}
