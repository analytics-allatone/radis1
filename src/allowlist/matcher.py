"""Allowlist entries: validation, compiled matchers and the text line format (v9.3).

Pure module (no database, no I/O) so the ingest path, the Sigma batch, raise_alert,
the preview and the unit benchmark all use exactly the same semantics.

Matchers (all given ones must match — AND; a list matches when ANY of its values does)

  rule          detection rule: stored rule id ("SIGMA_f208d6d8-…", "AUTH-BRUTE-FORCE"),
                bare Sigma id or rule title, case-insensitive. An entry with a rule
                matcher acts on that rule's DETECTIONS, never on the raw event.
  category      process | network | file | authentication | usb | ad_event | pam_event | …
  severity_max  1..5 — the event's (or, with a rule, the detection's) severity is at most this
  process       process name (java.exe, java*.exe), compared with the name and the file
                name of the executable, case-insensitive
  image         executable path glob. Windows paths (C:\\…, \\, %VAR%) compare
                case-insensitively with \\ and / equivalent; '*' stays inside one folder,
                '**' crosses folders, '?' is one character; a pattern without a folder
                compares with the file name only
  sha256        process / file SHA-256 (64 hex)
  parent        parent process name (glob), from process_parent_name or the agent's
                "parent:<name>" tag
  cmdline       {"op": "contains" | "regex", "value": …}, case-insensitive
  user          user name (glob, case-insensitive); "svc_oracle" also matches "CORP\\svc_oracle"
  dst_ip        destination IP / CIDR list         dst_port   ports or ranges ("1521", "8000-8100")
  src_ip        source IP / CIDR list (network source, authentication source)
  file_path     file path glob (same rules as image)
  registry_key  registry key glob (always case-insensitive)
  raw           [{"field", "op", "value"}] over any event field, ops of threat/policy.py

A matcher whose field the event does not carry does not match (an entry for java.exe
never silences an event that has no process name).
"""
from __future__ import annotations

import functools
import ipaddress
import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional

from threat.policy import OPS as RAW_OPS, _validate_cond, eval_leaf

ACTIONS = ("drop", "mute")
KINDS = ("allowlist", "rule_disable")
SCOPES = ("all", "groups", "sites", "agents")
CATEGORIES = ("process", "network", "file", "authentication", "usb", "ad_event", "pam_event",
              "database", "detection", "threat", "antivirus", "resource", "phishing", "email", "identity")
# Event categories the ingest filter looks at (security telemetry). Inventory / posture / APM /
# health samples are never dropped or muted by an allowlist entry.
INGEST_CATEGORIES = frozenset({"process", "network", "file", "authentication", "usb", "ad_event", "pam_event"})

LIST_KEYS = ("rule", "category", "process", "image", "sha256", "parent", "user", "dst_ip", "dst_port",
             "src_ip", "file_path", "registry_key")
MATCHER_KEYS = LIST_KEYS + ("severity_max", "cmdline", "raw")
# matchers that alone would silence a whole class of activity
BROAD_ONLY = {"category", "severity_max"}

CATALOG = [
    {"key": "rule", "label": "Detection rule", "help": "Rule id (SIGMA_…, AUTH-BRUTE-FORCE) or title. With a rule the entry acts on that rule's detections; the event itself is kept."},
    {"key": "category", "label": "Category", "help": "process, network, file, authentication, usb, ad_event, pam_event"},
    {"key": "severity_max", "label": "Severity at most", "help": "1 info · 2 low · 3 medium · 4 high · 5 critical"},
    {"key": "process", "label": "Process name", "help": "java.exe, oracle*.exe — name or executable file name, any case"},
    {"key": "image", "label": "Image path (glob)", "help": "C:\\Program Files\\Java\\*\\bin\\java.exe — * one folder, ** any depth; Windows paths ignore case"},
    {"key": "sha256", "label": "SHA-256", "help": "64 hex characters; prefer path + hash over a bare name"},
    {"key": "parent", "label": "Parent process", "help": "services.exe, systemd"},
    {"key": "cmdline", "label": "Command line", "help": "contains a text, or matches a regular expression (case-insensitive)"},
    {"key": "user", "label": "User", "help": "svc_oracle or CORP\\svc_oracle; globs allowed"},
    {"key": "dst_ip", "label": "Destination IP / CIDR", "help": "10.0.0.0/8, 192.0.2.10"},
    {"key": "dst_port", "label": "Destination port", "help": "1521, 8000-8100"},
    {"key": "src_ip", "label": "Source IP / CIDR", "help": "network source or authentication source"},
    {"key": "file_path", "label": "File path (glob)", "help": "D:\\oradata\\**\\*.dbf, /u01/app/oracle/**"},
    {"key": "registry_key", "label": "Registry key (glob)", "help": "HKLM\\SOFTWARE\\Oracle\\** (when the agent reports registry events)"},
    {"key": "raw", "label": "Any field", "help": "field op value, e.g. network_direction eq outbound"},
]

SEVERITY_NUM = {"info": 1, "informational": 1, "information": 1, "low": 2, "medium": 3, "moderate": 3,
                "warning": 3, "high": 4, "critical": 5}

MAX_VALUES = 500
MAX_VALUE_LEN = 1024


class AllowlistError(ValueError):
    """Every problem of an entry, one per line."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── small helpers ────────────────────────────────────────────────────────
def sev_num(v) -> Optional[int]:
    """Severity as 1..5 from an int or a label ("medium"), None when unknown."""
    if v is None or v == "":
        return None
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        n = int(v)
        return n if 1 <= n <= 5 else None
    s = str(v).strip().lower()
    if s.isdigit():
        n = int(s)
        return n if 1 <= n <= 5 else None
    return SEVERITY_NUM.get(s)


def norm_category(v) -> str:
    s = str(v or "").strip().lower()
    return "authentication" if s == "auth" else s


def norm_rule(v) -> str:
    s = str(v or "").strip().lower()
    return s[6:] if s.startswith("sigma_") else s


def rule_keys(rule_id: Optional[str], title: Optional[str] = None) -> frozenset:
    """Every spelling a rule matcher may use for this detection: the stored id (with and
    without SIGMA_), the title and the 40-character title the Sigma batch stores as id."""
    out = set()
    if rule_id:
        out.add(norm_rule(rule_id))
        out.add(str(rule_id).strip().lower())
    if title:
        t = str(title).strip().lower()
        out.add(t)
        out.add(t[:40])
    out.discard("")
    return frozenset(out)


def _basename(v: str) -> str:
    return re.split(r"[\\/]", v)[-1]


@functools.lru_cache(maxsize=65536)
def _ip(v: str):
    try:
        return ipaddress.ip_address(v.strip().strip("[]"))
    except ValueError:
        return None


def _first(ev: dict, fields: Iterable[str]):
    for f in fields:
        v = ev.get(f)
        if v not in (None, ""):
            return v
    return None


def _values(ev: dict, fields: Iterable[str]) -> list:
    return [v for f in fields if (v := ev.get(f)) not in (None, "")]


# ── globs ────────────────────────────────────────────────────────────────
_DRIVE = re.compile(r"^[a-zA-Z]:")


def compile_glob(pattern: str, force_icase: bool = False):
    """(regex, basename_only) for a path glob. See the module docstring for the rules."""
    p = str(pattern).strip()
    windows = force_icase or bool(_DRIVE.match(p)) or "\\" in p or p.startswith("%")
    norm = p.replace("\\", "/")
    basename_only = "/" not in norm
    rx, i = [], 0
    while i < len(norm):
        c = norm[i]
        if c == "*":
            if norm[i:i + 2] == "**":
                rx.append(".*")
                i += 2
                while i < len(norm) and norm[i] == "*":
                    i += 1
                continue
            rx.append("[^/]*")
        elif c == "?":
            rx.append("[^/]")
        else:
            rx.append(re.escape(c))
        i += 1
    flags = re.DOTALL | (re.IGNORECASE if (windows or basename_only) else 0)
    return re.compile("".join(rx), flags), basename_only


def glob_match(g, value) -> bool:
    rx, base = g
    v = str(value).replace("\\", "/")
    if base:
        v = v.rsplit("/", 1)[-1]
    return rx.fullmatch(v) is not None


def _is_glob(s: str) -> bool:
    return "*" in s or "?" in s


class _Names:
    """Exact names (set lookup) + globs, case-insensitive, compared on file names."""
    __slots__ = ("exact", "globs")

    def __init__(self, values: Iterable[str]):
        self.exact = {v.lower() for v in values if not _is_glob(v)}
        self.globs = [compile_glob(_basename(v), force_icase=True) for v in values if _is_glob(v)]

    def hit(self, name: str) -> bool:
        n = _basename(str(name)).lower()
        if n in self.exact:
            return True
        return any(glob_match(g, n) for g in self.globs)


# ── validation ───────────────────────────────────────────────────────────
def parse_when(v) -> Optional[datetime]:
    """datetime from a datetime, an ISO string (Z allowed) or a date (= the end of that day, UTC)."""
    if v in (None, ""):
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    s = str(v).strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        d = datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
        return d + timedelta(days=1)
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _clean_list(key: str, raw, errors: list[str]) -> list[str]:
    if raw in (None, "", []):
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        errors.append(f"matchers.{key}: a list of values")
        return []
    out, seen = [], set()
    for x in raw:
        s = str(x if x is not None else "").strip()
        if not s:
            continue
        if len(s) > MAX_VALUE_LEN:
            errors.append(f"matchers.{key}: '{s[:40]}…' is longer than {MAX_VALUE_LEN} characters")
            continue
        k = s.lower()
        if k in seen:
            continue
        seen.add(k)
        out.append(s)
    if len(out) > MAX_VALUES:
        errors.append(f"matchers.{key}: at most {MAX_VALUES} values")
    return out


def _port_ok(s: str) -> bool:
    m = re.fullmatch(r"(\d{1,5})(?:\s*-\s*(\d{1,5}))?", s)
    if not m:
        return False
    a = int(m.group(1))
    b = int(m.group(2)) if m.group(2) else a
    return 1 <= a <= b <= 65535


def validate_matchers(raw: Any, kind: str, errors: list[str]) -> dict:
    if not isinstance(raw, dict):
        errors.append("matchers: an object of matchers is required")
        return {}
    unknown = [k for k in raw if k not in MATCHER_KEYS]
    if unknown:
        errors.append(f"matchers: unknown matcher {', '.join(sorted(unknown))} (allowed: {', '.join(MATCHER_KEYS)})")
    m: dict = {}
    for key in LIST_KEYS:
        vals = _clean_list(key, raw.get(key), errors)
        if not vals:
            continue
        if key == "sha256":
            bad = [v for v in vals if not re.fullmatch(r"[0-9a-fA-F]{64}", v)]
            if bad:
                errors.append(f"matchers.sha256: '{bad[0]}' is not a SHA-256 (64 hex characters)")
            vals = [v.lower() for v in vals]
        elif key in ("dst_ip", "src_ip"):
            for v in vals:
                try:
                    ipaddress.ip_network(v, strict=False)
                except ValueError:
                    errors.append(f"matchers.{key}: '{v}' is not an IP address or CIDR range")
        elif key == "dst_port":
            bad = [v for v in vals if not _port_ok(v)]
            if bad:
                errors.append(f"matchers.dst_port: '{bad[0]}' is not a port (1-65535) or a range (8000-8100)")
            vals = [re.sub(r"\s+", "", v) for v in vals]
        elif key == "category":
            vals = [norm_category(v) for v in vals]
            bad = [v for v in vals if not re.fullmatch(r"[a-z_][a-z0-9_]*", v)]
            if bad:
                errors.append(f"matchers.category: '{bad[0]}' is not a category name")
        m[key] = vals
    sv = raw.get("severity_max")
    if sv not in (None, ""):
        n = sev_num(sv)
        if n is None:
            errors.append("matchers.severity_max: 1 (info) to 5 (critical)")
        else:
            m["severity_max"] = n
    cl = raw.get("cmdline")
    if cl not in (None, "", {}):
        if isinstance(cl, str):
            cl = {"op": "contains", "value": cl}
        if not isinstance(cl, dict):
            errors.append("matchers.cmdline: {op: contains|regex, value}")
        else:
            op = str(cl.get("op") or "contains").strip().lower()
            val = str(cl.get("value") or "")
            if op not in ("contains", "regex"):
                errors.append("matchers.cmdline.op: contains or regex")
            elif not val.strip():
                errors.append("matchers.cmdline.value: the text (or regular expression) to look for")
            elif len(val) > MAX_VALUE_LEN:
                errors.append(f"matchers.cmdline.value: at most {MAX_VALUE_LEN} characters")
            else:
                if op == "regex":
                    try:
                        re.compile(val)
                    except re.error as e:
                        errors.append(f"matchers.cmdline.value: invalid regular expression ({e})")
                m["cmdline"] = {"op": op, "value": val}
    rw = raw.get("raw")
    if rw not in (None, "", []):
        if isinstance(rw, dict):
            rw = [rw]
        if not isinstance(rw, list):
            errors.append("matchers.raw: a list of {field, op, value}")
        else:
            if len(rw) > 20:
                errors.append("matchers.raw: at most 20 field conditions")
            clean = []
            for i, c in enumerate(rw[:20]):
                if not isinstance(c, dict) or "items" in c:
                    errors.append(f"matchers.raw[{i}]: one condition {{field, op, value}}")
                    continue
                c = {"field": str(c.get("field") or "").strip(), "op": str(c.get("op") or "").strip().lower(),
                     "value": c.get("value")}
                if c["op"] in ("exists", "not_exists"):
                    c.pop("value")
                _validate_cond(c, f"matchers.raw[{i}]", errors)
                clean.append(c)
            if clean:
                m["raw"] = clean
    if kind == "rule_disable":
        extra = [k for k in m if k != "rule"]
        if "rule" not in m:
            errors.append("matchers.rule: 'Disable this rule' needs the rule id")
        if extra:
            errors.append(f"matchers: 'Disable this rule' matches the rule only (remove {', '.join(extra)})")
    elif not m:
        errors.append("matchers: at least one matcher is required (prefer image path + SHA-256 over a bare name)")
    elif set(m) <= BROAD_ONLY:
        errors.append("matchers: category / severity alone would silence a whole class of activity — "
                      "add a rule, process, path, hash, user, address or field")
    return m


def validate_entry(body: dict, *, now: Optional[datetime] = None, partial_expiry_ok: bool = False) -> dict:
    """Clean and validate an entry body. Raises AllowlistError listing every problem."""
    now = now or _now()
    errors: list[str] = []
    if not isinstance(body, dict):
        raise AllowlistError("the entry must be an object")
    name = str(body.get("name") or "").strip()
    if not name:
        errors.append("name: give the entry a name")
    elif len(name) > 255:
        errors.append("name: at most 255 characters")
    reason = str(body.get("reason") or "").strip()
    if len(reason) < 3:
        errors.append("reason: say why this activity is known-good (at least 3 characters)")
    owner = str(body.get("owner") or "").strip() or None
    if owner and len(owner) > 255:
        errors.append("owner: at most 255 characters")
    kind = str(body.get("kind") or "allowlist").strip().lower()
    if kind not in KINDS:
        errors.append(f"kind: allowlist or rule_disable (got '{body.get('kind')}')")
        kind = "allowlist"
    action = str(body.get("action") or "mute").strip().lower()
    if action not in ACTIONS:
        errors.append(f"action: drop or mute (got '{body.get('action')}')")
    enabled = body.get("enabled", True)
    enabled = enabled if isinstance(enabled, bool) else str(enabled).strip().lower() in ("1", "true", "yes", "on")
    expires = None
    try:
        expires = parse_when(body.get("expires_at"))
    except (TypeError, ValueError):
        errors.append(f"expires_at: '{body.get('expires_at')}' is not a date (YYYY-MM-DD) or ISO date-time")
    if expires is not None and expires <= now and not partial_expiry_ok:
        errors.append("expires_at: must be in the future (leave it empty for no expiry)")
    scope = str(body.get("scope") or "all").strip().lower()
    if scope in ("agent", "specific"):
        scope = "agents"
    if scope in ("group",):
        scope = "groups"
    if scope in ("site",):
        scope = "sites"
    if scope not in SCOPES:
        errors.append(f"scope: all, groups, sites or agents (got '{body.get('scope')}')")
        scope = "all"
    lists = {}
    for key in ("scope_groups", "scope_sites", "scope_agents"):
        raw = body.get(key) or []
        if isinstance(raw, str):
            raw = [x for x in re.split(r"[,\n]", raw)]
        lists[key] = sorted({str(x).strip() for x in raw if str(x).strip()})
    need = {"groups": "scope_groups", "sites": "scope_sites", "agents": "scope_agents"}.get(scope)
    if need and not lists[need]:
        errors.append(f"{need}: scope '{scope}' needs at least one {scope[:-1]}")
    for key in lists:
        if need != key:
            lists[key] = []
    matchers = validate_matchers(body.get("matchers") or {}, kind, errors)
    if errors:
        raise AllowlistError("\n".join(errors))
    return {"name": name, "reason": reason, "owner": owner, "kind": kind, "action": action, "enabled": enabled,
            "expires_at": expires, "scope": scope, **lists, "matchers": matchers}


# ── compiled entry ───────────────────────────────────────────────────────
PROC_NAME_FIELDS = ("process_name",)
PROC_EXE_FIELDS = ("process_executable", "image", "process_path")
SHA_FIELDS = ("process_sha256", "file_sha256", "sha256")
PARENT_FIELDS = ("process_parent_name", "parent_process_name", "parent_name", "process_parent_executable")
CMD_FIELDS = ("process_command_line", "command_line", "auth_sudo_command")
USER_FIELDS = ("process_user", "user_name", "username", "user")
DST_IP_FIELDS = ("network_dst_ip", "dst_ip")
DST_PORT_FIELDS = ("network_dst_port", "dst_port")
SRC_IP_FIELDS = ("network_src_ip", "auth_source_ip", "src_ip")
FILE_FIELDS = ("file_path", "file_old_path")
REG_FIELDS = ("registry_key", "registry_path", "target_object")


def _parent_names(ev: dict) -> list[str]:
    out = [str(v) for v in _values(ev, PARENT_FIELDS)]
    tags = ev.get("tags")
    if isinstance(tags, str):
        try:
            tags = json.loads(tags)
        except ValueError:
            tags = [tags]
    if isinstance(tags, list):
        out += [str(t)[7:] for t in tags if isinstance(t, str) and t.lower().startswith("parent:")]
    return out


def _build_preds(m: dict) -> list:
    """Event predicates for every matcher except rule / category / severity_max, cheapest first."""
    preds = []
    if m.get("sha256"):
        shas = frozenset(m["sha256"])
        preds.append(lambda ev: any(str(v).strip().lower() in shas for v in _values(ev, SHA_FIELDS)))
    if m.get("process"):
        names = _Names(m["process"])

        def p_process(ev, names=names):
            for v in _values(ev, PROC_NAME_FIELDS + PROC_EXE_FIELDS):
                if names.hit(v):
                    return True
            return False
        preds.append(p_process)
    if m.get("dst_port"):
        single, ranges = set(), []
        for s in m["dst_port"]:
            a, _, b = s.partition("-")
            if b:
                ranges.append((int(a), int(b)))
            else:
                single.add(int(a))

        def p_port(ev, single=frozenset(single), ranges=tuple(ranges)):
            v = _first(ev, DST_PORT_FIELDS)
            try:
                n = int(v)
            except (TypeError, ValueError):
                return False
            return n in single or any(a <= n <= b for a, b in ranges)
        preds.append(p_port)
    for key, fields in (("dst_ip", DST_IP_FIELDS), ("src_ip", SRC_IP_FIELDS)):
        if m.get(key):
            nets = tuple(ipaddress.ip_network(v, strict=False) for v in m[key])

            def p_ip(ev, nets=nets, fields=fields):
                for v in _values(ev, fields):
                    a = _ip(str(v))
                    if a is not None and any(a.version == n.version and a in n for n in nets):
                        return True
                return False
            preds.append(p_ip)
    if m.get("parent"):
        pn = _Names(m["parent"])
        preds.append(lambda ev, pn=pn: any(pn.hit(v) for v in _parent_names(ev)))
    if m.get("user"):
        full = {v.lower() for v in m["user"] if not _is_glob(v)}
        bare_ok = {v.lower() for v in m["user"] if not _is_glob(v) and "\\" not in v and "@" not in v}
        globs = [re.compile("".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in v), re.I | re.S)
                 for v in m["user"] if _is_glob(v)]

        def p_user(ev, full=frozenset(full), bare_ok=frozenset(bare_ok), globs=tuple(globs)):
            for v in _values(ev, USER_FIELDS):
                s = str(v).strip().lower()
                bare = re.split(r"[\\/]", s)[-1].split("@")[0]
                if s in full or bare in bare_ok:
                    return True
                if any(g.fullmatch(s) or g.fullmatch(bare) for g in globs):
                    return True
            return False
        preds.append(p_user)
    for key, fields, icase in (("image", PROC_EXE_FIELDS, False), ("file_path", FILE_FIELDS, False),
                               ("registry_key", REG_FIELDS, True)):
        if m.get(key):
            gl = tuple(compile_glob(v, force_icase=icase) for v in m[key])

            def p_glob(ev, gl=gl, fields=fields):
                for v in _values(ev, fields):
                    if any(glob_match(g, v) for g in gl):
                        return True
                return False
            preds.append(p_glob)
    if m.get("cmdline"):
        op, val = m["cmdline"]["op"], m["cmdline"]["value"]
        if op == "regex":
            rx = re.compile(val, re.IGNORECASE)
            preds.append(lambda ev, rx=rx: any(rx.search(str(v)) for v in _values(ev, CMD_FIELDS)))
        else:
            low = val.lower()
            preds.append(lambda ev, low=low: any(low in str(v).lower() for v in _values(ev, CMD_FIELDS)))
    for c in m.get("raw") or []:
        preds.append(lambda ev, c=c: eval_leaf(c, ev))
    return preds


class Compiled:
    """One entry, ready to match. Build with Compiled(row_dict)."""
    __slots__ = ("id", "name", "action", "kind", "scope", "agents", "groups", "sites", "expires", "rules",
                 "sev_max", "categories", "preds", "index_sha", "index_names")

    def __init__(self, d: dict):
        self.id = d.get("id")
        self.name = d.get("name")
        self.action = d.get("action") or "mute"
        self.kind = d.get("kind") or "allowlist"
        self.scope = d.get("scope") or "all"
        self.agents = frozenset(d.get("scope_agents") or [])
        self.groups = frozenset(d.get("scope_groups") or [])
        self.sites = frozenset(d.get("scope_sites") or [])
        exp = d.get("expires_at")
        if isinstance(exp, str):
            exp = parse_when(exp)
        self.expires = exp.timestamp() if isinstance(exp, datetime) else None
        m = d.get("matchers") or {}
        self.rules = frozenset(norm_rule(r) for r in m["rule"]) | frozenset(str(r).strip().lower() for r in m["rule"]) \
            if m.get("rule") else None
        self.sev_max = m.get("severity_max")
        self.categories = frozenset(norm_category(c) for c in m["category"]) if m.get("category") else None
        self.preds = _build_preds(m)
        # keys of the event index (see _EventIndex): only exact, AND-required values
        self.index_sha = frozenset(m.get("sha256") or ())
        procs = m.get("process") or ()
        self.index_names = frozenset(_basename(p).lower() for p in procs) \
            if procs and not any(_is_glob(p) for p in procs) else frozenset()

    def in_scope(self, agent: Optional[str], group: Optional[str], site: Optional[str]) -> bool:
        if self.scope == "all":
            return True
        if self.scope == "agents":
            return bool(agent) and agent in self.agents
        if self.scope == "groups":
            return bool(group) and group in self.groups
        if self.scope == "sites":
            return bool(site) and site in self.sites
        return False

    def live(self, now: float) -> bool:
        return self.expires is None or self.expires > now

    def event_match(self, ev: dict) -> bool:
        if self.categories is not None and norm_category(ev.get("category")) not in self.categories:
            return False
        if self.sev_max is not None:
            s = sev_num(ev.get("severity"))
            if s is None or s > self.sev_max:
                return False
        for p in self.preds:
            if not p(ev):
                return False
        return True

    def detection_match(self, keys: frozenset, severity, category, ev: Optional[dict]) -> bool:
        if self.rules is not None and not (self.rules & keys):
            return False
        if self.categories is not None:
            cat = norm_category(category or (ev or {}).get("category"))
            if cat not in self.categories:
                return False
        if self.sev_max is not None:
            s = sev_num(severity)
            if s is None or s > self.sev_max:
                return False
        if self.preds:
            if not ev:
                return False
            for p in self.preds:
                if not p(ev):
                    return False
        return True


class _EventIndex:
    """Event-level entries of one agent, indexed so an event is only tested against the entries
    that can match it: an entry with a SHA-256 matcher is listed under its hashes, one with exact
    process names under those names (both are AND-required); every other entry is always tested.
    Candidates keep the entries' precedence (drop first, then by id)."""
    __slots__ = ("by_sha", "by_name", "rest", "pos", "n")

    def __init__(self, entries: list):
        self.by_sha: dict[str, list] = {}
        self.by_name: dict[str, list] = {}
        rest = []
        self.pos = {id(c): i for i, c in enumerate(entries)}
        for c in entries:
            shas = c.index_sha
            names = c.index_names
            if shas:
                for h in shas:
                    self.by_sha.setdefault(h, []).append(c)
            elif names:
                for n in names:
                    self.by_name.setdefault(n, []).append(c)
            else:
                rest.append(c)
        self.rest = tuple(rest)
        self.n = len(entries)

    def __bool__(self) -> bool:
        return self.n > 0

    def __len__(self) -> int:
        return self.n

    def candidates(self, ev: dict):
        extra = None
        if self.by_sha:
            for v in _values(ev, SHA_FIELDS):
                hit = self.by_sha.get(str(v).strip().lower())
                if hit:
                    extra = (extra or []) + hit
        if self.by_name:
            for v in _values(ev, PROC_NAME_FIELDS + PROC_EXE_FIELDS):
                hit = self.by_name.get(_basename(str(v)).lower())
                if hit:
                    extra = (extra or []) + hit
        if not extra:
            return self.rest
        pos = self.pos
        return sorted(set(extra).union(self.rest), key=lambda c: pos[id(c)])


class Matcher:
    """Every enabled entry, compiled, with the agent → group / site maps of the scopes."""

    def __init__(self, entries: Iterable[dict], agent_groups: Optional[dict] = None,
                 agent_sites: Optional[dict] = None):
        compiled = [Compiled(e) for e in entries if e.get("enabled", True)]
        # drop before mute: when both match, the stronger exception wins
        compiled.sort(key=lambda c: (c.action != "drop", c.id or 0))
        self.entries = compiled
        self.by_id = {c.id: c for c in compiled}
        self.groups = dict(agent_groups or {})
        self.sites = dict(agent_sites or {})
        self.has_event_entries = any(c.rules is None for c in compiled)
        self.has_detection_entries = any(c.rules is not None for c in compiled)
        self._per_agent: dict[str, tuple[tuple, tuple]] = {}

    def scoped(self, agent: Optional[str]) -> tuple["_EventIndex", tuple]:
        """(event-level index, detection entries) of the entries whose scope covers this agent; cached."""
        key = agent or ""
        hit = self._per_agent.get(key)
        if hit is None:
            g, s = self.groups.get(agent), self.sites.get(agent)
            mine = [c for c in self.entries if c.in_scope(agent, g, s)]
            hit = (_EventIndex([c for c in mine if c.rules is None]), tuple(c for c in mine if c.rules is not None))
            if len(self._per_agent) < 100_000:
                self._per_agent[key] = hit
        return hit

    def check_event(self, agent: Optional[str], ev: dict, now: Optional[float] = None) -> Optional[Compiled]:
        """The entry (without a rule matcher) that covers this event, or None."""
        idx = self.scoped(agent)[0]
        if not idx:
            return None
        now = now or time.time()
        for c in idx.candidates(ev):
            if c.live(now) and c.event_match(ev):
                return c
        return None

    def check_detection(self, agent: Optional[str], rule_id: Optional[str], title: Optional[str] = None,
                        severity=None, category: Optional[str] = None, ev: Optional[dict] = None,
                        now: Optional[float] = None) -> Optional[Compiled]:
        """The entry (with a rule matcher) that covers this detection, or None. `ev` is the raw
        event that produced it (Sigma) or a small dict of what the alert carries (raise_alert)."""
        entries = self.scoped(agent)[1]
        if not entries:
            return None
        now = now or time.time()
        keys = rule_keys(rule_id, title)
        for c in entries:
            if c.live(now) and c.detection_match(keys, severity, category, ev):
                return c
        return None


# ── text line format (import / export) ───────────────────────────────────
#   name=Oracle listener; reason=DBA batch jobs; action=mute; scope=agents:primary01,ARYANFOOD;
#   rule=SIGMA_f208d6d8-…; image=C:\app\oracle\product\*\bin\oracle.exe; sha256=…; expires=2026-12-31
# One entry per line, `key=value` pairs separated by ';' (a literal ';' is written '\;'),
# list values separated by ','. '#' starts a comment line.
LINE_LIST_KEYS = LIST_KEYS
_SPLIT = re.compile(r"(?<!\\);")


def _esc(v: str) -> str:
    return str(v).replace(";", "\\;").replace("\n", " ")


def format_line(e: dict) -> str:
    parts = [f"name={_esc(e.get('name') or '')}"]
    if e.get("kind") == "rule_disable":
        parts.append("kind=rule_disable")
    parts.append(f"action={e.get('action') or 'mute'}")
    if e.get("enabled") is False:
        parts.append("enabled=no")
    sc = e.get("scope") or "all"
    if sc != "all":
        parts.append(f"scope={sc}:{','.join(e.get('scope_' + sc) or [])}")
    m = e.get("matchers") or {}
    for k in LIST_KEYS:
        if m.get(k):
            parts.append(f"{k}={_esc(','.join(m[k]))}")
    if m.get("severity_max"):
        parts.append(f"severity_max={m['severity_max']}")
    if m.get("cmdline"):
        parts.append(f"{'cmdline_re' if m['cmdline']['op'] == 'regex' else 'cmdline'}={_esc(m['cmdline']['value'])}")
    for c in m.get("raw") or []:
        v = c.get("value")
        v = ",".join(str(x) for x in v) if isinstance(v, list) else ("" if v is None else str(v))
        parts.append(f"field={_esc((c['field'] + ' ' + c['op'] + ' ' + v).strip())}")
    exp = e.get("expires_at")
    if exp:
        if isinstance(exp, datetime):
            exp = exp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        parts.append(f"expires={exp}")
    if e.get("owner"):
        parts.append(f"owner={_esc(e['owner'])}")
    if e.get("reason"):
        parts.append(f"reason={_esc(e['reason'])}")
    return "; ".join(parts)


def parse_line(line: str) -> Optional[dict]:
    """One text line → an (unvalidated) entry body; None for blank / comment lines.
    Raises AllowlistError for a line that cannot be read."""
    s = str(line or "").strip()
    if not s or s.startswith("#"):
        return None
    body: dict = {"matchers": {}}
    m = body["matchers"]
    for part in _SPLIT.split(s):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise AllowlistError(f"'{part[:40]}' is not key=value")
        k, v = part.split("=", 1)
        k, v = k.strip().lower(), v.strip().replace("\\;", ";")
        if k in ("name", "reason", "owner", "action", "kind"):
            body[k] = v
        elif k == "enabled":
            body["enabled"] = v.lower() in ("1", "true", "yes", "on")
        elif k in ("expires", "expires_at"):
            body["expires_at"] = v or None
        elif k == "scope":
            sc, _, targets = v.partition(":")
            sc = sc.strip().lower()
            body["scope"] = sc
            if sc in ("agents", "groups", "sites"):
                body[f"scope_{sc}"] = [x.strip() for x in targets.split(",") if x.strip()]
        elif k in LIST_KEYS:
            m.setdefault(k, []).extend(x.strip() for x in v.split(",") if x.strip())
        elif k in ("severity_max", "severity"):
            m["severity_max"] = v
        elif k in ("cmdline", "cmdline_re"):
            m["cmdline"] = {"op": "regex" if k == "cmdline_re" else "contains", "value": v}
        elif k == "field":
            toks = v.split(None, 2)
            if len(toks) < 2:
                raise AllowlistError(f"field={v}: write 'field op value', e.g. network_direction eq outbound")
            f, op = toks[0], toks[1].lower()
            c = {"field": f, "op": op}
            if op not in ("exists", "not_exists"):
                val = toks[2] if len(toks) > 2 else ""
                c["value"] = [x.strip() for x in val.split(",") if x.strip()] if op in ("in", "not_in") else val
            m.setdefault("raw", []).append(c)
        else:
            raise AllowlistError(f"unknown key '{k}'")
    if not body.get("name"):
        raise AllowlistError("name= is required")
    return body


__all__ = ["AllowlistError", "Matcher", "Compiled", "validate_entry", "format_line", "parse_line", "CATALOG",
           "ACTIONS", "SCOPES", "KINDS", "CATEGORIES", "INGEST_CATEGORIES", "RAW_OPS", "rule_keys", "sev_num",
           "compile_glob", "glob_match"]
