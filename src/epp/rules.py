"""v9.20.0 - endpoint protection rules on the server side: validation, a test against a sample, the starter set.

The agent has its own copy of the pattern matcher (agent/collectors/endpoint_protection.py: PatternRule). The two
must agree: a test in tests/test_epp9200.py runs the same rules and samples through both.
"""
import binascii
import json
import re
from typing import Optional

try:                                   # optional on the server: without it YARA rules are checked by the agents only
    import yara as _yara
except Exception:  # noqa: BLE001
    _yara = None

YARA_AVAILABLE = _yara is not None
MAX_BODY = 200_000


class RuleError(ValueError):
    pass


def parse_pattern(body) -> dict:
    """The normalised pattern rule, or RuleError saying what is wrong in words."""
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except ValueError as e:
            raise RuleError(f"the rule is not valid JSON: {e}")
    if not isinstance(body, dict):
        raise RuleError("a pattern rule is a JSON object with \"strings\" and \"condition\"")
    strings = body.get("strings")
    if not isinstance(strings, list) or not strings:
        raise RuleError("give at least one entry in \"strings\"")
    if len(strings) > 64:
        raise RuleError("at most 64 strings in one rule")
    out = []
    for i, s in enumerate(strings, 1):
        if not isinstance(s, dict) or len([k for k in ("text", "hex", "regex") if s.get(k)]) != 1:
            raise RuleError(f"string {i}: give exactly one of \"text\", \"hex\" or \"regex\"")
        if s.get("text"):
            if len(str(s["text"])) < 3:
                raise RuleError(f"string {i}: a text of fewer than 3 characters would match almost every file")
            out.append({"text": str(s["text"])})
        elif s.get("hex"):
            hx = re.sub(r"\s+", "", str(s["hex"]))
            try:
                raw = binascii.unhexlify(hx)
            except (binascii.Error, ValueError):
                raise RuleError(f"string {i}: \"hex\" must be pairs of hex digits, e.g. 4d5a90")
            if len(raw) < 3:
                raise RuleError(f"string {i}: give at least 3 bytes")
            out.append({"hex": hx.lower()})
        else:
            try:
                re.compile(str(s["regex"]).encode("utf-8"))
            except re.error as e:
                raise RuleError(f"string {i}: the regular expression is not valid ({e})")
            out.append({"regex": str(s["regex"])})
    cond = body.get("condition", "any")
    if cond not in ("any", "all"):
        try:
            cond = int(cond)
        except (TypeError, ValueError):
            raise RuleError("\"condition\" is \"any\", \"all\" or a number of strings")
        if not 1 <= cond <= len(out):
            raise RuleError(f"\"condition\" {cond} is outside 1..{len(out)} (the number of strings)")
    exts = body.get("extensions") or []
    if not isinstance(exts, list) or any(not re.fullmatch(r"\.[A-Za-z0-9_+\-]{1,16}", str(e)) for e in exts):
        raise RuleError("\"extensions\" is a list like [\".ps1\", \".bat\"]")
    return {"strings": out, "condition": cond, "nocase": bool(body.get("nocase")), "extensions": [str(e).lower() for e in exts]}


def match_pattern(rule: dict, data: bytes, ext: str = "") -> tuple[bool, int]:
    """(matched, how many strings were found). Same logic as the agent."""
    if rule["extensions"] and ext.lower() not in rule["extensions"]:
        return False, 0
    low, hits = data.lower(), 0
    for s in rule["strings"]:
        if "text" in s:
            n = s["text"].encode("utf-8")
            hits += (n.lower() in low) if rule["nocase"] else (n in data)
        elif "hex" in s:
            hits += binascii.unhexlify(s["hex"]) in data
        else:
            hits += re.search(s["regex"].encode("utf-8"), data, re.I if rule["nocase"] else 0) is not None
    need = len(rule["strings"]) if rule["condition"] == "all" else 1 if rule["condition"] == "any" else rule["condition"]
    return hits >= need, hits


def validate(kind: str, body: str) -> dict:
    """{"body": normalised body, "checked": "server" | "agents"} or RuleError."""
    if kind not in ("pattern", "yara"):
        raise RuleError("kind is pattern or yara")
    if not body or not str(body).strip():
        raise RuleError("the rule is empty")
    if len(body) > MAX_BODY:
        raise RuleError("the rule is larger than 200 KB")
    if kind == "pattern":
        return {"body": json.dumps(parse_pattern(body), indent=1), "checked": "server"}
    if not re.search(r"^\s*(private\s+|global\s+)*rule\s+\w+", body, re.M):
        raise RuleError("a YARA rule starts with: rule Name { ... }")
    if _yara is None:
        return {"body": body, "checked": "agents"}
    try:
        _yara.compile(source=body)
    except Exception as e:  # noqa: BLE001
        raise RuleError(f"YARA: {e}")
    return {"body": body, "checked": "server"}


def test_rule(kind: str, body: str, sample: bytes, file_name: str = "") -> dict:
    v = validate(kind, body)
    ext = ("." + file_name.rsplit(".", 1)[1].lower()) if "." in file_name else ""
    if kind == "pattern":
        rule = json.loads(v["body"])
        ok, hits = match_pattern(rule, sample, ext)
        skipped = bool(rule["extensions"]) and ext not in rule["extensions"]
        return {"valid": True, "matched": ok, "strings_found": hits, "strings_total": len(rule["strings"]),
                "note": (f"not tried: the rule is limited to {', '.join(rule['extensions'])} and the sample's name ends in '{ext or 'nothing'}'" if skipped else None)}
    if _yara is None:
        return {"valid": True, "matched": None, "note": "YARA is not installed on the RADIS server, so the sample cannot be tried here; the agents check the rule when they receive it"}
    m = _yara.compile(source=body).match(data=sample)
    return {"valid": True, "matched": bool(m), "rules_matched": [x.rule for x in m]}


def split_yara(text: str) -> list[dict]:
    """A .yar file as single rules: [{"name", "body"}]. Imports / includes at the top are put in front of each rule."""
    header = "\n".join(l for l in text.splitlines() if re.match(r"\s*import\s+\"", l))
    out = []
    for m in re.finditer(r"^[ \t]*((?:private[ \t]+|global[ \t]+)*rule[ \t]+(\w+)[^{]*\{)", text, re.M):
        start, depth, i, in_str = m.start(), 0, m.end() - 1, False
        while i < len(text):
            c = text[i]
            if in_str:
                if c == "\\":
                    i += 1
                elif c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = text[start:i + 1].strip()
        out.append({"name": m.group(2), "body": (header + "\n" + body).strip() if header else body})
    return out


# The starter set. Pattern rules only, so they work in every agent. Deliberately few and specific.
BUILTIN = [
    {"name": "EICAR test file", "severity": 3,
     "body": {"strings": [{"text": "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"}], "condition": "any"}},
    {"name": "Mimikatz strings", "severity": 5,
     "body": {"strings": [{"text": "sekurlsa::logonpasswords"}, {"text": "mimikatz"}, {"text": "gentilkiwi"}], "condition": 2, "nocase": True}},
    {"name": "PowerShell download cradle", "severity": 4,
     "body": {"strings": [{"text": "DownloadString"}, {"text": "IEX"}, {"text": "FromBase64String"}, {"text": "Net.WebClient"}], "condition": 3, "nocase": True,
              "extensions": [".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta"]}},
    {"name": "Web shell (PHP eval of request data)", "severity": 5,
     "body": {"strings": [{"regex": r"(eval|assert|system|passthru|shell_exec)\s*\(\s*(base64_decode\s*\(\s*)?\$_(POST|GET|REQUEST|COOKIE)"}], "condition": "any", "nocase": True,
              "extensions": [".php", ".phtml", ".php5", ".inc"]}},
    {"name": "Reverse shell one-liner", "severity": 4,
     "body": {"strings": [{"regex": r"bash\s+-i\s+>&\s*/dev/tcp/"}, {"regex": r"nc(\.exe)?\s+(-\w+\s+)*-e\s+(/bin/(ba)?sh|cmd)"}, {"text": "pty.spawn(\"/bin/"}, {"text": "pty.spawn('/bin/"}], "condition": "any"}},
    {"name": "Office macro launching a shell", "severity": 3,
     "body": {"strings": [{"text": "AutoOpen"}, {"text": "Document_Open"}, {"text": "WScript.Shell"}, {"text": "powershell"}], "condition": 3, "nocase": True,
              "extensions": [".docm", ".xlsm", ".pptm", ".doc", ".xls"]}},
]

DEFAULT_SETTINGS = {
    "scan": {"enabled": True, "action": "quarantine", "max_mb": 32},
    "heuristic": {"enabled": True, "threshold": 70},
    "ransomware": {"enabled": True, "action": "kill", "files": 30, "seconds": 30, "canaries": False, "isolate_minutes": 240},
}


def clean_settings(s: Optional[dict]) -> dict:
    """Policy settings with every key present and inside its limits. Raises RuleError on a bad choice."""
    s = s or {}
    out = json.loads(json.dumps(DEFAULT_SETTINGS))
    for sect, keys in out.items():
        src = s.get(sect) or {}
        if not isinstance(src, dict):
            raise RuleError(f"\"{sect}\" must be an object")
        for k, dv in keys.items():
            if k not in src:
                continue
            v = src[k]
            if isinstance(dv, bool):
                v = bool(v)
            elif isinstance(dv, int):
                try:
                    v = int(v)
                except (TypeError, ValueError):
                    raise RuleError(f"{sect}.{k} must be a number")
            out[sect][k] = v
    if out["scan"]["action"] not in ("detect", "quarantine"):
        raise RuleError("scan.action is detect or quarantine")
    if out["ransomware"]["action"] not in ("detect", "kill", "kill_isolate"):
        raise RuleError("ransomware.action is detect, kill or kill_isolate")
    for sect, k, lo, hi in (("scan", "max_mb", 1, 512), ("heuristic", "threshold", 10, 100), ("ransomware", "files", 5, 5000),
                            ("ransomware", "seconds", 5, 600), ("ransomware", "isolate_minutes", 15, 10080)):
        if not lo <= out[sect][k] <= hi:
            raise RuleError(f"{sect}.{k} must be between {lo} and {hi}")
    return out
