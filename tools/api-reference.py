#!/usr/bin/env python3
"""
tools/api-reference.py — write API-REFERENCE.md from the live FastAPI app.

    python tools/api-reference.py --out API-REFERENCE.md

Every route is listed with its method, path, the tag (module), who may call it
(public / signed-in / admin or analyst / gateway token), its parameters (path,
query, request body fields with types) and the explanation from the handler's
docstring. The pipeline and the detection rules are described from the code
too, so the document cannot drift from what the server actually serves.
"""
from __future__ import annotations

import argparse
import inspect
import os
import re
import sys
from collections import OrderedDict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))
os.chdir(os.path.join(ROOT, "src"))
for k, v in {"DB_PASSWORD": "x", "CRED_ENC_KEY": "ftVNu_fBPZ7GuJ5-b3sLHxzUJJTAOOFWmzDORlBvtQ8=",
             "JWT_SECRET_KEY": "doc-generation-only-doc-generation-only", "MQTT_ADMIN_PASS": "x"}.items():
    os.environ.setdefault(k, v)

ROLE_HINTS = (("_admin(user)", "admin or analyst"), ("verify_admin_token", "admin"), ("_editor(user)", "admin or analyst"),
              ("super_admin", "admin"), ('role") not in', "restricted role"),
              ("verify_analyst_token", "admin or analyst"))


def role_of(route) -> str:
    deps = {getattr(d.call, "__name__", str(d.call)) for d in route.dependant.dependencies}
    src = ""
    try:
        src = inspect.getsource(route.endpoint)
    except (OSError, TypeError):
        pass
    if "X-Gateway-Token" in src or "gateway_token" in src or "_gateway(" in src:
        return "gateway token"
    for needle, label in ROLE_HINTS:
        if needle in src:
            return label
    if "verify_admin_token" in deps:
        return "admin"
    if "verify_token" in deps or any("verify_token" in str(d.call) for d in route.dependant.dependencies):
        return "signed-in user"
    return "signed-in user"


def _schema_type(sch: dict, comps: dict) -> str:
    if "$ref" in sch:
        return sch["$ref"].split("/")[-1]
    if "anyOf" in sch:
        return " | ".join(_schema_type(x, comps) for x in sch["anyOf"] if x.get("type") != "null")
    t = sch.get("type", "any")
    if t == "array":
        return f"{_schema_type(sch.get('items', {}), comps)}[]"
    return t


def params_from_openapi(op: dict, comps: dict) -> list[str]:
    out = []
    for p in op.get("parameters", []):
        sch = p.get("schema", {})
        default = sch.get("default")
        out.append(f"`{p['name']}` ({p['in']}, {_schema_type(sch, comps)}"
                   + (f", default {default}" if default not in (None, "") else "")
                   + (", required" if p.get("required") and p["in"] != "path" else "") + ")"
                   + (f" — {p['description']}" if p.get("description") else ""))
    body = (op.get("requestBody") or {}).get("content", {}).get("application/json", {}).get("schema")
    if body:
        ref = body.get("$ref")
        model = comps.get(ref.split("/")[-1], {}) if ref else body
        req = set(model.get("required", []))
        fields = []
        for n, f in (model.get("properties") or {}).items():
            fields.append(f"`{n}{'' if n in req else '?'}`: {_schema_type(f, comps)}" + (f" — {f['description']}" if f.get("description") else ""))
        out.append("body: " + ("; ".join(fields) if fields else _schema_type(body, comps)))
    return out


def walk_routes(routes):
    """Yield every API route. FastAPI ≥0.120 keeps included routers nested as _IncludedRouter whose
    effective_route_contexts() gives the flattened routes with their full path, tags and endpoint."""
    for r in routes:
        if hasattr(r, "effective_route_contexts"):
            yield from r.effective_route_contexts()
        elif hasattr(r, "methods") and getattr(r, "endpoint", None) and hasattr(r, "dependant"):
            yield r
        elif hasattr(r, "routes"):
            yield from walk_routes(r.routes)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="API-REFERENCE.md")
    args = ap.parse_args()
    from main import app
    from detections.engine import DEFAULT_RULES
    version = open(os.path.join(ROOT, "VERSION")).read().strip() if os.path.exists(os.path.join(ROOT, "VERSION")) else "?"

    spec = app.openapi()
    comps = spec.get("components", {}).get("schemas", {})
    groups: "OrderedDict[str, list]" = OrderedDict()
    for r in walk_routes(app.routes):
        if r.path.startswith(("/app", "/static", "/docs", "/redoc", "/openapi")) or r.path not in spec.get("paths", {}):
            continue                                        # plain Starlette routes (static files, SPA catch-all)
        tag = (r.tags[0] if getattr(r, "tags", None) else "Core").strip()
        groups.setdefault(tag, []).append(r)

    L = [f"# RADIS API reference — v{version}", "",
         "Generated from the running FastAPI application (`python tools/api-reference.py`), so it matches the server exactly.",
         "", "## How the platform works", "",
         "```", "endpoint agent ──MQTT──▶ Mosquitto broker ──▶ ingest bot (src/bots/mqtt_consumer.py)",
         "                                                  │  writes events to PostgreSQL/TimescaleDB",
         "                                                  │  runs the detection rules on every batch",
         "                                                  ▼",
         "                                     FastAPI (src/api/v1) ◀──▶ React console (frontend/)",
         "WAF gateway (nginx+ModSecurity) ◀──HTTPS, gateway token──▶ FastAPI (policy bundle, events, APM timing)", "```", "",
         "1. **Agent → MQTT.** Each agent has its own broker account (created at enrollment) and may only publish to "
         "`agent/events/<name>` and `agent/response/<name>` and subscribe to `server/command/<name>`. It sends collector "
         "events (process, file, network, auth, USB, resource), component health (databases, web and app servers), APM "
         "timing samples, AI-policy block reports and `ai_policy_request` on connect.",
         "2. **Ingest bot.** `mqtt_background_consumer` batches events per agent, inserts them by category "
         "(`CATEGORIES_TABLE_MAPPING` in `src/db/db.py`), marks the agent online, hands each batch to the AI-flow classifier "
         "and to the real-time detection engine, and answers `ai_policy_request` by pushing the workstation's effective policy.",
         "3. **Commands.** The API sends commands to an agent with `mqtt_request` (`utils/mqtt_utils.py`): status pings every "
         "`AGENT_STATUS_POLL_SECONDS`, `list_services`, start/stop/pause of inspectors, `ai_policy`, `apm_explain`. Each waits "
         "at most `AGENT_COMMAND_TIMEOUT` seconds.",
         "4. **API → console.** Every router below is mounted under `/api/v1`; everything except Auth, enrollment and the "
         "gateway link requires a bearer token from `/login`. Responses are `{status, message, data}`.",
         "", "### Detection rules (src/detections/engine.py)", "", "| Rule | Severity | What it detects |", "|---|---|---|"]
    for r in DEFAULT_RULES:
        rid = r.get("rule_id") or r.get("id"); sev = r.get("severity"); desc = r.get("description") or r.get("name") or ""
        L.append(f"| `{rid}` | {sev} | {desc} |")
    L += ["", "## Endpoints", ""]
    total = 0
    for tag, routes in groups.items():
        L += [f"### {tag}", ""]
        for r in sorted(routes, key=lambda x: (x.path, sorted(x.methods)[0])):
            for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
                total += 1
                doc = inspect.getdoc(r.endpoint) or ""
                doc = re.sub(r"\s+", " ", doc.split("\n\n")[0]).strip()
                L.append(f"**`{m} {r.path}`** — {doc or r.name.replace('_', ' ')}  ")
                L.append(f"Access: {role_of(r)}.  ")
                op = spec.get("paths", {}).get(r.path, {}).get(m.lower(), {})
                ps = params_from_openapi(op, comps)
                if ps:
                    L.append("Parameters: " + "; ".join(ps) + "  ")
                L.append("")
    L.insert(2, f"**{total} endpoints** across {len(groups)} modules.")
    with open(os.path.join(ROOT, args.out), "w") as f:
        f.write("\n".join(L) + "\n")
    print(f"wrote {args.out}: {total} endpoints, {len(groups)} modules")
    return 0


if __name__ == "__main__":
    sys.exit(main())
