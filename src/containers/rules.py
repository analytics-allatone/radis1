"""Container detection rules (v9.4), raised by containers/ingest.py when an agent's inventory arrives.

    CONTAINER-RESTART-LOOP     a container restarted `restarts` times or more within `window_minutes`
                               (Docker / Podman RestartCount, Kubernetes restartCount) - a crash loop
    CONTAINER-PRIVILEGED-NEW   a privileged container appeared (new, or an existing one became privileged):
                               it has every capability and the host's devices, i.e. root on the host
    CONTAINER-OOM              a container was killed for running out of memory (State.OOMKilled /
                               CRI reason OOMKilled)

One alert per container and rule inside the window (engine.raise_alert de-duplicates on rule + agent +
entity); entity = namespace/pod/container for Kubernetes, else the container name. Severity and parameters
are tunable on the Detections page like every rule.
"""
from __future__ import annotations

CONTAINER_RULES = [
    {"rule_id": "CONTAINER-RESTART-LOOP", "name": "Container restart loop", "category": "container",
     "severity": 3, "technique": "T1499",
     "description": "A container restarted again and again within the window (crash loop): the application fails at start, "
                    "a dependency is down, or something kills it. Containers -> the container -> Logs shows why.",
     "params": {"restarts": 3, "window_minutes": 15}},
    {"rule_id": "CONTAINER-PRIVILEGED-NEW", "name": "New privileged container", "category": "container",
     "severity": 4, "technique": "T1611",
     "description": "A container runs privileged (every Linux capability and the host's devices) - from inside it the host can be "
                    "taken over (escape to host). Expected only for node agents, CNI / storage drivers and similar.",
     "params": {"window_minutes": 1440}},
    {"rule_id": "CONTAINER-OOM", "name": "Container killed out of memory", "category": "container",
     "severity": 3, "technique": "T1499",
     "description": "The kernel killed a container's process because it reached its memory limit (OOMKilled). Raise the limit "
                    "or find the leak; repeated OOM kills usually show up as a restart loop too.",
     "params": {"window_minutes": 60}},
]
_BY_ID = {r["rule_id"]: r for r in CONTAINER_RULES}


def entity_of(name: str | None, cid: str, k8s: dict | None) -> str:
    k = k8s or {}
    if k.get("namespace") and k.get("pod"):
        return f"{k['namespace']}/{k['pod']}/{k.get('container') or name or cid[:12]}"
    return name or cid[:12]


async def alert(db, rule_id: str, agent: str, entity: str, detail: str, count: int = 1) -> bool:
    """Raise one CONTAINER-* alert through the detection engine (respects enabled / severity / params and the
    Events allowlist). Never raises."""
    try:
        from detections.engine import raise_alert, load_rules
        rules = await load_rules(db)
        r = rules.get(rule_id)
        if r is not None and not r.get("enabled", True):
            return False
        base = _BY_ID[rule_id]
        rule = {**base, **({"severity": r["severity"], "params": r.get("params") or base["params"]} if r else {})}
        phase = "Privilege Escalation" if rule_id == "CONTAINER-PRIVILEGED-NEW" else "Impact"
        return bool(await raise_alert(db, rule_id, rule, agent, entity, detail, count=count, category="container", phase=phase))
    except Exception as e:  # noqa: BLE001
        print(f"[containers] alert {rule_id} failed: {e!r}")
        return False


def params(rules: dict, rule_id: str) -> dict:
    r = rules.get(rule_id) or {}
    return {**_BY_ID[rule_id]["params"], **(r.get("params") or {})}
