"""v9.26.0 - how this agent reaches the broker when the console changed it after installation.

The installer writes the connection to .env (and, on Windows, into the service). The console can later move an
agent to the encrypted port - or back - with the command `transport_set`. That choice is kept here, next to the
agent, in transport.json, and wins over .env:

    {"tls": true, "port": 8883, "ca_file": ".../radis-ca.crt", "confirmed": true,
     "previous": {"tls": false, "port": 1883, "ca_file": null}, "at": "2026-11-28T12:00:00Z"}

Nothing is switched blindly: the command first opens a trial connection with the new settings (collectors/
transport_cmd.py) and only then writes this file. Until the agent has connected once with the new settings the
file is "unconfirmed": after MAX_UNCONFIRMED_FAILURES failed attempts the agent goes back to what it used before.
"""
import json
import os
import threading
from datetime import datetime, timezone
from typing import Optional

FILE = "transport.json"
CA_NAME = "radis-ca.crt"
MAX_UNCONFIRMED_FAILURES = 5

_lock = threading.Lock()
_failures = 0
LIVE = {"tls": None, "port": None, "since": None}     # the connection that works right now
PRODUCER = None                                         # the live MQTTProducer (output/writer.py sets it)


def _dir() -> str:
    from config.unique_info import app_dir
    return app_dir()


def _valid(state) -> bool:
    if not isinstance(state, dict) or not isinstance(state.get("tls"), bool):
        return False
    port = state.get("port")
    return isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535


def load(d: Optional[str] = None) -> Optional[dict]:
    """The saved choice, or None (no file, unreadable, or its certificate file is gone)."""
    path = os.path.join(d or _dir(), FILE)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            state = json.load(fh)
    except (OSError, ValueError):
        return None
    if not _valid(state):
        print(f"[transport] {path} is not usable - ignoring it")
        return None
    ca = state.get("ca_file")
    if state["tls"] and ca and not os.path.isfile(ca):
        print(f"[transport] {ca} is missing - using the connection from .env")
        return None
    return state


def save(state: dict, d: Optional[str] = None) -> None:
    path = os.path.join(d or _dir(), FILE)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1)
    os.replace(tmp, path)


def clear(d: Optional[str] = None) -> None:
    try:
        os.remove(os.path.join(d or _dir(), FILE))
    except OSError:
        pass


def write_ca(pem: str, d: Optional[str] = None) -> str:
    """Stores the server's CA certificate next to the agent and returns its path."""
    pem = (pem or "").strip()
    if "-----BEGIN CERTIFICATE-----" not in pem or "-----END CERTIFICATE-----" not in pem:
        raise ValueError("ca_pem is not a PEM certificate")
    if "PRIVATE KEY" in pem:
        raise ValueError("ca_pem must hold certificates only")
    path = os.path.join(d or _dir(), CA_NAME)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="ascii", newline="\n") as fh:
        fh.write(pem + "\n")
    os.replace(tmp, path)
    return path


def note_connected(tls: bool, port: int) -> None:
    """Called on every successful connection: remembers it and confirms a pending switch."""
    global _failures
    with _lock:
        _failures = 0
        LIVE.update(tls=bool(tls), port=int(port), since=datetime.now(timezone.utc).isoformat())
        state = load()
        if state and not state.get("confirmed") and state["tls"] == bool(tls) and state["port"] == int(port):
            state["confirmed"] = True
            try:
                save(state)
            except OSError as e:
                print(f"[transport] could not confirm the new connection on disk: {e}")
            print(f"[transport] new connection confirmed: {'encrypted' if tls else 'plain'} on port {port}")


def note_failure() -> Optional[dict]:
    """Called on every failed connection attempt. Returns the previous settings when a switch that never
    worked has to be undone (the file is removed), else None."""
    global _failures
    with _lock:
        state = load()
        if not state or state.get("confirmed"):
            return None
        _failures += 1
        if _failures < MAX_UNCONFIRMED_FAILURES:
            return None
        _failures = 0
        prev = state.get("previous")
        clear()
        if not _valid(prev):
            return None
        print(f"[transport] the new connection never worked ({MAX_UNCONFIRMED_FAILURES} attempts) - going back to "
              f"{'encrypted' if prev['tls'] else 'plain'} on port {prev['port']}")
        return prev


def current() -> dict:
    """What the status ping reports: {"transport": "tls" | "plain" | None, "port": int | None}."""
    if LIVE["tls"] is None:
        return {"transport": None, "port": None}
    return {"transport": "tls" if LIVE["tls"] else "plain", "port": LIVE["port"]}
