"""
config/unique_info.py — per-install identity and broker connection details.

Everything comes from the `.env` written by the installer next to the binary:

    AGENT_NAME=web-01
    SERVER_IP=broker.example.com      # MQTT broker host (kept name for compat)
    MQTT_PORT=1883                    # 8883 when MQTT_TLS=true
    MQTT_USER=web-01                  # per-agent account issued at enrollment
    MQTT_PASS=...
    MQTT_TLS=false
    MQTT_CA_FILE=                     # optional: path to a private CA bundle
    MQTT_TLS_INSECURE=false           # true = skip cert verification (lab only)

v9.26.0: when the console moved this agent to the encrypted port after installation, transport.json next to
the agent holds that choice and wins over the values above (config/transport.py).

Older installs that only have SERVER_IP/AGENT_NAME still work: the agent
falls back to the legacy shared credentials and the legacy shared topic.
"""
import os
import sys
from dotenv import load_dotenv


def app_dir() -> str:
    """Folder the binary lives in. When frozen, sys.executable is the binary
    itself, so the .env is found regardless of how the service launches it
    (systemd, launchd, Windows service) and regardless of the working dir."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


load_dotenv(os.path.join(app_dir(), ".env"))


def _bool(v, default=False):
    if v is None or v == "":
        return default
    return str(v).strip().lower() in ("1", "true", "yes", "on")


AGENT_NAME = os.getenv("AGENT_NAME")
SERVER_IP = os.getenv("SERVER_IP") or os.getenv("MQTT_HOST")

MQTT_PORT = int(os.getenv("MQTT_PORT") or 1883)
MQTT_USER = os.getenv("MQTT_USER")
MQTT_PASS = os.getenv("MQTT_PASS")
MQTT_TLS = _bool(os.getenv("MQTT_TLS"), False)
MQTT_CA_FILE = os.getenv("MQTT_CA_FILE") or None
MQTT_TLS_INSECURE = _bool(os.getenv("MQTT_TLS_INSECURE"), False)

# v9.26.0: a connection the console chose after installation (transport.json next to the agent) wins over .env
try:
    from config import transport as _transport
    _saved = _transport.load(app_dir())
    if _saved:
        MQTT_PORT, MQTT_TLS = _saved["port"], _saved["tls"]
        MQTT_CA_FILE = _saved.get("ca_file") or (MQTT_CA_FILE if MQTT_TLS else None)
        if MQTT_TLS:
            MQTT_TLS_INSECURE = False
        if _saved.get("host"):
            SERVER_IP = _saved["host"]
except Exception as _e:  # noqa: BLE001 - a broken file must never stop the agent
    print(f"[transport] saved connection ignored: {_e}")

# Legacy (pre-enrollment) fallback. Removed once every agent is re-enrolled.
LEGACY_MODE = not (MQTT_USER and MQTT_PASS)
if LEGACY_MODE:
    MQTT_USER = os.getenv("LEGACY_MQTT_USER", "my_mqtt_user")
    MQTT_PASS = os.getenv("LEGACY_MQTT_PASS", "mqttpassword")

# Topics
EVENTS_TOPIC = "agent/agent_events" if LEGACY_MODE else f"agent/events/{AGENT_NAME}"
COMMAND_TOPIC = f"server/command/{AGENT_NAME}"
RESPONSE_TOPIC = f"agent/response/{AGENT_NAME}"
