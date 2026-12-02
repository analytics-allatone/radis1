"""v9.26.0 - console command `transport_set`: move this agent to the encrypted broker port (or back).

args: {"tls": true, "port": 8883, "ca_pem": "-----BEGIN CERTIFICATE-----...", "host": optional}

Order of work - the agent never ends up cut off:
  1. the CA certificate is checked and written next to the agent (radis-ca.crt);
  2. a TRIAL connection is opened with the new settings and this agent's own account. The server's certificate
     must be signed by that CA and must carry the address this agent connects to. If it fails, nothing changes
     and the reason is returned;
  3. only then the choice is saved (config/transport.py) and, two seconds later - after this answer went out on
     the old connection - the agent reconnects with the new settings.
`transport_status` returns what is in use.
"""
import asyncio
import ssl
import sys
import threading
import uuid
from datetime import datetime, timezone

from config import transport as T
from utils.commands import register

TRIAL_TIMEOUT = 15.0
APPLY_DELAY = 2.0


async def _trial(host, port, tls, ca_file, user, password):
    import aiomqtt
    params = None
    if tls:
        params = aiomqtt.TLSParameters(ca_certs=ca_file, cert_reqs=ssl.CERT_REQUIRED, tls_version=ssl.PROTOCOL_TLS_CLIENT)
    async with aiomqtt.Client(hostname=host, port=port, username=user, password=password, tls_params=params,
                              identifier=f"radis-check-{uuid.uuid4().hex[:12]}", timeout=TRIAL_TIMEOUT):
        return True


def trial(host, port, tls, ca_file, user, password):
    """(ok, reason). Runs in the command's worker thread with its own event loop."""
    loop = asyncio.SelectorEventLoop() if sys.platform == "win32" else asyncio.new_event_loop()
    try:
        loop.run_until_complete(asyncio.wait_for(_trial(host, port, tls, ca_file, user, password), TRIAL_TIMEOUT + 5))
        return True, None
    except ssl.SSLCertVerificationError as e:
        return False, f"the server's certificate was not accepted: {e.verify_message or e}"
    except asyncio.TimeoutError:
        return False, f"no answer from {host}:{port} in {TRIAL_TIMEOUT:.0f} s (port closed in a firewall?)"
    except Exception as e:  # noqa: BLE001 - every reason goes back to the console in words
        cause = e.__cause__ or e.__context__
        if isinstance(cause, ssl.SSLCertVerificationError):
            return False, f"the server's certificate was not accepted: {cause.verify_message or cause}"
        return False, f"{type(e).__name__}: {e}"
    finally:
        try:
            loop.run_until_complete(loop.shutdown_asyncgens())
        except Exception:  # noqa: BLE001
            pass
        loop.close()


def transport_set(args: dict | None = None) -> dict:
    args = args or {}
    p = T.PRODUCER
    if p is None:
        return {"success": False, "error": "the agent's broker connection is not ready yet"}
    tls = args.get("tls")
    if not isinstance(tls, bool):
        return {"success": False, "error": "tls must be true or false"}
    try:
        port = int(args.get("port") or (8883 if tls else 1883))
    except (TypeError, ValueError):
        return {"success": False, "error": "port must be a number"}
    if not 1 <= port <= 65535:
        return {"success": False, "error": "port must be 1 - 65535"}
    host = str(args.get("host") or p.server_ip or "").strip()
    if not host:
        return {"success": False, "error": "no broker address"}
    if tls == bool(p.tls) and port == int(p.port) and host == p.server_ip:
        return {"success": True, "changed": False, **T.current()}

    ca_file = None
    if tls:
        try:
            ca_file = T.write_ca(args.get("ca_pem") or "")
        except (ValueError, OSError) as e:
            return {"success": False, "error": f"CA certificate: {e}"}

    ok, why = trial(host, port, tls, ca_file, p.mqtt_user, p.mqtt_pass)
    if not ok:
        return {"success": False, "error": f"trial connection to {host}:{port} failed - nothing was changed. {why}",
                **T.current()}

    previous = {"tls": bool(p.tls), "port": int(p.port), "ca_file": p.ca_file}
    state = {"tls": tls, "port": port, "ca_file": ca_file, "confirmed": False, "previous": previous,
             "at": datetime.now(timezone.utc).isoformat()}
    if host != p.server_ip:
        state["host"] = host
    try:
        T.save(state)
    except OSError as e:
        return {"success": False, "error": f"could not save the new connection: {e}"}
    t = threading.Timer(APPLY_DELAY, p.switch_transport, kwargs={"port": port, "tls": tls, "ca_file": ca_file, "host": host})
    t.daemon = True
    t.start()
    return {"success": True, "changed": True, "transport": "tls" if tls else "plain", "port": port,
            "applies_in_seconds": APPLY_DELAY}


def transport_status(args: dict | None = None) -> dict:
    state = T.load()
    return {"success": True, **T.current(), "saved": bool(state), "confirmed": bool(state and state.get("confirmed"))}


register("transport_set", transport_set)
register("transport_status", transport_status)
