import os
import signal
import sys

from version import AGENT_VERSION

# Service logs (NSSM / systemd) are files, where Python buffers output: make
# every line appear immediately so the log always shows what is happening.
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(line_buffering=True)
    except Exception:
        pass

if "--version" in sys.argv[1:]:
    print(f"RADIS-Agent {AGENT_VERSION}")
    sys.exit(0)


def _single_instance_lock():
    """Allow one running copy per install folder. Two copies share the same
    broker client id, so the broker keeps disconnecting one to admit the other
    (WinError 10054 in a loop) and neither can send data."""
    from config.unique_info import app_dir
    path = os.path.join(app_dir(), "agent.lock")
    try:
        fh = open(path, "a+")
        if sys.platform == "win32":
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh                      # keep the handle open for the life of the process
    except OSError:
        print(f"[agent] another copy of the agent is already running from {app_dir()} - "
              f"only one may run (stop it first, e.g. Stop-Service sentinel-agent). Exiting.")
        sys.exit(3)


def _safe_console() -> None:
    """stdout/stderr never raise UnicodeEncodeError: as a Windows service the output is redirected to a
    log file in the ANSI code page (cp1252), which cannot encode characters such as the arrow in a
    progress line; an upgrade step once failed on exactly that. Un-encodable characters are replaced."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream is not None and hasattr(stream, "reconfigure"):
                stream.reconfigure(errors="backslashreplace")
        except Exception:  # noqa: BLE001
            pass


def main():
    _safe_console()
    _lock = _single_instance_lock()   # noqa: F841 — held until exit

    from config.config import DEFAULT_CONFIG
    from config.unique_info import AGENT_NAME, SERVER_IP, MQTT_PORT
    from agent import SentinelAgent

    print(f"[agent] RADIS-Agent {AGENT_VERSION} - name={AGENT_NAME} broker={SERVER_IP}:{MQTT_PORT}")
    if not AGENT_NAME:
        print("[agent] WARNING: AGENT_NAME is empty - is the .env next to the exe?")

    config = DEFAULT_CONFIG.copy()
    agent = SentinelAgent(config, AGENT_NAME)
    # v9.1: every event carries the agent's version (the server keeps it per agent)
    agent.machine_info["agent_version"] = AGENT_VERSION

    def _sig_handler(sig, frame):
        agent.stop()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _sig_handler)
    signal.signal(signal.SIGINT, _sig_handler)

    agent.start()
    # v9.1 self-update: once connected, write update/ok-<version> so the update helper
    # knows the new binary works (otherwise it rolls back to the .bak after 90 s)
    try:
        from collectors import self_update
        self_update.after_start(agent)
    except Exception as e:  # noqa: BLE001
        print(f"[agent] self-update hook not installed: {e}")
    agent.wait()


if __name__ == "__main__":
    main()
