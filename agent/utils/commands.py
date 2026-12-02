"""Agent command registry (v9.1).

Each feature module registers the console commands it answers:

    from utils.commands import register
    register("kill_process", kill_process)        # fn(args: dict) -> dict

and lists itself ONCE in EXTRA_COMMAND_MODULES below so it is imported before
the first command arrives. handle_command() (utils.py) looks here first; the
older if/elif chain stays for the commands that predate the registry.
"""
import importlib

REGISTRY = {}

# one line per feature module (merge-friendly: append, never reorder)
EXTRA_COMMAND_MODULES = [
    "collectors.response_actions",       # v9.1 response: kill_process, trace_process
    "collectors.patch_collector",      # v9.1 compliance: patch_scan
    "collectors.apm_commands",      # v9.1 apm: db_kill_session, apm_configure
    "collectors.av_defender",      # v9.1 av: Microsoft Defender status / threats / scan / exclusions
    "collectors.self_update",      # v9.1 upgrade: agent_update, agent_update_status, active_test (+version)
    "collectors.identity_commands",      # v9.1.1 identity: ad_snapshot, pam_snapshot, identity_status
    "collectors.cred_test",      # v9.3 install: cred_test (Monitor credentials -> Test, per technology)
    "collectors.desktop_inventory",      # v9.3 xdr: process_list, software_list (Desktops drill-down)
    "collectors.vuln_inventory",      # v9.3 vulnerabilities: vuln_scan (software inventory now)
    "collectors.backup_agent",      # v9.3 backup: backup_run, backup_upload, backup_status, backup_cancel
    "collectors.backup_restore",      # v9.6.0 backup: backup_restore, backup_restore_status, backup_restore_cancel
    "collectors.patch_jobs",      # v9.3 patching: patch_precheck, patch_install, patch_rollback, patch_history, os_upgrade_check, os_upgrade, patch_job_status
    "collectors.profiler.commands",      # v9.6.2 apm: apm_profile_targets, apm_profile_start, apm_profile_status, apm_profile_cancel, apm_profile_pull
    "collectors.containers.commands",      # v9.4 containers: container_list, container_inspect, container_processes, co
    "collectors.host_isolation",      # v9.19.0 EDR: isolate_host (cut all traffic except the RADIS channel)
    "collectors.file_quarantine",      # v9.19.0 EDR: quarantine_file (move a file to a protected vault, restore)
    "collectors.endpoint_protection",   # v9.20.0: epp_policy / epp_status / epp_scan
    "collectors.transport_cmd",      # v9.26.0: transport_set / transport_status (encrypted broker connection)
    "collectors.software_disable",      # v9.27.0: software_disable (find and switch off what restarts a program)
]

_loaded = False


def register(name, fn):
    REGISTRY[name] = fn


def load():
    global _loaded
    if _loaded:
        return
    _loaded = True
    for mod in EXTRA_COMMAND_MODULES:
        try:
            importlib.import_module(mod)
        except Exception as e:  # noqa: BLE001 — one broken module must not take the others down
            print(f"[agent] command module {mod} failed to load: {e}")


def dispatch(command, args):
    """Returns the registered handler's result, or None when the command is not registered."""
    load()
    fn = REGISTRY.get(command)
    if fn is None:
        return None
    try:
        return fn(args or {})
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{command} failed: {e}"}
