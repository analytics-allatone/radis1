"""
collectors/identity_commands.py — v9.1.1 identity monitoring glue.

Creates the OS-specific identity collector (ad_collector on a Windows domain
controller / AD_MONITOR=1, pam_collector on Linux) for auth_collector, and
registers the console commands:

    ad_snapshot        collect and send the directory snapshot now (Windows DC / member with RSAT)
    ad_disable_user    {user}                                 Disable-ADAccount
    ad_enable_user     {user}                                 Enable-ADAccount
    ad_unlock_user     {user}                                 Unlock-ADAccount
    ad_reset_password  {user, new_password, must_change=true} Set-ADAccountPassword -Reset
    pam_snapshot       collect and send the PAM snapshot now (Linux)
    identity_status    what the identity collectors are doing on this agent (role, stats)
The AD actions run on the agent that receives them (a DC, or a member with RSAT) as LOCAL SYSTEM;
the console confirms and audits them before sending.
"""
from __future__ import annotations

import platform
from typing import Callable


def create_collectors(dispatch: Callable, machine_info: dict) -> list:
    out = []
    try:
        if platform.system() == "Windows":
            from collectors import ad_collector
            out.append(ad_collector.create(dispatch, machine_info))
        elif platform.system() == "Linux":
            from collectors import pam_collector
            out.append(pam_collector.create(dispatch, machine_info))
    except Exception as e:                                  # noqa: BLE001
        print(f"[identity] collector not created: {e}")
    return [c for c in out if c is not None]


def _ad_snapshot(args: dict | None = None) -> dict:
    from collectors import ad_collector
    return ad_collector.snapshot_now(args)


def _ad_action(action: str):
    def run(args: dict | None = None) -> dict:
        from collectors import ad_collector
        return ad_collector.account_action(action, args or {})
    return run


def _pam_snapshot(args: dict | None = None) -> dict:
    from collectors import pam_collector
    return pam_collector.snapshot_now(args)


def identity_status(args: dict | None = None) -> dict:
    res = {"success": True, "os": platform.system().lower(), "ad": {"running": False}, "pam": {"running": False}}
    try:
        from collectors import ad_collector
        res["ad"] = ad_collector.status()
    except Exception as e:                                  # noqa: BLE001
        res["ad"] = {"running": False, "error": str(e)}
    try:
        from collectors import pam_collector
        res["pam"] = pam_collector.status()
    except Exception as e:                                  # noqa: BLE001
        res["pam"] = {"running": False, "error": str(e)}
    return res


try:                                                        # console commands (utils/commands.py registry)
    from utils.commands import register as _register
    _register("ad_snapshot", _ad_snapshot)
    _register("ad_disable_user", _ad_action("disable"))
    _register("ad_enable_user", _ad_action("enable"))
    _register("ad_unlock_user", _ad_action("unlock"))
    _register("ad_reset_password", _ad_action("reset_password"))
    _register("pam_snapshot", _pam_snapshot)
    _register("identity_status", identity_status)
except Exception:                                           # noqa: BLE001 — unit tests import this module standalone
    pass
