import os
from typing import List, Dict, Any
from ._util import find_cli, _home_from_exe

# process markers -> product. "standalone"/"domain" alone matched unrelated
# processes, so a JBoss/WildFly marker must be present.
_MARKERS = {"weblogic.server": "weblogic", "weblogic.nodemanager": None,     # v9.1: WLS (node manager is not a server)
            "wildfly": "wildfly", "jboss-modules.jar": "wildfly", "jboss": "jboss"}
_MGMT_PORT = 9990
_WLS_PORT = 7001


def _wls_domain(cmdline):
    """Domain directory of a weblogic.Server process (-Ddomain.home, -Dweblogic.home's parent, or cwd)."""
    for arg in cmdline or []:
        for key in ("-Ddomain.home=", "-Dweblogic.domain.home=", "-Dweblogic.RootDirectory="):
            if arg.startswith(key):
                return arg.split("=", 1)[1].strip('"')
    return None


def _mgmt_ports(pid: int) -> List[int]:
    ports = set()
    try:
        import psutil
        for c in psutil.Process(pid).connections(kind="inet"):
            if c.status == psutil.CONN_LISTEN and c.laddr:
                ports.add(c.laddr.port)
    except Exception:
        pass
    return sorted(ports)


def detect_appservers() -> List[Dict[str, Any]]:
    found: Dict[str, Dict[str, Any]] = {}
    try:
        import psutil
    except Exception:
        return []
    for proc in psutil.process_iter(["name", "pid", "cmdline", "exe"]):
        try:
            hay = " ".join(proc.info.get("cmdline") or []).lower() + " " + (proc.info.get("name") or "").lower()
            product = next((v for k, v in _MARKERS.items() if k in hay), None)
            if not product:
                continue
            pid = proc.info["pid"]
            ports = _mgmt_ports(pid)
            exe = proc.info.get("exe")
            if product == "weblogic":
                cmd = proc.info.get("cmdline") or []
                name = next((a.split("=", 1)[1] for a in cmd if a.startswith("-Dweblogic.Name=")), None)
                admin = next((a.split("=", 1)[1] for a in cmd if a.startswith("-Dweblogic.management.server=")), None)
                domain = _wls_domain(cmd)
                if not domain:
                    try:
                        domain = proc.cwd()
                    except Exception:
                        domain = None
                listen = _WLS_PORT if _WLS_PORT in ports else (ports[0] if ports else _WLS_PORT)
                key = f"weblogic:{name or listen}"
                found.setdefault(key, {"engine": "weblogic", "running": True, "pid": pid, "exe_path": exe,
                                       "server_name": name, "domain_home": domain, "admin_url": admin,
                                       "host": "127.0.0.1", "port": listen, "ports": ports,
                                       "cli_available": False, "cli_path": None})
                continue
            mgmt = _MGMT_PORT if _MGMT_PORT in ports else (ports[0] if ports else _MGMT_PORT)
            # try to locate jboss-cli from this process's install folder
            import os as _os
            home = _home_from_exe(exe) if exe else None
            cli_path = None
            if home:
                for nm in ("jboss-cli.bat", "jboss-cli.sh"):
                    cand = _os.path.join(home, "bin", nm)
                    if _os.path.isfile(cand):
                        cli_path = cand
                        break
            if not cli_path:
                cli_path = find_cli()
            key = f"{product}:{mgmt}"
            found.setdefault(key, {
                "engine": product,
                "running": True, "pid": pid,
                "exe_path": exe,
                "jboss_home": home,
                "host": "127.0.0.1", "port": mgmt,
                "ports": ports,
                "cli_available": bool(cli_path),
                "cli_path": cli_path,
            })
        except Exception:
            continue
    return list(found.values())