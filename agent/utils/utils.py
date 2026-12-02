import socket
import platform
import uuid
from collectors.dbprobe.detect import detect_engines
from collectors.webprobe.detect import detect_servers
from utils.command_registry import get_handler , get_status , set_status ,list_threads , register_thread , remove_thread , pause_thread , restart_thread
from collectors.appprobe.detect import detect_appservers

import os
def get_mac_address() -> str:
    """
    Extracts and formats the hardware MAC address of the primary network interface.
    """
    # uuid.getnode() fetches a 48-bit integer representing the hardware address
    mac_num = uuid.getnode()
    # Format the integer into standard 12-character hex pairs separated by colons
    mac_str = ':'.join(['{:02x}'.format((mac_num >> ele) & 0xff) for ele in range(0, 8*6, 8)][::-1])
    return mac_str

def get_machine_info() -> dict:
    """
    Gathers the primary local IPv4 address, hostname, OS details, 
    and current hardware resource utilization.
    """
    main_ipv4 = "127.0.0.1"
    hostname = socket.gethostname()
    
    # Extract the main active local IPv4 address
    try:
        # We connect to a public DNS IP (does not actually send any packets)
        # to force the OS to pick the interface facing the internet/router.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        main_ipv4 = s.getsockname()[0]
        s.close()
    except Exception:
        # Fallback if the machine is entirely offline
        try:
            main_ipv4 = socket.gethostbyname(hostname)
        except Exception:
            pass

    # Gather underlying system architecture details
    info = {
        "mac_address": get_mac_address(),
        "host_name": hostname,
        "main_ip": main_ipv4,
        "all_ips": [ip[4][0] for ip in socket.getaddrinfo(hostname, None) if ip[4][0]],
        "os": platform.system().lower(),
        "release": platform.release(),
        "version": platform.version(),
        "machine_architecture": platform.machine()
    }
    return info



def handle_command(payload):
    """Runs in a worker thread (see mqtt_producer._run_command): starting a
    collector or scanning for services can take seconds and must never block
    the MQTT loop that also sends events and answers status pings."""
    command = payload.get("command")
    args = payload.get("args") or {}

    # v9.1: feature modules register their commands in utils.commands
    from utils import commands as _registry
    _res = _registry.dispatch(command, args)
    if _res is not None:
        return _res

    if command == "active_test":
        status = get_status()
        return {"success" : True , "status" : status}

    if command == "update_status":
        status = set_status(args.get("status"))
        return {"success": True , "status" : status}

    if command == "update_service":
        action = args.get("action")
        service_name = args.get("service_name")
        if action == "pause":
            return pause_thread(service_name)
        if action == "restart":
            return restart_thread(service_name)
        return {"success": False, "error": f"unknown action {action!r}"}

    if command == "list_threads":
        return list_threads()

    if command == "agent_profile":
        # v8.9: per-collector CPU breakdown over N seconds + the hottest thread's top-30 functions
        from utils import agent_perf
        try:
            secs = float(args.get("seconds") or 10)
        except (TypeError, ValueError):
            secs = 10.0
        return agent_perf.profile(secs)

    if command == "agent_health":
        # v8.9: the last breakdown the resource collector computed (no waiting)
        from utils import agent_perf
        return {"success": True, "last": agent_perf.last_breakdown(), "throttled": agent_perf.BUDGET.state(),
                "budget_percent": agent_perf.BUDGET.percent if agent_perf.BUDGET.enabled else None}

    if command in ("ai_policy", "ai_policy_status"):
        from collectors.ai_policy import get_enforcer
        enf = get_enforcer()
        if enf is None:
            return {"success": False, "error": "AI policy enforcer is not running"}
        return enf.apply_policy(args) if command == "ai_policy" else enf.status()
    
    if command in ("ip_block", "ip_block_status"):
        # v8.8: endpoint IP blocklist (direction inbound/outbound/both) in the host firewall
        from collectors.ip_block import get_enforcer as get_ip_block
        enf = get_ip_block()
        if enf is None:
            return {"success": False, "error": "IP block enforcer is not running"}
        return enf.apply_list(args) if command == "ip_block" else enf.status()
    if command == "posture_scan":
        from collectors.posture import scan_now
        return scan_now()

    if command in ("apm_explain", "apm_live"):
        # APM: execution plan without executing / running statements right now
        try:
            from collectors.apm_explain import apm_explain, apm_live
            return apm_explain(args) if command == "apm_explain" else apm_live(args)
        except Exception as e:
            return {"success": False, "error": f"{command} failed: {e}"}

    if command ==  "list_services":
        det=[]
        det=(detect_engines()+detect_servers()+detect_appservers())
        return det
    
    inspector = get_handler("engines_handler")
    web_inspector=get_handler("web_inspector")
    App_inspector=get_handler("Appserver_inspector")

    category = args.get("category")

    if inspector is not None and category == "databases":
        service_name = args.get("service_name")

        if command == "start":
            ins = inspector
            return register_thread(service_name , ins , args)

        if command == "pause":
            return pause_thread(service_name)

        if command == "restart":
            return restart_thread(service_name)
        
        if command == "stop":
            return remove_thread(service_name)


    if web_inspector is not None and category == "web_servers":
        service_name = args.get("service_name")

        if command == "start":  
            w_ins = web_inspector
            return register_thread(service_name , w_ins , args)      

        if command == "pause":
            return pause_thread(service_name)

        if command == "restart":
            return restart_thread(service_name)
        
        if command == "stop":
            return remove_thread(service_name)
        
    
    if App_inspector is not None and category == "app_servers":
        service_name = args.get("service_name")

        if command == "start":  
            a_ins = App_inspector

            return register_thread(service_name , a_ins , args)

        if command == "pause":
            return pause_thread(service_name)

        if command == "restart":
            return restart_thread(service_name)
        
        if command == "stop":
            return remove_thread(service_name)
    return {"success": False, "error": f"unsupported command {command!r} (category {category!r})"}

if __name__ == "__main__":
    print(get_machine_info())