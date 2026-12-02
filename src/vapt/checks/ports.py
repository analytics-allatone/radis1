"""Common TCP ports on the target host — connect-only (open/closed), no banner grabbing,
no service probing. Runs only when the scan was started with the port option."""
from __future__ import annotations

import asyncio

from ..context import Ctx
from ..findings import Finding

PORTS = {
    21: ("FTP", "medium"), 22: ("SSH", "info"), 23: ("Telnet", "medium"), 25: ("SMTP", "info"),
    110: ("POP3", "info"), 143: ("IMAP", "info"), 445: ("SMB", "medium"), 1433: ("Microsoft SQL Server", "medium"),
    1521: ("Oracle DB listener", "medium"), 2375: ("Docker API (unencrypted)", "medium"),
    3306: ("MySQL / MariaDB", "medium"), 3389: ("Remote Desktop (RDP)", "medium"),
    5432: ("PostgreSQL", "medium"), 5900: ("VNC", "medium"), 6379: ("Redis", "medium"),
    8080: ("HTTP alternate", "info"), 8443: ("HTTPS alternate", "info"), 9200: ("Elasticsearch", "medium"),
    11211: ("Memcached", "medium"), 27017: ("MongoDB", "medium"),
}
REFS = ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
        "02-Configuration_and_Deployment_Management_Testing/01-Test_Network_Infrastructure_Configuration"]


async def is_open(host: str, port: int, timeout: float) -> bool:
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        w.close()
        try:
            await w.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        return True
    except (OSError, asyncio.TimeoutError, TimeoutError):
        return False


async def run(ctx: Ctx):
    if not ctx.options.get("port_scan"):
        ctx.summary["ports"] = {"tested": False}
        return
    sem = asyncio.Semaphore(4)
    web_port = ctx.port

    async def one(p):
        async with sem:
            await ctx.client.pace()
            return p, await is_open(ctx.host, p, min(3.0, ctx.timeout))

    res = await asyncio.gather(*(one(p) for p in PORTS if p != web_port))
    open_ports = sorted(p for p, ok in res if ok)
    for p, ok in sorted(res):
        ctx.probe(f"TCP connect to {ctx.host}:{p} ({PORTS[p][0]})", "connection accepted (open)" if ok else
                  "refused / no answer (closed or filtered)", note="connect only; no data sent", url=f"{ctx.host}:{p}")
    ctx.summary["ports"] = {"tested": True, "list": sorted(PORTS), "open": open_ports}
    for p in open_ports:
        name, sev = PORTS[p]
        ctx.add(Finding("ports.open", f"TCP port {p} ({name}) is reachable", sev, "A05", f"{ctx.host}:{p}",
                        impact=(f"{name} is reachable from where RADIS runs. Database, remote-desktop, file-share "
                                "and cache services exposed beyond the application tier are prime targets for "
                                "password guessing and known exploits." if sev == "medium" else
                                f"{name} is reachable; make sure it is intended and hardened."),
                        remediation=f"Restrict port {p} with the host firewall / security group to the hosts that "
                                    "need it, or bind the service to localhost / an internal interface.",
                        evidence={"request": f"TCP connect to {ctx.host}:{p}", "response": "connection accepted",
                                  "note": "connect-only; no data sent"},
                        references=REFS, discriminator=f"port:{p}"))
