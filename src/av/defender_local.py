"""Microsoft Defender Antivirus on the endpoints — through the RADIS-Agent (v9.1).

No vendor API: the connector sends the `av_defender_*` commands
(agent/collectors/av_defender.py) to the Windows agents over MQTT and reads
what the Defender PowerShell cmdlets answer. Hosts are the agents themselves,
so host matching is exact (host id = agent name).

What local Defender offers (documented cmdlets): detections and threats
(Get-MpThreatDetection / Get-MpThreat), scans (Start-MpScan), exclusions
(Add-/Remove-MpPreference), per-threat default actions and remediation
(Add-MpPreference -ThreatIDDefaultAction_*, Remove-MpThreat), status and
preferences (Get-MpComputerStatus / Get-MpPreference), signature updates.
What it does NOT offer: blocking a file hash / IP / domain / URL ("Indicators")
and isolating the device — those are Defender for Endpoint features (add an
MDE connector). RADIS's own software block already stops a hash locally.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from av.base import AvConnector, AvError, Detection, Host, PushResult, Unsupported, utc, trim

NEEDS_MDE = ("this is Microsoft Defender Antivirus on the endpoint; {what} needs Defender for Endpoint — add a "
             "\"Microsoft Defender for Endpoint\" connector (cloud API). A GuardLynx software block already "
             "stops a hash on every agent.")


class DefenderLocalConnector(AvConnector):
    vendor = "defender_local"
    label = "Microsoft Defender (endpoint agents)"
    caps = frozenset({"detections", "scan", "quarantine", "exclusions", "policies", "hosts"})
    timeout = 45.0

    async def _agents(self) -> list[dict]:
        """Windows agents this connector covers (config.agents: [] = every Windows agent)."""
        from db.db import get_async_session
        from response.endpoint_block import agent_index
        async with get_async_session() as db:
            agents = await agent_index(db)
        want = {str(a).strip() for a in (self.config.get("agents") or []) if str(a).strip()}
        out = []
        for a in agents:
            if "win" not in (a.get("os") or "").lower():
                continue
            if want and a["agent_name"] not in want:
                continue
            out.append(a)
        return out

    async def _request(self, agent_name: str, command: str, args: Optional[dict] = None) -> dict:
        from utils.mqtt_utils import mqtt_request
        try:
            res = await mqtt_request(agent_name, command, args or {}, timeout=self.timeout)
        except Exception as e:  # noqa: BLE001 — HTTPException 503 from mqtt_request or broker errors
            raise AvError(f"{agent_name}: MQTT broker error ({getattr(e, 'detail', e)})", 503)
        if res is None:
            raise AvError(f"{agent_name}: no answer from the agent (offline, or older than v9.1)", 504)
        r = res.get("result") if isinstance(res, dict) else None
        if not isinstance(r, dict):
            raise AvError(f"{agent_name}: unexpected answer", 502)
        if "unsupported command" in str(r.get("error") or ""):
            raise AvError(f"{agent_name}: the agent is older than v9.1 — rebuild and redeploy it", 426)
        if not r.get("success"):
            raise AvError(f"{agent_name}: {r.get('error') or 'command failed'}", 400)
        return r

    def _host(self, a: dict) -> Host:
        return Host(id=a["agent_name"], hostname=a.get("host_name") or a["agent_name"], mac=a.get("mac_address"),
                    os=a.get("os"), isolated=None, raw={"online": a.get("online"), "version": a.get("version")})

    async def test(self) -> str:
        agents = await self._agents()
        if not agents:
            raise AvError("no Windows agent is enrolled (or none matches the agent list in the options) — Defender "
                          "is read through the RADIS-Agent on Windows machines", 400)
        online = [a for a in agents if a.get("online")]
        if not online:
            return f"{len(agents)} Windows agent(s) covered, none online right now — Defender is read when they connect"
        r = await self._request(online[0]["agent_name"], "av_defender_status")
        st = r.get("status") or {}
        return (f"{len(agents)} Windows agent(s) covered; {online[0]['agent_name']}: Defender {st.get('product_version') or '?'}, "
                f"real-time protection {'on' if st.get('realtime_protection') else 'OFF'}, signatures {st.get('signature_version') or '?'}")

    async def hosts(self) -> list[Host]:
        return [self._host(a) for a in await self._agents()]

    async def find_host(self, hostname=None, mac=None, host_id=None) -> Optional[Host]:
        for a in await self._agents():
            if host_id and a["agent_name"] == host_id:
                return self._host(a)
            if hostname and (a.get("host_name") or "").split(".")[0].lower() == hostname.split(".")[0].lower():
                return self._host(a)
        return None

    async def detections(self, since: Optional[datetime]) -> list[Detection]:
        out, errors = [], []
        for a in await self._agents():
            if not a.get("online"):
                continue
            try:
                r = await self._request(a["agent_name"], "av_defender_threats",
                                        {"since": since.astimezone(timezone.utc).isoformat() if since else None})
            except AvError as e:
                errors.append(str(e))
                continue
            for d in r.get("detections") or []:
                out.append(Detection(
                    vendor_id=f"{a['agent_name']}:{d.get('id')}", ts=utc(d.get("ts")) or datetime.now(timezone.utc),
                    host=a.get("host_name") or a["agent_name"], host_id=a["agent_name"], user=d.get("user"),
                    file=d.get("file") or d.get("process"), threat=d.get("threat"), severity=int(d.get("severity") or 3),
                    action=d.get("action"), status=d.get("status"), raw=trim(d)))
        if errors and not out:
            raise AvError("; ".join(errors)[:500], 504)
        return out

    async def scan(self, host, path=None) -> PushResult:
        typ = "custom" if path else (self.config.get("scan_type") or "quick")
        r = await self._request(host.id, "av_defender_scan", {"type": typ, "path": path})
        return PushResult(True, None, r.get("note") or f"{r.get('started')} started")

    async def quarantine_status(self, host=None) -> list[dict]:
        agents = [a for a in await self._agents() if a.get("online") and (host is None or a["agent_name"] == host.id)]
        out = []
        for a in agents:
            try:
                r = await self._request(a["agent_name"], "av_defender_threats")
            except AvError as e:
                out.append({"agent_name": a["agent_name"], "error": str(e)})
                continue
            for d in r.get("quarantined") or []:
                out.append({"agent_name": a["agent_name"], **d})
        return out

    async def exclusions_add(self, host, path) -> PushResult:
        if host is None:
            raise AvError("choose the agent to add the exclusion on", 400)
        kind = "extension" if path.startswith(".") and "\\" not in path else "process" if path.lower().endswith(".exe") and "\\" not in path else "path"
        r = await self._request(host.id, "av_defender_exclusion", {"action": "add", "kind": kind, "value": path})
        return PushResult(True, None, r.get("applied"))

    async def exclusions_remove(self, host, path) -> PushResult:
        if host is None:
            raise AvError("choose the agent to remove the exclusion from", 400)
        kind = "extension" if path.startswith(".") and "\\" not in path else "process" if path.lower().endswith(".exe") and "\\" not in path else "path"
        r = await self._request(host.id, "av_defender_exclusion", {"action": "remove", "kind": kind, "value": path})
        return PushResult(True, None, r.get("applied"))

    async def policies(self) -> list[dict]:
        out = []
        for a in await self._agents():
            if not a.get("online"):
                out.append({"agent_name": a["agent_name"], "online": False})
                continue
            try:
                r = await self._request(a["agent_name"], "av_defender_status")
                out.append({"agent_name": a["agent_name"], "online": True, **(r.get("status") or {})})
            except AvError as e:
                out.append({"agent_name": a["agent_name"], "online": True, "error": str(e)})
        return out

    async def threat_action(self, host: Host, threat_id: str, action: str, remediate: bool = False) -> PushResult:
        r = await self._request(host.id, "av_defender_threat_action", {"threat_id": threat_id, "action": action, "remediate": remediate})
        return PushResult(True, None, "; ".join(r.get("applied") or []))

    # the explicit "needs MDE" answers
    async def block_hash(self, sha256, note):
        raise Unsupported(NEEDS_MDE.format(what="blocking a file hash (custom indicator)"))

    async def block_ip(self, ip, note):
        raise Unsupported(NEEDS_MDE.format(what="blocking an IP indicator"))

    async def block_domain(self, domain, note):
        raise Unsupported(NEEDS_MDE.format(what="blocking a domain indicator"))

    async def block_url(self, url, note):
        raise Unsupported(NEEDS_MDE.format(what="blocking a URL indicator"))

    async def isolate_host(self, host, note):
        raise Unsupported(NEEDS_MDE.format(what="isolating the device"))

    async def unisolate_host(self, host, note):
        raise Unsupported(NEEDS_MDE.format(what="releasing the device from isolation"))
