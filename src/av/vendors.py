"""Vendor catalogue (v9.1): what each connector needs, what it can do, what it cannot.

`fields` are the credential fields (encrypted, never returned); `options` the
non-secret config the console shows. `unsupported` lists the things the
customer may expect that the vendor's documented API does not offer, with the
reason — this is shown on the card so nothing is guessed silently.
"""
from __future__ import annotations

from typing import Optional

import httpx

from av.base import AvConnector, CAPS, CAP_LABEL
from av.crowdstrike import CrowdStrikeConnector, REGIONS as CS_REGIONS
from av.defender_local import DefenderLocalConnector
from av.eset import EsetConnector, REGIONS as ESET_REGIONS
from av.kaspersky import KasperskyConnector
from av.mde import MdeConnector
from av.sentinelone import SentinelOneConnector, OS_TYPES as S1_OS_TYPES
from av.sophos import SophosConnector
from av.trendmicro import TrendMicroConnector, REGIONS as TM_REGIONS

CLASSES: dict[str, type[AvConnector]] = {
    "defender_local": DefenderLocalConnector, "mde": MdeConnector, "crowdstrike": CrowdStrikeConnector,
    "sentinelone": SentinelOneConnector, "trendmicro": TrendMicroConnector, "sophos": SophosConnector, "kaspersky": KasperskyConnector, "eset": EsetConnector,
}

VENDORS: dict[str, dict] = {
    "defender_local": {
        "label": "Microsoft Defender (endpoint agents)", "family": "Microsoft",
        "summary": "Defender Antivirus on the Windows machines, read and driven through the RADIS-Agent (PowerShell cmdlets). No account needed.",
        "fields": [],
        "options": [{"key": "agents", "label": "Agents (empty = every Windows agent)", "type": "agents"},
                    {"key": "scan_type", "label": "Scan type for 'Scan'", "type": "select", "choices": ["quick", "full"], "default": "quick"}],
        "docs": "https://learn.microsoft.com/powershell/module/defender/",
        "unsupported": {"block_hash": "custom indicators (block a hash / IP / domain / URL) and device isolation are Defender for Endpoint features — add an MDE connector; a GuardLynx software block already stops a hash on every agent"},
        "needs": "RADIS-Agent v9.1 on Windows (rebuild and redeploy the agent)",
    },
    "mde": {
        "label": "Microsoft Defender for Endpoint", "family": "Microsoft",
        "summary": "Cloud API: indicators (block hash / IP / domain / URL), alerts, device isolation and AV scans.",
        "fields": [{"key": "tenant_id", "label": "Entra tenant ID", "secret": False},
                   {"key": "client_id", "label": "Application (client) ID", "secret": False},
                   {"key": "client_secret", "label": "Client secret", "secret": True}],
        "options": [{"key": "base_url", "label": "API base URL", "type": "text", "default": "https://api.security.microsoft.com"},
                    {"key": "isolation_type", "label": "Isolation type", "type": "select", "choices": ["Full", "Selective"], "default": "Full"},
                    {"key": "scan_type", "label": "Scan type", "type": "select", "choices": ["Quick", "Full"], "default": "Quick"}],
        "docs": "https://learn.microsoft.com/defender-endpoint/api/apis-intro",
        "unsupported": {"block_ip": "CIDR ranges are not accepted by the Indicators API (single addresses only)",
                        "exclusions": "exclusions are Intune / GPO policy, not an MDE API call",
                        "quarantine": "the quarantine is read on the device (use the endpoint-agents connector)"},
        "needs": "an Entra app registration with application permissions Ti.ReadWrite.All, Alert.Read.All, Machine.Read.All, Machine.Isolate, Machine.Scan (admin consent)",
    },
    "crowdstrike": {
        "label": "CrowdStrike Falcon", "family": "CrowdStrike",
        "summary": "Falcon API: custom IOCs (prevent sha256, detect IP / domain), alerts, host containment, host inventory.",
        "fields": [{"key": "client_id", "label": "API client ID", "secret": False},
                   {"key": "client_secret", "label": "API client secret", "secret": True}],
        "options": [{"key": "region", "label": "Cloud region", "type": "select", "choices": list(CS_REGIONS), "default": "us-1"},
                    {"key": "base_url", "label": "API base URL (overrides region)", "type": "text", "default": ""}],
        "docs": "https://falcon.crowdstrike.com/documentation/page/a2a7fc0e/crowdstrike-oauth2-based-apis",
        "unsupported": {"block_url": "Falcon custom IOCs are sha256 / md5 / domain / IPv4 / IPv6 — no URL type",
                        "block_ip": "IP and domain IOCs can only DETECT (Falcon prevents file hashes only); CIDR ranges are not accepted",
                        "scan": "Falcon has no on-demand AV scan API", "exclusions": "exclusions are Falcon policy, not an API indicator"},
        "needs": "an API client with scopes IOC Manager (write), Alerts (read), Hosts (read + write)",
    },
    "sentinelone": {
        "label": "SentinelOne Singularity", "family": "SentinelOne",
        "summary": "Management API v2.1: threats, agent inventory, the hash blocklist, network isolation (disconnect / reconnect) and full disk scans.",
        "fields": [{"key": "api_token", "label": "API token", "secret": True}],
        "options": [{"key": "base_url", "label": "Console URL (https://your-console.sentinelone.net)", "type": "text", "default": ""},
                    {"key": "site_ids", "label": "Site IDs, comma separated (empty = the whole account)", "type": "text", "default": ""},
                    {"key": "os_types", "label": "Blocklist a hash for these systems", "type": "text", "default": ",".join(S1_OS_TYPES)},
                    {"key": "verify_tls", "label": "Verify the console TLS certificate", "type": "bool", "default": True}],
        "docs": "https://github.com/demisto/content/tree/master/Packs/SentinelOne/Integrations/SentinelOne-V2",
        "unsupported": {"block_ip": "the SentinelOne blocklist holds file hashes only; blocking an IP address is Firewall Control policy in the SentinelOne console",
                        "block_domain": "the SentinelOne blocklist holds file hashes only; blocking a domain is Network / Firewall Control policy in the SentinelOne console",
                        "block_url": "the SentinelOne blocklist holds file hashes only; blocking a URL is not an API call",
                        "sha256": "a blocked hash is sent as SHA-256; SentinelOne enforces SHA-256 blocklist entries only on management and agent versions that support them (older ones need SHA-1)",
                        "scan": "a scan is always a full disk scan (no single path)",
                        "exclusions": "exclusions are managed in the SentinelOne console"},
        "needs": "an API token of a service user (Settings > Users > Service Users) whose role may view threats and endpoints, manage the blocklist, and disconnect / reconnect and scan endpoints; with Site IDs set, the role must cover those sites. SentinelOne's own API reference is inside your console (Help > API Doc)",
    },
    "trendmicro": {
        "label": "Trend Vision One", "family": "Trend Micro",
        "summary": "Vision One v3 API: Suspicious Object List (block hash / IP / domain / URL), Workbench alerts, endpoint isolation.",
        "fields": [{"key": "api_key", "label": "API key (Bearer)", "secret": True}],
        "options": [{"key": "region", "label": "Region", "type": "select", "choices": list(TM_REGIONS), "default": "us"},
                    {"key": "base_url", "label": "API base URL (overrides region)", "type": "text", "default": ""},
                    {"key": "days_to_expiration", "label": "Block expiry (days, -1 never)", "type": "number", "default": -1}],
        "docs": "https://automation.trendmicro.com/xdr/api-v3/",
        "unsupported": {"scan": "on-demand scans are not in the v3 Response API set RADIS verified",
                        "block_ip": "single addresses only (no CIDR)", "exclusions": "exception lists are managed in the console"},
        "needs": "an API key with roles Response Management, Suspicious Object Management, Workbench view, Endpoint inventory",
    },
    "sophos": {
        "label": "Sophos Central", "family": "Sophos",
        "summary": "Sophos Central API: blocked items (sha256), SIEM events, endpoint isolation (XDR/MTR licence), scans.",
        "fields": [{"key": "client_id", "label": "Client ID", "secret": False},
                   {"key": "client_secret", "label": "Client secret", "secret": True},
                   {"key": "tenant_id", "label": "Tenant ID (only for partner credentials)", "secret": False, "optional": True}],
        "options": [{"key": "data_region", "label": "Data region URL (blank = from whoami)", "type": "text", "default": ""}],
        "docs": "https://developer.sophos.com/docs/endpoint-v1/1/overview",
        "unsupported": {"block_ip": "the Endpoint API has no IP / domain / URL block list (web control is policy)",
                        "exclusions": "scanning exclusions are a global-settings policy — not pushed per block"},
        "needs": "a tenant API credential (service principal) with Endpoint and SIEM access; isolation needs Intercept X Advanced with XDR/MTR",
    },
    "kaspersky": {
        "label": "Kaspersky Security Center", "family": "Kaspersky",
        "summary": "KSC Open API over HTTPS (port 13299): managed hosts, virus/threat events, run an existing scan task.",
        "fields": [{"key": "username", "label": "KSC user", "secret": False},
                   {"key": "password", "label": "Password", "secret": True}],
        "options": [{"key": "base_url", "label": "KSC URL (https://ksc.example.com:13299)", "type": "text", "default": ""},
                    {"key": "internal_account", "label": "Internal KSC account (not Windows/AD)", "type": "bool", "default": True},
                    {"key": "scan_task_id", "label": "Virus-scan task id to run for 'Scan'", "type": "text", "default": ""},
                    {"key": "verify_tls", "label": "Verify the KSC TLS certificate", "type": "bool", "default": True}],
        "docs": "https://support.kaspersky.com/help/KSC/15/KSCAPI/",
        "unsupported": {"block_hash": "the public Open API has no call to put a hash / IP / domain on a block list (Application Control and web control are policy sections); isolation is a KES EDR policy — do these in the KSC console"},
        "needs": "an internal KSC user with rights to read hosts and events and run tasks",
    },
    "eset": {
        "label": "ESET PROTECT", "family": "ESET",
        "summary": "ESET Connect API (PROTECT cloud / on-prem 11+ with Connect): detections and devices.",
        "fields": [{"key": "username", "label": "API user (e-mail)", "secret": False},
                   {"key": "password", "label": "Password", "secret": True}],
        "options": [{"key": "region", "label": "Region (from the Web Console URL)", "type": "select", "choices": list(ESET_REGIONS), "default": "eu"}],
        "docs": "https://help.eset.com/eset_connect/en-US/index.html",
        "unsupported": {"block_hash": "ESET PROTECT's Connect API documents no hash / IP / domain block list, no isolation and no on-demand scan (network isolation and blocked hashes are ESET Inspect features) — do these in the ESET console",
                        "detections": "ESET reports SHA-1 hashes, so its detections never carry a sha256"},
        "needs": "an ESET Business Account API user (integration role) in the same region as the Web Console",
    },
}


def catalogue() -> list[dict]:
    out = []
    for key, v in VENDORS.items():
        cls = CLASSES[key]
        out.append({"vendor": key, **v, "caps": sorted(cls.caps, key=CAPS.index),
                    "cap_labels": {c: CAP_LABEL[c] for c in cls.caps}})
    return out


def connector(vendor: str, creds: dict, config: dict, client: Optional[httpx.AsyncClient] = None) -> AvConnector:
    cls = CLASSES.get(vendor)
    if cls is None:
        raise ValueError(f"unknown antivirus vendor '{vendor}' (one of {', '.join(CLASSES)})")
    return cls(creds, config, client)
