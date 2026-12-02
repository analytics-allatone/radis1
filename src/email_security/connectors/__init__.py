"""Connector registry.

    build(kind, config, secrets, state, transport=None) -> connector

`transport` lets tests (and nothing else) swap in httpx.MockTransport.
"""
from __future__ import annotations

from typing import Optional

import httpx

from email_security.connectors.base import ConnectorError
from email_security.connectors.gmail import GmailConnector
from email_security.connectors.m365 import M365Connector
from email_security.connectors.mailserver import MailServerConnector

KINDS = ("m365", "gmail", "mailserver")

# config keys each kind accepts (anything else is dropped) and which secrets it needs
CONFIG_KEYS = {
    "m365": ("tenant_id", "client_id", "mailboxes", "all_users", "max_mailboxes", "initial_lookback_hours",
             "quarantine_folder", "apply_actions"),
    "gmail": ("admin_email", "customer", "domain", "mailboxes", "all_users", "max_mailboxes",
              "initial_lookback_hours", "quarantine_label", "apply_actions", "client_email"),
    "mailserver": ("flavor", "server_ips", "hostname", "ssh_host", "ssh_user", "ssh_port", "use_sudo",
                   "policy_enabled"),
}
SECRET_KEYS = {"m365": ("client_secret",), "gmail": ("service_account",),
               "mailserver": ("ssh_password", "ssh_key")}


def http_client(transport: Optional[httpx.AsyncBaseTransport] = None) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=httpx.Timeout(30.0, connect=10.0), transport=transport,
                             headers={"User-Agent": "GuardLynx-EmailSecurity/1.0"})


def build(kind: str, config: dict, secrets: dict, state: dict, client: Optional[httpx.AsyncClient] = None,
          runner=None):
    if kind == "m365":
        return M365Connector(config, secrets, state, client)
    if kind == "gmail":
        return GmailConnector(config, secrets, state, client)
    if kind == "mailserver":
        return MailServerConnector(config, secrets, state, runner=runner)
    raise ConnectorError(f"unknown connector kind {kind}")


__all__ = ["build", "http_client", "ConnectorError", "KINDS", "CONFIG_KEYS", "SECRET_KEYS"]
