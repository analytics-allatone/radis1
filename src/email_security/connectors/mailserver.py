"""Own mail server (Postfix / Zimbra / Sendmail / Exchange on-premises).

Visibility comes from two places that need no credentials:
  * mail logs forwarded over syslog (parsed by email_security.maillog), and
  * the Postfix policy-delegation server (email_security.policy_server).

Quarantine on Postfix/Zimbra is the hold queue: the policy server answers HOLD
and the message waits in `postsuper`'s hold queue. Release / delete run
`postsuper -H <qid>` / `postsuper -d <qid> hold`, over SSH when the connector has
SSH credentials (optional, asyncssh); otherwise the exact command is returned
for the admin to run and the action is recorded as "manual".
Exchange on-premises has no remote hold-queue API here: actions are "manual".
"""
from __future__ import annotations

import re
import shlex
from typing import Awaitable, Callable, Optional

from email_security.connectors.base import ConnectorError

POSTSUPER = {"postfix": "postsuper", "zimbra": "/opt/zimbra/common/sbin/postsuper", "sendmail": None, "exchange": None}
_QID_OK = re.compile(r"^[0-9A-Za-z]{6,20}$")

Runner = Callable[[str], Awaitable[tuple[int, str]]]


def command_for(action: str, flavor: str, queue_id: Optional[str]) -> Optional[str]:
    tool = POSTSUPER.get(flavor or "postfix")
    if not tool or not queue_id or not _QID_OK.match(queue_id):
        return None
    q = shlex.quote(queue_id)
    return {"quarantine": f"{tool} -h {q}", "release": f"{tool} -H {q}",
            "delete": f"{tool} -d {q} hold"}.get(action)


class MailServerConnector:
    kind = "mailserver"

    def __init__(self, config: dict, secrets: dict, state: dict, runner: Optional[Runner] = None):
        self.cfg = config or {}
        self.sec = secrets or {}
        self.state = state if state is not None else {}
        self.runner = runner

    @property
    def flavor(self) -> str:
        return (self.cfg.get("flavor") or "postfix").lower()

    def ssh_ready(self) -> bool:
        return bool(self.cfg.get("ssh_host") and self.cfg.get("ssh_user") and
                    (self.sec.get("ssh_password") or self.sec.get("ssh_key")))

    async def _ssh(self, cmd: str) -> tuple[int, str]:
        if self.runner:
            return await self.runner(cmd)
        try:
            import asyncssh
        except ImportError as e:
            raise ConnectorError("asyncssh is not installed on the server") from e
        if self.cfg.get("use_sudo"):
            cmd = "sudo -n " + cmd
        kw = {"username": self.cfg["ssh_user"], "port": int(self.cfg.get("ssh_port") or 22),
              "known_hosts": None, "connect_timeout": 15}
        if self.sec.get("ssh_key"):
            kw["client_keys"] = [asyncssh.import_private_key(self.sec["ssh_key"])]
        else:
            kw["password"] = self.sec.get("ssh_password")
        try:
            async with asyncssh.connect(self.cfg["ssh_host"], **kw) as conn:
                r = await conn.run(cmd, check=False, timeout=30)
                return int(r.exit_status or 0), ((r.stdout or "") + (r.stderr or ""))[:2000]
        except (OSError, asyncssh.Error) as e:
            raise ConnectorError(f"SSH to {self.cfg['ssh_host']} failed: {e}") from e

    async def test(self) -> dict:
        detail = []
        if self.ssh_ready():
            tool = POSTSUPER.get(self.flavor)
            code, out = await self._ssh("postconf -h mail_version" if self.flavor == "postfix" else
                                        f"{tool} 2>&1 | head -1" if tool else "hostname")
            if code != 0:
                raise ConnectorError(f"SSH OK but the check command failed: {out.strip()[:200]}")
            detail.append(f"SSH OK ({out.strip()[:60] or 'connected'})")
        else:
            detail.append("no SSH credentials — quarantine release/delete will show the command to run")
        return {"ok": True, "detail": "; ".join(detail)}

    async def apply(self, action: str, queue_id: Optional[str]) -> dict:
        """{"status": "applied"|"manual", "command", "output"}."""
        if action in ("deliver", "tag", "junk", None):
            return {"status": "n/a", "command": None}
        cmd = command_for(action, self.flavor, queue_id)
        if not cmd:
            how = ("Exchange on-premises: use the Exchange admin center / Get-Message | Resume-Message"
                   if self.flavor == "exchange" else "no queue id recorded for this message")
            return {"status": "manual", "command": None, "output": how}
        if not self.ssh_ready() and not self.runner:
            return {"status": "manual", "command": cmd, "output": "run on the mail server"}
        code, out = await self._ssh(cmd)
        if code != 0:
            raise ConnectorError(f"`{cmd}` failed ({code}): {out.strip()[:300]}")
        return {"status": "applied", "command": cmd, "output": out.strip()[:300]}
