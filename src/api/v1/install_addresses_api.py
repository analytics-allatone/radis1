"""
api/v1/install_addresses_api.py — Installation page: server address picker and manual commands (v9.3).

    GET    /agents/install/addresses               candidates + checks (admin)
    POST   /agents/install/addresses               save an address {value, label?, is_default?} (admin, audited)
    POST   /agents/install/addresses/{id}/default  make a saved address the default (admin, audited)
    DELETE /agents/install/addresses/{id}          remove a saved address (admin, audited)
    GET    /agents/install/manual-commands         uninstall / manual upgrade commands for the chosen address (admin)

The install command itself stays GET /agent-installation-command (agent_management_api.py), which now
takes `server` (the address picked here).
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from agent_install import addresses as ADDR
from agent_install import commands as CMD
from auth.jwt_auth import verify_admin_token
from core.settings import settings
from db.db import get_async_db
from models.install_address_model import InstallAddresses
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

install_addresses_router = APIRouter(prefix="/agents/install")


def _browser_host(request: Request) -> Optional[str]:
    return request.headers.get("x-forwarded-host") or request.headers.get("host")


class AddressIn(BaseModel):
    value: str = Field(min_length=1, max_length=300, description="host name or IP address (a URL is reduced to its host)")
    label: Optional[str] = Field(None, max_length=120)
    is_default: bool = False


async def _saved(db: AsyncSession):
    return (await db.execute(select(InstallAddresses).order_by(InstallAddresses.id))).scalars().all()


@install_addresses_router.get("/addresses")
async def list_addresses(request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_admin_token)):
    """Candidate server addresses for agent installs (admin only): PUBLIC_BASE_URL's host, MQTT_PUBLIC_HOST,
    the host the browser used, this server's non-loopback interface addresses (flagged `container` inside
    docker — agents cannot reach those), the names on the MQTT TLS certificate (read from the broker's TLS
    listener, else MQTT_TLS_CERT_FILE / src/infra/certs/server.crt) and the saved addresses. Each item:
    value, kind (domain|ip), sources [{source, label, detail}], label, saved_id, is_default, loopback,
    private, container, on_cert (true/false; null when no certificate is known), resolves (server-side DNS;
    null for IPs), resolved_to, dns_error, warnings and usable. Also returns `recommended` (the saved
    default, else the best usable candidate), `certificate` {found, source, error, names, not_after},
    `mqtt` {host, port, tls} (what enrollment advertises when no address is chosen) and `in_docker`."""
    data = await ADDR.build(settings, browser_host=_browser_host(request), saved=await _saved(db))
    return standard_success_response(data=data, message="Server address candidates")


@install_addresses_router.post("/addresses", status_code=201)
async def add_address(body: AddressIn, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_admin_token)):
    """Saves a server address for agent installs (admin only, audited). `value` is reduced to its host
    (scheme, port and path dropped) and must be a valid host name or IP address (422 otherwise); an
    address already saved is updated (label / default) instead of duplicated. `is_default` makes it the
    one preselected on the Installation page and clears the flag on every other saved address.
    Returns the saved row {id, value, label, is_default}."""
    host = ADDR.split_host(body.value)
    if not host:
        raise HTTPException(422, "Enter a host name (siem.example.com) or an IP address (203.0.113.10)")
    row = (await db.execute(select(InstallAddresses).where(InstallAddresses.value == host))).scalars().first()
    created = row is None
    if created:
        row = InstallAddresses(value=host, created_by=user.get("email"))
        db.add(row)
    row.label = (body.label or "").strip() or row.label
    if body.is_default:
        await db.execute(update(InstallAddresses).values(is_default=False))
        row.is_default = True
    await db.flush()
    await audit(db, request, action="agent.install_address.save", actor=user, target_type="install_address",
                target_id=host, detail={"label": row.label, "is_default": bool(row.is_default), "created": created},
                commit=False)
    await db.commit()
    return standard_success_response(data={"id": row.id, "value": row.value, "label": row.label,
                                           "is_default": bool(row.is_default)},
                                     message="Address saved" if created else "Address updated")


@install_addresses_router.post("/addresses/{address_id}/default")
async def set_default_address(address_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                              user: dict = Depends(verify_admin_token)):
    """Makes a saved address the default preselected on the Installation page (admin only, audited); every
    other saved address loses the flag. 404 for an unknown id."""
    row = await db.get(InstallAddresses, address_id)
    if row is None:
        raise HTTPException(404, "Saved address not found")
    await db.execute(update(InstallAddresses).values(is_default=False))
    row.is_default = True
    await audit(db, request, action="agent.install_address.default", actor=user, target_type="install_address",
                target_id=row.value, commit=False)
    await db.commit()
    return standard_success_response(data={"id": row.id, "value": row.value, "is_default": True},
                                     message=f"{row.value} is now the default address")


@install_addresses_router.delete("/addresses/{address_id}")
async def delete_address(address_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_admin_token)):
    """Removes a saved address (admin only, audited). Agents already installed with it keep using it — their
    .env is not touched. 404 for an unknown id."""
    row = await db.get(InstallAddresses, address_id)
    if row is None:
        raise HTTPException(404, "Saved address not found")
    value = row.value
    await db.delete(row)
    await audit(db, request, action="agent.install_address.delete", actor=user, target_type="install_address",
                target_id=value, commit=False)
    await db.commit()
    return standard_success_response(data={"id": address_id, "value": value}, message="Address removed")


@install_addresses_router.get("/manual-commands")
async def manual_commands(request: Request, server: Optional[str] = Query(None, description="address picked on the page"),
                          user: dict = Depends(verify_admin_token)):
    """Shell-labelled manual commands for the chosen server address (admin only): `uninstall` (the UNINSTALL.md
    one-liners — they read the server from the machine's own .env and fall back to this address) and
    `upgrade` (replace the agent binary with the release marked current and restart the service, for agents
    older than 9.1.1 that cannot upgrade with one click). Each card: id, os (windows|linux), shell
    (powershell|cmd|bash), label (where to run it, e.g. "Windows - PowerShell (Run as Administrator)"),
    command (ASCII-only) and what (what it does). 422 when `server` is not a host name or IP address."""
    try:
        base = CMD.base_url_for(server, public_base_url=settings.public_base_url, browser_origin=CMD.origin_of(request))
    except ValueError as e:
        raise HTTPException(422, str(e)) from None
    return standard_success_response(data={
        "server_url": base,
        "uninstall": CMD.uninstall_cards(base),
        "upgrade": CMD.upgrade_cards(base),
        "mac_note": CMD.MAC_NOTE,
        "warnings": CMD.url_warnings(base, ADDR.split_host(server) if server else None),
    }, message="Manual commands")
