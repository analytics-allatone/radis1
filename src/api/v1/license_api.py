"""v9.32.0 — license status and activation.

- GET  /api/v1/license           status for the console banner + activation screen (no auth: the login page
                                  must be able to show "expired" / "activate", and it reveals nothing secret).
- GET  /api/v1/license/machine   this host's fingerprint, so the operator can send it to the vendor (admin).
- POST /api/v1/license/activate  upload a signed license document to activate / renew (admin).
"""
from fastapi import APIRouter, Depends, HTTPException, Request

from auth.jwt_auth import verify_admin_token
from core import licensing

license_router = APIRouter(prefix="/license", tags=["License"])


@license_router.get("")
async def license_status():
    """Current license state: status (active | trial | grace | expired | unlicensed | machine_mismatch |
    invalid), whether the product is allowed to run normally, a human-readable reason for the banner,
    the customer, expiry and days left. Safe for the login screen — the bound machine id is truncated."""
    return licensing.current().public()


@license_router.get("/machine")
async def license_machine(user: dict = Depends(verify_admin_token)):
    """This host's full fingerprint — give it to the vendor so they can issue a license bound to this machine."""
    return {"machine": licensing.machine_fingerprint()}


@license_router.post("/activate")
async def license_activate(request: Request, user: dict = Depends(verify_admin_token)):
    """Install a signed license (the JSON document the vendor issued). Body may be the raw license JSON or
    {"license": <json-or-string>}. Returns the new status. 422 if it is unreadable, unsigned, or signed with
    the wrong key."""
    raw = (await request.body()).decode("utf-8", "replace").strip()
    if raw.startswith("{"):
        try:
            import json
            obj = json.loads(raw)
            if isinstance(obj, dict) and "license" in obj and "sig" not in obj:
                lic = obj["license"]
                raw = lic if isinstance(lic, str) else json.dumps(lic)
        except ValueError:
            pass
    try:
        state = licensing.install_license(raw)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    return {"ok": True, "status": state.status, "reason": state.reason,
            "expires": state.expires, "days_left": state.days_left}
