from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from core.settings import settings

# Kept as module-level names because auth/two_factor.py imports them.
JWT_SECRET_KEY = settings.jwt_secret_key
ALGORITHM = settings.jwt_algorithm
ACCESS_TOKEN_EXPIRE_MINUTES = settings.access_token_expire_minutes
REFRESH_TOKEN_EXPIRE_MINUTES = settings.refresh_token_expire_minutes

bearer_scheme = HTTPBearer()

ROLE_SUPER_ADMIN = "super_admin"
ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_VIEWER = "view_only"
VALID_ROLES = (ROLE_SUPER_ADMIN, ROLE_ADMIN, ROLE_ANALYST, ROLE_VIEWER)


def _encode(data: dict, minutes: int, token_type: str) -> str:
    now = datetime.now(timezone.utc)
    to_encode = data.copy()
    to_encode.update({
        "type": token_type,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=minutes)).timestamp()),
    })
    return jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=ALGORITHM)


def create_access_token(data: dict) -> str:
    return _encode(data, ACCESS_TOKEN_EXPIRE_MINUTES, "access")


def create_refresh_token(data: dict) -> str:
    # Previously used the ACCESS expiry by mistake — refresh tokens now live
    # for REFRESH_TOKEN_EXPIRE_MINUTES (7 days by default).
    return _encode(data, REFRESH_TOKEN_EXPIRE_MINUTES, "refresh")


def decode_token(token: str, expected_type: str = "access") -> dict:
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired",
                            headers={"WWW-Authenticate": "Bearer"})
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token",
                            headers={"WWW-Authenticate": "Bearer"})
    if payload.get("role") is None:
        raise HTTPException(status_code=401, detail="Invalid token")
    # Tokens minted before the `type` claim existed are treated as access tokens.
    if payload.get("type", "access") != expected_type:
        raise HTTPException(status_code=401, detail=f"Expected a {expected_type} token")
    return payload


def verify_refresh_token(token: str) -> dict:
    return decode_token(token, expected_type="refresh")


def verify_token(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)) -> dict:
    return decode_token(credentials.credentials, expected_type="access")


def _require_roles(*roles: str):
    def dep(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)) -> dict:
        payload = decode_token(credentials.credentials, expected_type="access")
        if payload.get("role") not in roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail="Insufficient privileges")
        return payload
    return dep


verify_superadmin_token = _require_roles(ROLE_SUPER_ADMIN)
verify_admin_token = _require_roles(ROLE_SUPER_ADMIN, ROLE_ADMIN)
verify_analyst_token = _require_roles(ROLE_SUPER_ADMIN, ROLE_ADMIN, ROLE_ANALYST)
