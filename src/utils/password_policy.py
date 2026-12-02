"""utils/password_policy.py — one place for the password rules."""
from __future__ import annotations

import re

from fastapi import HTTPException

from core.settings import settings

_COMMON = {
    "password", "password1", "passw0rd", "123456789", "1234567890", "qwertyuiop",
    "admin123", "welcome1", "letmein123", "iloveyou1", "sentinel123",
}


def validate_password(password: str, *, email: str | None = None) -> None:
    """Raises HTTP 422 with a human-readable reason."""
    problems = []
    if not password or len(password) < settings.password_min_length:
        problems.append(f"at least {settings.password_min_length} characters")
    if len(password or "") > 128:
        problems.append("at most 128 characters")
    if not re.search(r"[A-Za-z]", password or ""):
        problems.append("at least one letter")
    if not re.search(r"\d", password or ""):
        problems.append("at least one digit")
    if (password or "").lower() in _COMMON:
        problems.append("not a commonly used password")
    if email:
        local = email.split("@")[0].lower()
        if len(local) >= 4 and local in (password or "").lower():
            problems.append("must not contain your email name")
    if problems:
        raise HTTPException(status_code=422,
                            detail="Password must have: " + "; ".join(problems))
