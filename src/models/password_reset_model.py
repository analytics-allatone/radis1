"""v9.21.1 - Self-service password reset.

A user who has forgotten their console password asks for a one-time numeric code, which
is emailed to the address on file; entering the code lets them set a new password.

SECURITY NOTES:
- Only the HASH of the code is stored (hashed the same way as a password), so a database
  leak never yields a usable code.
- A code is short-lived (RESET_TTL_MINUTES), single-use (used_at), and allows only a few
  wrong tries (RESET_MAX_ATTEMPTS) before it is dead - a 6-digit code cannot be brute-forced.
- The "forgot" endpoint answers the same way whether or not the address has an account, so it
  never reveals which emails are registered.

Additive table only; nothing existing changes. Created automatically on first start.
"""
from sqlalchemy import Column, DateTime, Integer, String, func

from db.base import Base

RESET_TTL_MINUTES = 15          # a code is valid for 15 minutes
RESET_MAX_ATTEMPTS = 5          # wrong tries before the code is burned
RESET_CODE_DIGITS = 6


class PasswordResets(Base):
    __tablename__ = "password_resets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String, index=True, nullable=False)          # normalised (trimmed + lower-cased)
    code_hash = Column(String, nullable=False)                  # hash of the numeric code, never the code itself
    expires_at = Column(DateTime(timezone=True), nullable=False)
    attempts = Column(Integer, nullable=False, default=0)       # wrong tries so far
    used_at = Column(DateTime(timezone=True), nullable=True)    # set once the password is actually reset
    ip = Column(String(64), nullable=True)                      # where the request came from (for audit)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
