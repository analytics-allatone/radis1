"""Console sign-in settings (v9.6.3): the CAPTCHA on the RADIS login page.

    auth_settings   one row (id = 1): when the login asks for a CAPTCHA and which one
"""
from sqlalchemy import Column, Integer, String, Text, DateTime

from db.base import Base


class AuthSettings(Base):
    __tablename__ = "auth_settings"

    id = Column(Integer, primary_key=True)                         # always 1
    captcha_mode = Column(String(16), nullable=False, default="off")      # off | always | after_failures
    captcha_after = Column(Integer, nullable=False, default=3)             # failed sign-ins from one address before it is asked
    captcha_provider = Column(String(16), nullable=False, default="builtin")   # builtin | turnstile | hcaptcha | recaptcha
    captcha_site_key = Column(String(200), nullable=True)
    captcha_secret_enc = Column(Text, nullable=True)                       # Fernet (CRED_ENC_KEY); never returned
    updated_by = Column(String(255), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=True)
