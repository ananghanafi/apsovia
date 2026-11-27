"""Encryption at rest for small secrets (MFA seeds), using Fernet (AES-128-CBC + HMAC-SHA256).

The key comes from MFA_ENCRYPTION_KEY in .env, never from the database, so a
database backup alone cannot be used to generate MFA codes. Several keys can be
given comma-separated: the first encrypts, all of them decrypt (key rotation).

LOSING THE KEY makes stored MFA secrets unreadable: users then need an MFA reset.
Keep a copy of the key in a password manager, separate from the database backups.
"""
import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.db import models

PREFIX = "fernet:"


def _fernet():
    raw = getattr(settings, "MFA_ENCRYPTION_KEY", "") or ""
    keys = [k.strip() for k in raw.split(",") if k.strip()]
    if not keys:
        # Production fails closed. The test runner always forces DEBUG=False, so TESTING is allowed too.
        if not (settings.DEBUG or getattr(settings, "TESTING", False)):
            raise ImproperlyConfigured("MFA_ENCRYPTION_KEY is not set")
        # Development/test fallback only: derived from SECRET_KEY (also kept outside the database).
        keys = [base64.urlsafe_b64encode(hashlib.sha256(("mfa:" + settings.SECRET_KEY).encode()).digest()).decode()]
    return MultiFernet([Fernet(k.encode()) for k in keys])


def encrypt(text):
    if not text or text.startswith(PREFIX):
        return text
    return PREFIX + _fernet().encrypt(text.encode()).decode()


def decrypt(text):
    if not text or not text.startswith(PREFIX):
        return text  # empty, or a legacy plaintext value (encrypted on next save)
    try:
        return _fernet().decrypt(text[len(PREFIX):].encode()).decode()
    except InvalidToken as e:
        raise ImproperlyConfigured("Cannot decrypt an MFA secret: MFA_ENCRYPTION_KEY does not match") from e


def new_key():
    return Fernet.generate_key().decode()


class EncryptedCharField(models.CharField):
    """CharField stored encrypted; Python code always sees the plain value."""

    def from_db_value(self, value, expression, connection):
        return decrypt(value)

    def to_python(self, value):
        return decrypt(value) if isinstance(value, str) else value

    def get_prep_value(self, value):
        value = super().get_prep_value(value)
        return encrypt(value) if isinstance(value, str) else value
