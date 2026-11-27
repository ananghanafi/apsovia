"""Time-based one-time passwords (RFC 6238) and backup codes, standard library only.

Works with Google Authenticator, Microsoft Authenticator, Authy, 1Password, etc.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

DIGITS, PERIOD, WINDOW = 6, 30, 1  # accept the previous/next 30 s step for clock drift
ISSUER = "APSOVIA"


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret):
    s = secret.upper().replace(" ", "")
    return base64.b32decode(s + "=" * (-len(s) % 8))


def code_at(secret, step):
    mac = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    n = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITS
    return str(n).zfill(DIGITS)


def current_step(t=None):
    return int((t or time.time()) // PERIOD)


def verify(secret, code, last_step=0, t=None):
    """Returns the matched time step (to store, preventing replay) or None."""
    code = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(code) != DIGITS or not secret:
        return None
    now = current_step(t)
    for st in range(now - WINDOW, now + WINDOW + 1):
        if st > last_step and hmac.compare_digest(code_at(secret, st), code):
            return st
    return None


def uri(secret, account):
    label = quote(f"{ISSUER}:{account}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={ISSUER}&digits={DIGITS}&period={PERIOD}"


def pretty(secret):
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


# ------------------------------------------------------------------ backup codes
def _h(code):
    return hashlib.sha256(code.replace("-", "").strip().lower().encode()).hexdigest()


def new_backup_codes(n=8):
    """Returns (plain codes to show once, hashes to store)."""
    # 4 groups of 4 hex digits = 64 bits. The hashes are unsalted, so the code itself must be too long
    # to brute-force offline if the database leaks (the old 32-bit codes were not). Old codes still verify.
    plain = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(n)]
    return plain, [_h(c) for c in plain]


def use_backup_code(hashes, code):
    """Returns the remaining hashes if the code matched, else None."""
    h = _h(code or "")
    for i, x in enumerate(hashes):
        if hmac.compare_digest(x, h):
            return hashes[:i] + hashes[i + 1:]
    return None
