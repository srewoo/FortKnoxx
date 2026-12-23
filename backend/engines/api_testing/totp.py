"""One-time codes for test users with two-factor login (RFC 6238: SHA-1, 6 digits, 30 seconds)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import struct
import time

_STEP_S, _DIGITS = 30, 6


def decode_secret(secret: str) -> bytes:
    """The key behind the text an app shows next to its QR code. Raises ValueError if it isn't one."""
    text = secret.replace(" ", "").replace("-", "").rstrip("=").upper()
    try:
        key = base64.b32decode(text + "=" * (-len(text) % 8))
    except binascii.Error as exc:
        raise ValueError("not a base32 two-factor secret") from exc
    if not key:
        raise ValueError("the two-factor secret is empty")
    return key


def totp(secret: str, now: float | None = None) -> str:
    counter = struct.pack(">Q", int(time.time() if now is None else now) // _STEP_S)
    digest = hmac.new(decode_secret(secret), counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10**_DIGITS).zfill(_DIGITS)
