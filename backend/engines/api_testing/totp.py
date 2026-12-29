"""One-time codes for test users with two-factor login (RFC 6238; by default SHA-1, 6 digits, 30 seconds)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import struct
import time

_STEP_S, _DIGITS = 30, 6
_ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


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


def totp(
    secret: str,
    now: float | None = None,
    *,
    algorithm: str = "SHA1",
    digits: int = _DIGITS,
    period: int = _STEP_S,
) -> str:
    counter = struct.pack(">Q", int(time.time() if now is None else now) // period)
    digest = hmac.new(decode_secret(secret), counter, _ALGORITHMS[algorithm]).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10**digits).zfill(digits)


def codes_ahead(
    secret: str, now: float, count: int, *, after: int = -1, algorithm: str = "SHA1", digits: int = _DIGITS,
    period: int = _STEP_S,
) -> list[dict[str, object]]:  # fmt: skip
    """``[{valid_from, code}]`` from now on, so that the secret itself need not travel.

    ``after``: the start of a period already used; applications may refuse a code twice.
    """
    first = max(int(now) // period * period, after + period if after >= 0 else 0)
    return [{"valid_from": start, "code": totp(secret, start, algorithm=algorithm, digits=digits, period=period)}
            for start in range(first, first + count * period, period)]  # fmt: skip
