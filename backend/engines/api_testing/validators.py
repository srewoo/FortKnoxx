"""Checksum and structure validators used by the data-exposure detectors.

Each validator takes the candidate string a regex matched and answers
"is this really that kind of value". They exist to cut false positives:
a bare 16-digit regex flags order IDs, a validated Luhn + IIN match does not.
"""

from __future__ import annotations

import base64
import json
import math
from collections import Counter

# Known issuer ranges: (prefix test, allowed lengths).
_CARD_RULES: tuple[tuple[tuple[str, ...], tuple[int, ...]], ...] = (
    (("4",), (13, 16, 19)),  # Visa
    (("34", "37"), (15,)),  # American Express
    (("51", "52", "53", "54", "55"), (16,)),  # Mastercard
    (("6011", "65", "644", "645", "646", "647", "648", "649"), (16, 17, 18, 19)),  # Discover
    (("62",), (16, 17, 18, 19)),  # UnionPay
    (("300", "301", "302", "303", "304", "305", "36", "38", "39"), (14, 15, 16, 17, 18, 19)),  # Diners
)


def luhn_ok(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def card_ok(raw: str) -> bool:
    digits = "".join(c for c in raw if c.isdigit())
    if len(set(digits)) < 2 or not luhn_ok(digits):
        return False
    if 2221 <= int(digits[:4]) <= 2720 and len(digits) == 16:  # Mastercard 2-series
        return True
    if 3528 <= int(digits[:4]) <= 3589 and 16 <= len(digits) <= 19:  # JCB
        return True
    return any(digits.startswith(p) and len(digits) in lens
               for prefixes, lens in _CARD_RULES for p in prefixes)


def ssn_ok(raw: str) -> bool:
    parts = raw.split("-")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return False
    area, group, serial = parts
    if len(area) != 3 or len(group) != 2 or len(serial) != 4:
        return False
    if area in ("000", "666") or area.startswith("9"):
        return False
    return group != "00" and serial != "0000"


# ISO 13616 country -> total IBAN length.
_IBAN_LEN = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
    "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22,
    "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27,
    "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28,
    "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
    "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24,
    "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24,
    "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SC": 31,
    "SE": 24, "SI": 19, "SK": 24, "SM": 27, "TL": 23, "TN": 24, "TR": 26, "UA": 29,
    "VA": 22, "VG": 24, "XK": 20,
}


def iban_ok(raw: str) -> bool:
    iban = raw.replace(" ", "").upper()
    if _IBAN_LEN.get(iban[:2]) != len(iban) or not iban.isalnum():
        return False
    rearranged = iban[4:] + iban[:4]
    number = "".join(str(int(c, 36)) for c in rearranged)
    return int(number) % 97 == 1


def _b64json(segment: str) -> object:
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode()))


def jwt_ok(raw: str) -> bool:
    parts = raw.split(".")
    if len(parts) != 3:
        return False
    try:
        header, payload = _b64json(parts[0]), _b64json(parts[1])
    except (ValueError, UnicodeDecodeError):
        return False
    return isinstance(header, dict) and "alg" in header and isinstance(payload, dict)


def entropy(value: str) -> float:
    counts = Counter(value)
    return -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())


def high_entropy(min_bits: float):
    """Validator factory: reject placeholders like ``AKIAAAAAAAAAAAAAAAAA``."""
    def check(raw: str) -> bool:
        return entropy(raw) >= min_bits and "EXAMPLE" not in raw.upper()
    return check


def always(_raw: str) -> bool:
    return True
