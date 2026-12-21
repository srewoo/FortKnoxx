"""Detector table for passive data-exposure scanning.

Every detector is ``regex + validator``; a regex hit only counts when the
validator accepts it. Patterns are original and in the spirit of the usual
secret-scanner formats (AWS, GitHub, Slack, Stripe, Google, PEM, JWT).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from engines.api_testing import validators as v

PII = "pii"  # personal / financial data -> FK-SDE001 in a body
SECRET = "secret"  # noqa: S105  (a category label, not a password)


def mask_edges(raw: str) -> str:
    """Keep 4 leading and 4 trailing characters, star out the middle."""
    if len(raw) <= 12:
        return "*" * max(len(raw) - 2, 1) + raw[-2:]
    return raw[:4] + "*" * min(len(raw) - 8, 12) + raw[-4:]


def _mask_card(raw: str) -> str:
    digits = "".join(c for c in raw if c.isdigit())
    return digits[:4] + "*" * (len(digits) - 8) + digits[-4:]


def _mask_ssn(raw: str) -> str:
    return "***-**-" + raw[-4:]


def _mask_pem(_raw: str) -> str:
    return "-----BEGIN PRIVATE KEY-----[redacted]"


@dataclass(frozen=True)
class Detector:
    name: str
    label: str
    kind: str
    severity: str
    pattern: re.Pattern[str]
    validate: Callable[[str], bool]
    mask: Callable[[str], str] = mask_edges


@dataclass(frozen=True)
class Hit:
    detector: Detector
    raw: str  # transient: callers must hash/mask it and drop it


def _re(p: str) -> re.Pattern[str]:
    return re.compile(p)


DETECTORS: tuple[Detector, ...] = (
    Detector("payment-card", "payment card number", PII, "high",
             _re(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)"), v.card_ok, _mask_card),
    Detector("us-ssn", "US social security number", PII, "high",
             _re(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])"), v.ssn_ok, _mask_ssn),
    Detector("iban", "IBAN", PII, "medium",
             _re(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"), v.iban_ok),
    Detector("jwt", "JSON Web Token", SECRET, "high",
             _re(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"), v.jwt_ok),
    Detector("private-key", "private key (PEM)", SECRET, "high",
             _re(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END|\Z)"),
             v.always, _mask_pem),
    Detector("aws-access-key-id", "AWS access key ID", SECRET, "high",
             _re(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), v.high_entropy(2.5)),
    Detector("github-token", "GitHub token", SECRET, "high",
             _re(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"), v.high_entropy(3.0)),
    Detector("slack-token", "Slack token", SECRET, "high",
             _re(r"\bxox[abpr]-[A-Za-z0-9-]{10,}"), v.high_entropy(2.8)),
    Detector("stripe-live-key", "Stripe live secret key", SECRET, "high",
             _re(r"\b[sr]k_live_[0-9a-zA-Z]{24,}\b"), v.high_entropy(3.0)),
    Detector("google-api-key", "Google API key", SECRET, "high",
             _re(r"\bAIza[0-9A-Za-z_-]{35}\b"), v.high_entropy(3.0)),
)

# Field names whose non-empty value is a credential, matched on the
# normalised key (lowercase, no "-" or "_").
_CRED_KEYS = ("password", "passwd", "passwordhash", "secret", "apikey", "clientsecret", "privatekey")
_CRED_NOT = ("hint", "policy", "reset", "confirm", "required", "length", "expire", "enabled",
             "url", "updated", "changed", "strength", "min", "max", "rule", "label")
_URL_PARAMS = ("token", "accesstoken", "idtoken", "refreshtoken", "apikey", "auth",
               "sessionid", "jwt", "authtoken", "signature")
_PLACEHOLDER = re.compile(r"^(?:[\W_]+|null|none|undefined|true|false|\W*redacted\W*|masked|"
                          r"changeme|example|<.*>|\$\{.*\}|\{\{.*\}\}|x+)$", re.IGNORECASE)


def _norm(key: str) -> str:
    return key.lower().replace("-", "").replace("_", "")


def credential_key(name: str, *, url_param: bool = False) -> bool:
    """True when ``name`` is a field that normally holds a credential."""
    key = _norm(name)
    if any(bad in key for bad in _CRED_NOT):
        return False
    if any(c in key for c in _CRED_KEYS):
        return True
    return url_param and key in _URL_PARAMS


def real_value(value: object) -> bool:
    """A non-empty string that is not a mask or template placeholder."""
    return isinstance(value, str) and len(value.strip()) >= 4 and not _PLACEHOLDER.match(value.strip())


CREDENTIAL_FIELD = Detector("credential-field", "credential field", SECRET, "high",
                            re.compile(r"$^"), v.always)


def scan_text(text: str, *, skip: frozenset[str] = frozenset()) -> Iterator[Hit]:
    """Yield validated detector hits in ``text`` (names in ``skip`` are ignored)."""
    for det in DETECTORS:
        if det.name in skip:
            continue
        for m in det.pattern.finditer(text):
            if det.validate(m.group(0)):
                yield Hit(det, m.group(0))
