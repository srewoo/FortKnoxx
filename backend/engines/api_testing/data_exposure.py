"""Passive sensitive-data exposure observer (task 3.6, PRD F11).

Hook it into the guarded transport: call ``observe`` once per completed
exchange. It scans the response body, the URL query string and the response
headers with validated detectors and emits deduplicated findings.

Evidence never holds a raw value: only detector type, location, endpoint,
identity, a masked sample and a SHA-256 of the raw value.

Own-token rule: a JWT is ignored when the exchange is a login-style path
(``/login``, ``/token``, ``/session``, ``/signin``, ``/auth``) or when the
same token was sent in the request's auth headers. That is the identity
getting its own credential back, not exposure.

Own-enrolment rule: a ``secret`` field on a two-factor set-up path (``/2fa``,
``/mfa``, ``/totp``) is the key the user must load into their authenticator;
a token next to it is the one that completes the set-up. Only those two
fields of a single record are let through: a list, or a password hash, on the
same path is reported.
"""


from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from engines.api_testing.detectors import (
    CREDENTIAL_FIELD,
    PII,
    Detector,
    credential_key,
    real_value,
    scan_text,
)
from engines.api_testing.exposure_walk import candidates, is_binary, normalise_location

MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_PER_ENDPOINT_TYPE = 10
_LOGIN_PATH = re.compile(r"/(?:login|signin|sign-in|token|session|sessions|auth|authenticate)(?:/|$)", re.I)
_ENROL_PATH = re.compile(r"/(?:2fa|mfa|totp|two[-_]?factor)(?:[/_-]|$)", re.I)
_ENROLMENT = frozenset({"credential-field", "jwt"})
_ENROL_KEY = re.compile(r"^(?:(?:totp|otp|mfa|2fa)?_?secret|set_?up_?token|otpauth\w*)$", re.I)
_ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{24})$", re.I)

_TITLES = {"FK-SDE001": "Sensitive data in response body",
           "FK-SDE002": "Secret or credential in response body",
           "FK-SDE003": "Sensitive data in URL or header"}


@dataclass(frozen=True)
class _Raw:
    """A transient detection; ``value`` is hashed and masked, then dropped."""

    detector: Detector
    value: str
    location: str
    surface: str  # body | url | header


class DataExposureObserver:
    def __init__(self, max_per_endpoint_type: int = MAX_PER_ENDPOINT_TYPE) -> None:
        self._cap = max_per_endpoint_type
        self._findings: dict[tuple[str, ...], dict] = {}
        self._counts: dict[tuple[str, str, str], int] = {}

    def observe(self, method: str, url: str, request_headers: dict[str, str], status: int,
                response_headers: dict[str, str], body: bytes, identity: str) -> None:
        parts = urlsplit(url)
        own_token = _LOGIN_PATH.search(parts.path) is not None
        sent = _sent_tokens(request_headers)
        ctype = _header(response_headers, "content-type")
        raws: list[_Raw] = []
        if body and len(body) <= MAX_BODY_BYTES and not is_binary(ctype):
            raws += list(self._scan_body(body, ctype))
        raws += list(_scan_query(parts.query))
        raws += list(_scan_headers(response_headers))
        for raw in raws:
            if raw.detector.name == "jwt" and (raw.value in sent or (own_token and status < 400)):
                continue
            if raw.surface == "body" and _ENROL_PATH.search(parts.path) and _own_enrolment(raw):
                continue
            self._record(method, url, identity, raw)

    def findings(self) -> list[dict]:
        return list(self._findings.values())

    def _scan_body(self, body: bytes, ctype: str) -> Iterator[_Raw]:
        for location, key, text in candidates(body, ctype):
            if key and credential_key(key) and real_value(text):
                yield _Raw(CREDENTIAL_FIELD, text, location, "body")
            for hit in scan_text(text):
                yield _Raw(hit.detector, hit.raw, location, "body")

    def _record(self, method: str, url: str, identity: str, raw: _Raw) -> None:
        test_id = _test_id(raw)
        endpoint = _endpoint(method, url)
        loc_key = normalise_location(raw.location)
        digest = hashlib.sha256(raw.value.encode()).hexdigest()
        key = (test_id, raw.detector.name, endpoint, loc_key, identity)
        if key in self._findings:
            self._findings[key]["occurrences"] += 1
            return
        bucket = (endpoint, test_id, raw.detector.name)
        if self._counts.get(bucket, 0) >= self._cap:
            return
        self._counts[bucket] = self._counts.get(bucket, 0) + 1
        self._findings[key] = _finding(test_id, raw, url, method, identity, digest)


def _own_enrolment(raw: _Raw) -> bool:
    """The set-up key or token of ONE record. A list of them, or any other credential, is still a leak."""
    key = raw.location.rsplit(".", 1)[-1]
    return raw.detector.name in _ENROLMENT and "[" not in raw.location and bool(_ENROL_KEY.match(key))


def _test_id(raw: _Raw) -> str:
    if raw.surface != "body":
        return "FK-SDE003"
    return "FK-SDE001" if raw.detector.kind == PII else "FK-SDE002"


def _finding(test_id: str, raw: _Raw, url: str, method: str, identity: str, digest: str) -> dict:
    parts = urlsplit(url)
    host = parts.hostname or ""
    clean_url = f"{parts.scheme}://{host}{f':{parts.port}' if parts.port else ''}{parts.path}"
    cwe = {"FK-SDE001": "CWE-200", "FK-SDE002": "CWE-522"}.get(
        test_id, "CWE-598" if raw.surface == "url" else "CWE-200")
    owasp = ("API3:2023 Broken Object Property Level Authorization" if test_id != "FK-SDE003"
             else "API8:2023 Security Misconfiguration")
    masked = raw.detector.mask(raw.value)
    return {
        "title": f"{_TITLES[test_id]}: {raw.detector.label}",
        "severity": raw.detector.severity,
        "category": "data-exposure",
        "cwe": cwe,
        "owasp_category": owasp,
        "description": (f"A validated {raw.detector.label} was found at {raw.location} in the "
                        f"{raw.surface} of {method.upper()} {parts.path} as identity '{identity}'. "
                        f"Masked sample: {masked}."),
        "file_path": parts.path,
        "url": clean_url,
        "line_start": 1,
        "line_end": 1,
        "detected_by": "FortKnoxx Data Exposure",
        "test_id": test_id,
        "rule_id": f"{test_id}-{raw.detector.name}",
        "runtime_verified": True,
        "occurrences": 1,
        "evidence": {
            "detector": raw.detector.name,
            "location": raw.location,
            "endpoint": _endpoint(method, url),
            "identity": identity,
            "masked_sample": masked,
            "sha256": digest,
        },
    }


def _endpoint(method: str, url: str) -> str:
    segs = ["{id}" if _ID_SEGMENT.match(s) else s for s in urlsplit(url).path.split("/")]
    return f"{method.upper()} {'/'.join(segs)}"


def _header(headers: dict[str, str], name: str) -> str:
    return next((v for k, v in headers.items() if k.lower() == name), "")


def _sent_tokens(headers: dict[str, str]) -> set[str]:
    out: set[str] = set()
    for k, v in headers.items():
        if k.lower() in ("authorization", "cookie", "x-auth-token", "x-access-token"):
            out.update(re.split(r"[\s;=]+", v))
    return out


def _scan_query(query: str) -> Iterable[_Raw]:
    for name, value in parse_qsl(query, keep_blank_values=False):
        location = f"url.query.{name}"
        if credential_key(name, url_param=True) and real_value(value):
            yield _Raw(CREDENTIAL_FIELD, value, location, "url")
        for hit in scan_text(value):
            yield _Raw(hit.detector, hit.raw, location, "url")


def _scan_headers(headers: dict[str, str]) -> Iterable[_Raw]:
    for name, value in headers.items():
        location = f"header.{name.lower()}"
        if credential_key(name) and real_value(value):
            yield _Raw(CREDENTIAL_FIELD, value, location, "header")
        for hit in scan_text(value):
            yield _Raw(hit.detector, hit.raw, location, "header")
