"""JWT tampering probe for live targets.

Given a valid bearer JWT (the operator's test token) and a protected
endpoint, this checks the two classic verification failures:

* **alg=none**: re-encode the header as ``{"alg":"none"}`` with an empty
  signature. If the server still returns the authenticated response, it is
  not verifying the signature at all (CWE-347).
* **Weak signing key**: re-sign the (optionally privilege-escalated) payload
  with HS256 using a short built-in list of common secrets. A match means
  the key is brute-forceable (CWE-326/798).

A finding requires a *control*: the endpoint must return 200 with the real
token and a non-200 (or a materially different body) with a junk token, so a
permissive endpoint is never mistaken for a broken verifier.

No third-party JWT library is used — only HMAC from the stdlib — so the probe
has no new dependency.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from services.target_guard import validate_target_url

logger = logging.getLogger(__name__)

# Well-known HS256 secrets: placeholders from framework docs, tutorials and sample configs.
# Checked offline against the operator's own token; no request is sent to try them.
_WEAK_KEYS = (
    "secret", "secretkey", "secret_key", "password", "changeme", "jwt_secret",
    "your-256-bit-secret", "supersecret", "admin", "key", "test", "dev",
    "node", "express", "token", "mysecret", "topsecret", "qwerty", "123456",
    "random", "default", "example", "sample", "demo", "private", "privatekey", "private_key",
    "jwt", "jwtsecret", "jwt-secret", "jwtkey", "jwt_key", "jwt_secret_key", "jwtsecretkey",
    "secret-key", "secretKey", "SECRET", "SECRET_KEY", "my_secret", "my-secret", "mysecretkey",
    "my_secret_key", "my-secret-key", "your_secret", "your-secret", "yoursecret", "your_secret_key",
    "your-secret-key", "your_jwt_secret", "your-jwt-secret", "change_me", "change-me", "changeit",
    "changethis", "change-this", "CHANGE_ME", "replace_me", "replaceme", "placeholder", "notsecret",
    "not-so-secret", "shhhh", "shhhhh", "s3cr3t", "s3cret", "P@ssw0rd", "password1", "password123",
    "pass", "passw0rd", "letmein", "12345", "1234567", "12345678", "123456789", "1234567890", "abc123",
    "abcdef", "abcd1234", "testing", "test123", "testkey", "test_secret", "test-secret", "development",
    "dev_secret", "dev-secret", "devkey", "staging", "production", "prod", "local", "localhost",
    "app", "api", "apikey", "api_key", "api_secret", "application", "auth", "authkey", "auth_secret",
    "access", "access_token_secret", "refresh_token_secret", "token_secret", "tokensecret", "signing_key",
    "signingkey", "sign", "hmac", "hmackey", "hs256", "HS256", "none", "null", "undefined", "foo", "bar",
    "foobar", "hello", "helloworld", "hello-world", "keyboard cat", "keyboardcat", "cat", "root", "toor",
    "user", "guest", "django-insecure", "flask", "flask_secret", "super-secret", "super_secret",
    "supersecretkey", "super-secret-key", "verysecret", "very-secret", "top_secret", "top-secret",
    "thisisasecret", "this-is-a-secret", "thisismysecret", "thisisasecretkey", "secret123", "secret1",
    "secretpassword", "Secret", "Secret123", "qwerty123", "asdf", "asdfgh", "zxcvbn", "iloveyou",
    "welcome", "master", "masterkey", "x", "a", "1",
)


_MAX_TARGETS, _MAX_TRIED = 4, 40


def _b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _encode(header: dict, payload: dict, signature: bytes = b"") -> str:
    seg = f"{_b64url(json.dumps(header, separators=(',', ':')).encode())}." \
          f"{_b64url(json.dumps(payload, separators=(',', ':')).encode())}"
    return f"{seg}.{_b64url(signature)}"


def decode_jwt(token: str) -> tuple[dict, dict] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        return json.loads(_b64url_decode(parts[0])), json.loads(_b64url_decode(parts[1]))
    except (ValueError, json.JSONDecodeError):
        return None


def forge_alg_none(token: str) -> str | None:
    decoded = decode_jwt(token)
    if not decoded:
        return None
    header, payload = decoded
    for variant in ("none", "None", "NONE"):
        header = {**header, "alg": variant}
    return _encode({**header, "alg": "none"}, payload, b"")


def crack_hs256(token: str, keys: tuple[str, ...] = _WEAK_KEYS) -> str | None:
    """Return the first secret that validates the token's HS256 signature."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header = decode_jwt(token)
    if not header or header[0].get("alg", "").upper() != "HS256":
        return None
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    try:
        want = _b64url_decode(parts[2])
    except ValueError:
        return None
    for key in keys:
        got = hmac.new(key.encode(), signing_input, hashlib.sha256).digest()
        if hmac.compare_digest(got, want):
            return key
    return None


def forge_hs256(token: str, key: str, escalate: dict | None = None) -> str | None:
    decoded = decode_jwt(token)
    if not decoded:
        return None
    header, payload = decoded
    payload = {**payload, **(escalate or {})}
    header = {**header, "alg": "HS256"}
    sig = hmac.new(key.encode(), f"{_b64url(json.dumps(header, separators=(',', ':')).encode())}."
                   f"{_b64url(json.dumps(payload, separators=(',', ':')).encode())}".encode(),
                   hashlib.sha256).digest()
    return _encode(header, payload, sig)


def _finding(url: str, kind: str, cwe: str, detail: str, evidence: str) -> dict[str, Any]:
    return {
        "title": f"JWT {kind}",
        "severity": "high",
        "category": "DAST",
        "type": f"JWT {kind}",
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cwe": cwe,
        "description": detail,
        "evidence": evidence[:200],
        "file_path": urlparse(url).path or "/",
        "url": url,
        "method": "GET",
        "line_start": 1,
        "line_end": 1,
        "detected_by": "JwtProbe",
        "runtime_verified": True,
    }


def _token_of(profile: dict[str, Any] | None) -> str | None:
    token = str((profile or {}).get("bearer_token") or "")
    return token if token.count(".") == 2 else None


class JwtProbe:
    def __init__(self, *, allow_private: bool = False, timeout_s: float = 10.0) -> None:
        self.allow_private = allow_private
        self.timeout_s = timeout_s

    async def probe(
        self,
        base_url: str,
        *,
        protected_paths: list[str],
        primary_auth: dict[str, Any] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> list[dict[str, Any]]:
        verified = validate_target_url(base_url, allow_private=self.allow_private)
        token = _token_of(primary_auth)
        if not token or not protected_paths:
            return []
        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=self.timeout_s, follow_redirects=False)
        try:
            targets = await self._controlled_endpoints(client, verified, protected_paths, token)
            if not targets:
                logger.info("JwtProbe: no endpoint that authenticates with the token and rejects junk; skipping")
                return []
            return await self._run_checks(client, targets, token)
        finally:
            if owns:
                await client.aclose()

    async def _req(self, client, url, token):
        headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
        try:
            return await client.get(url, headers=headers)
        except Exception as exc:  # noqa: BLE001
            logger.debug("JwtProbe request failed for %s: %s", url, exc)
            return None

    async def _controlled_endpoints(self, client, base, paths, token, limit: int = _MAX_TARGETS):
        """Paths that require auth: real token -> 200, no token -> not 200.

        Several, because one application can check tokens in more than one place
        (a library on some routes, its own code on others) and only one of them may be broken.

        The negative control is *no* Authorization header (endpoint requires a
        token), not a bad-signature token — a server that skips signature
        verification would accept the latter, which is exactly what we are
        trying to detect, so it must not gate the probe out.
        """
        found: list[str] = []
        for raw in paths[:_MAX_TRIED]:
            url = urljoin(base.rstrip("/") + "/", raw.lstrip("/"))
            good = await self._req(client, url, token)
            none = await self._req(client, url, None)
            if good is not None and none is not None and good.status_code == 200 \
                    and none.status_code != 200 and len(good.text.strip()) > 2:
                found.append(url)
                if len(found) >= limit:
                    break
        return found

    async def _run_checks(self, client, targets, token):
        url = targets[0]
        out: list[dict[str, Any]] = []

        forged_none = forge_alg_none(token)
        for target in targets if forged_none else []:
            resp = await self._req(client, target, forged_none)
            if resp is not None and resp.status_code == 200 and len(resp.text.strip()) > 2:
                out.append(_finding(
                    target, "Signature Not Verified (alg=none)", "CWE-347",
                    f"A token with header alg=none and an empty signature was accepted (HTTP 200) at {target}; "
                    "the server does not verify JWT signatures there.",
                    "alg=none accepted"))
                break

        key = crack_hs256(token)
        if key:
            forged = forge_hs256(token, key, escalate={"role": "admin", "isAdmin": True})
            accepted = False
            for target in targets if forged else []:
                resp = await self._req(client, target, forged)
                if resp is not None and resp.status_code == 200:
                    accepted, url = True, target
                    break
            # The secret itself stays out of the finding: findings travel to reports, comments and other tools.
            shown = f"{len(key)} characters, in the built-in list of common placeholder secrets"
            out.append(_finding(
                url, "Weak Signing Key", "CWE-326",
                f"The JWT HS256 signature is signed with a guessable secret ({shown}); an attacker can "
                f"mint arbitrary tokens. A re-signed admin token was {'accepted' if accepted else 'minted'} "
                f"against {url}. Replace the secret with a long random value.",
                f"HS256 secret guessed ({shown})"))
        return out
