"""Bearer-token helpers. All comparisons are constant time."""

from __future__ import annotations

import hashlib
import hmac

from fastapi import HTTPException, Request

_DUMMY_HASH = hashlib.sha256(b"fortknoxx-oob-dummy").digest()


def bearer_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def hash_secret(secret: str) -> bytes:
    return hashlib.sha256(secret.encode()).digest()


def token_is_valid(candidate: str | None, valid_tokens: tuple[str, ...]) -> bool:
    """Compare against every token (no early exit) so timing does not reveal which matched."""
    if candidate is None:
        return False
    cand = hash_secret(candidate)
    ok = False
    for token in valid_tokens:
        ok |= hmac.compare_digest(cand, hash_secret(token))
    return ok


def secret_matches(candidate: str | None, expected_hash: bytes | None) -> bool:
    cand = hash_secret(candidate or "")
    return hmac.compare_digest(cand, expected_hash or _DUMMY_HASH) and candidate is not None and expected_hash is not None


def unauthorized() -> HTTPException:
    return HTTPException(status_code=401, detail="unauthorized", headers={"WWW-Authenticate": "Bearer"})
