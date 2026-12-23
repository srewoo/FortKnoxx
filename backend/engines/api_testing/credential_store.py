"""Encryption of test-identity credentials at rest (ADR-010, task 2.1).

Only the secret fields of a login recipe are encrypted; the rest (login
URL, field names, token path) stays readable for debugging. Ciphertexts
carry a scheme prefix so the ADR-006 envelope can replace Fernet later.
Secrets are never returned by the API: ``public_view`` masks them.
"""

from __future__ import annotations

import os
from typing import Any, Protocol

SECRET_FIELDS = frozenset({"password", "value", "token", "cookie", "client_secret", "api_key", "totp_secret"})
_PREFIX = "fernet:v1:"


class CredentialStoreUnavailable(RuntimeError):
    """No durable master key is configured, so credentials cannot be stored safely."""


class CredentialCipher(Protocol):
    def encrypt(self, plaintext: str) -> str: ...
    def decrypt(self, ciphertext: str) -> str: ...


class FernetCipher:
    """The existing ``secrets_vault`` Fernet service, refused when its key is ephemeral."""

    def __init__(self, service: Any | None = None) -> None:
        if service is None:
            if not os.environ.get("ENCRYPTION_MASTER_KEY"):
                raise CredentialStoreUnavailable(
                    "ENCRYPTION_MASTER_KEY is not set; test-identity credentials cannot be stored")
            from secrets_vault.encryption import EncryptionService

            service = EncryptionService()
        if getattr(service, "ephemeral", False):
            raise CredentialStoreUnavailable("encryption key is ephemeral; refusing to store credentials")
        self._service = service

    def encrypt(self, plaintext: str) -> str:
        return _PREFIX + self._service.encrypt(plaintext)

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext.startswith(_PREFIX):
            raise ValueError("unknown credential scheme")
        return self._service.decrypt(ciphertext[len(_PREFIX):])


def mask(secret: str | None) -> str:
    """``eyJ…abcd`` — enough to recognise a value, never enough to use it."""
    if not secret:
        return ""
    text = str(secret)
    return f"{text[:3]}…{text[-4:]}" if len(text) > 12 else "…" + text[-2:]


def _walk(recipe: dict[str, Any], fn) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in recipe.items():
        if key in SECRET_FIELDS and isinstance(value, str) and value:
            out[key] = fn(value)
        elif key == "headers" and isinstance(value, dict):
            out[key] = {k: fn(v) if isinstance(v, str) and v else v for k, v in value.items()}
        else:
            out[key] = value
    return out


def seal(recipe: dict[str, Any], cipher: CredentialCipher) -> dict[str, Any]:
    return _walk(recipe, cipher.encrypt)


def unseal(stored: dict[str, Any], cipher: CredentialCipher) -> dict[str, Any]:
    return _walk(stored, cipher.decrypt)


def public_view(recipe: dict[str, Any]) -> dict[str, Any]:
    """Recipe with every secret replaced by ``"<set>"`` — safe to return from the API."""
    return _walk(recipe, lambda _v: "<set>")
