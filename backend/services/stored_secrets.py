"""Encrypted storage of tokens and keys that live outside the settings service.

A sealed value starts with the credential store's scheme prefix, so a value
written before encryption was added can be told apart and is encrypted once,
at startup.
"""

from __future__ import annotations

import logging
from typing import Any

from engines.api_testing.credential_store import CredentialStoreUnavailable, FernetCipher
from secrets_vault.encryption import encryption_service

logger = logging.getLogger(__name__)

_SEALED = "fernet:"
_LEGACY_KEY_FIELDS = ("openai_key", "anthropic_key", "gemini_key")


class UnreadableSecretError(RuntimeError):
    """A stored secret was encrypted with another key than the one configured now."""


def seal(secret: str | None, service: Any = encryption_service) -> str | None:
    """Encrypt ``secret`` for storage. Raises CredentialStoreUnavailable without a lasting key."""
    return FernetCipher(service).encrypt(secret) if secret else None


def unseal(stored: str | None, service: Any = encryption_service) -> str | None:
    """The secret behind a stored value; values from before encryption are returned as they are."""
    if not stored or not stored.startswith(_SEALED):
        return stored or None
    try:
        return FernetCipher(service).decrypt(stored)
    except Exception as exc:
        raise UnreadableSecretError(
            "The saved token can't be read. ENCRYPTION_MASTER_KEY is missing or has changed since it was saved"
        ) from exc


def _is_plain(value: Any) -> bool:
    return isinstance(value, str) and bool(value) and not value.startswith(_SEALED)


async def _replace(collection: Any, doc: dict, old: dict, new: dict) -> int:
    """Swap values only if nobody changed them since they were read."""
    result = await collection.update_one({"_id": doc["_id"], **old}, {"$set": new})
    return result.modified_count


async def encrypt_plaintext_secrets(db: Any, service: Any = encryption_service) -> int:
    """Encrypt every token or key still stored as plain text, in all tenants. Safe to re-run."""
    pending: list[tuple[Any, dict, dict, dict]] = []
    for doc in await db.repositories.find({"access_token": {"$nin": [None, ""]}}).to_list(None):
        if _is_plain(doc["access_token"]):
            old = {"access_token": doc["access_token"]}
            pending.append((db.repositories, doc, old, {}))
    for doc in await db.webhooks.find({"secret": {"$nin": [None, ""]}}).to_list(None):
        if _is_plain(doc["secret"]):
            pending.append((db.webhooks, doc, {"secret": doc["secret"]}, {}))
    for doc in await db.settings.find({"type": "api_keys"}).to_list(None):
        old = {name: doc[name] for name in _LEGACY_KEY_FIELDS if _is_plain(doc.get(name))}
        if old:
            pending.append((db.settings, doc, old, {}))
    for doc in await db.settings.find({"category": "llm_api_keys", "encrypted": {"$ne": True}}).to_list(None):
        if _is_plain(doc.get("value")):
            pending.append((db.settings, doc, {"value": doc["value"]}, {"encrypted": True}))
    if not pending:
        return 0

    changed = 0
    for collection, doc, old, extra in pending:
        try:
            sealed = {name: seal(value, service) for name, value in old.items()}
        except CredentialStoreUnavailable:
            logger.error(
                "%d records hold tokens or keys as plain text. Set ENCRYPTION_MASTER_KEY and restart to encrypt them",
                len(pending),
            )
            return 0
        if extra:  # the settings service marks encryption with a flag instead of a prefix
            sealed = {"value": service.encrypt(old["value"]), **extra}
        changed += await _replace(collection, doc, old, sealed)
    logger.info("Encrypted the tokens and keys of %d records that were stored as plain text", changed)
    return changed
