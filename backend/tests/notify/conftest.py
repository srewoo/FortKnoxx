"""Fixtures shared by the notification tests."""

from __future__ import annotations

import pytest

from secrets_vault.encryption import EncryptionService
from services import stored_secrets


@pytest.fixture
def lasting_key(monkeypatch):
    """An encryption key that "outlives the process", so secrets may be stored."""
    lasting = EncryptionService(EncryptionService.generate_key())
    for function in (stored_secrets.seal, stored_secrets.unseal, stored_secrets.encrypt_plaintext_secrets):
        monkeypatch.setattr(function, "__defaults__", (*function.__defaults__[:-1], lasting))
    return lasting
