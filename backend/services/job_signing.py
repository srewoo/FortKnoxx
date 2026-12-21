"""Ed25519 signing of runner job envelopes (SIE spec §4.2 step 5).

WHY asymmetric: the control plane stores only a SHA-256 of each runner's
token, so an HMAC keyed on anything the database holds could be forged by
whoever reads the database. With Ed25519 the runner pins the control plane's
*public* key at enrollment; only the holder of the private key can issue jobs.

Key source: ``FORTKNOXX_JOB_SIGNING_KEY`` (base64 raw 32-byte private key)
or the file ``FORTKNOXX_JOB_SIGNING_KEY_FILE``; otherwise a key is generated
once into ``backend/.fortknoxx_job_signing_key`` (mode 0600).
"""

from __future__ import annotations

import base64
import json
import os
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_KEY_FILE = Path(__file__).resolve().parents[1] / ".fortknoxx_job_signing_key"
ENVELOPE_TTL_SECONDS = 15 * 60
SIGNED_FIELDS = (
    "job_id",
    "scan_id",
    "repo_id",
    "runner_id",
    "network_zone",
    "data_handling",
    "required_scanners",
    "required_capabilities",
    "target",
    "issued_at",
    "expires_at",
)


def canonical_bytes(envelope: dict[str, Any]) -> bytes:
    """Deterministic serialisation shared by signer and verifier."""
    payload = {k: envelope.get(k) for k in SIGNED_FIELDS}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _load_private_bytes() -> bytes:
    env_key = os.environ.get("FORTKNOXX_JOB_SIGNING_KEY")
    if env_key:
        return base64.b64decode(env_key)
    path = Path(os.environ.get("FORTKNOXX_JOB_SIGNING_KEY_FILE") or _KEY_FILE)
    if path.is_file():
        return base64.b64decode(path.read_text().strip())
    raw = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(base64.b64encode(raw).decode() + "\n")
    return raw


@lru_cache(maxsize=1)
def _private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(_load_private_bytes())


def public_key_b64() -> str:
    raw = _private_key().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def build_signed_envelope(job: dict[str, Any], runner_id: str, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    envelope = {
        "job_id": job["id"],
        "scan_id": job["scan_id"],
        "repo_id": job.get("repo_id"),
        "runner_id": runner_id,
        "network_zone": job.get("network_zone", "internal"),
        "data_handling": job.get("data_handling", "metadata_only"),
        "required_scanners": sorted(job.get("required_scanners") or []),
        "required_capabilities": sorted(job.get("required_capabilities") or []),
        "target": job.get("target") or {},
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=ENVELOPE_TTL_SECONDS)).isoformat(),
    }
    envelope["signature"] = base64.b64encode(_private_key().sign(canonical_bytes(envelope))).decode()
    envelope["signature_alg"] = "ed25519"
    return envelope


def runner_can_run(runner: dict[str, Any], job: dict[str, Any]) -> bool:
    """Capability match: zone equal, required scanners/capabilities a subset."""
    return (
        job.get("network_zone", "internal") == runner.get("network_zone", "internal")
        and set(job.get("required_scanners") or []) <= set(runner.get("scanners") or [])
        and set(job.get("required_capabilities") or []) <= set(runner.get("capabilities") or [])
    )
