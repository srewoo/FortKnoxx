"""Runner-side verification of signed job envelopes (SIE spec §4.2 step 5).

Must stay byte-for-byte compatible with ``backend/services/job_signing.py``:
same field list, same canonical JSON. A job runs only if the signature
verifies against the pinned control-plane key, it has not expired, it names
this runner and zone, and it asks only for scanners this runner offers.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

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


class JobVerificationError(RuntimeError):
    """The job envelope must not be executed."""


def canonical_bytes(envelope: dict[str, Any]) -> bytes:
    payload = {k: envelope.get(k) for k in SIGNED_FIELDS}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def verify_envelope(
    envelope: dict[str, Any] | None,
    *,
    public_key_b64: str,
    runner_id: str,
    network_zone: str,
    scanners: list[str],
    capabilities: list[str],
    now: datetime | None = None,
) -> dict[str, Any]:
    if not envelope or not envelope.get("signature"):
        raise JobVerificationError("Job envelope is missing or unsigned")
    if envelope.get("signature_alg") != "ed25519":
        raise JobVerificationError("Unsupported signature algorithm")
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        key.verify(base64.b64decode(envelope["signature"]), canonical_bytes(envelope))
    except (InvalidSignature, ValueError) as exc:
        raise JobVerificationError("Job envelope signature is invalid") from exc

    now = now or datetime.now(UTC)
    if datetime.fromisoformat(envelope["expires_at"]) <= now:
        raise JobVerificationError("Job envelope has expired")
    if envelope.get("runner_id") != runner_id:
        raise JobVerificationError("Job envelope was issued to a different runner")
    if envelope.get("network_zone") != network_zone:
        raise JobVerificationError("Job envelope targets a different network zone")
    missing = set(envelope.get("required_scanners") or []) - set(scanners)
    if missing:
        raise JobVerificationError(f"Runner does not offer required scanners: {sorted(missing)}")
    missing_caps = set(envelope.get("required_capabilities") or []) - set(capabilities)
    if missing_caps:
        raise JobVerificationError(f"Runner lacks required capabilities: {sorted(missing_caps)}")
    return envelope
