"""Retest registry (PRD F15 step 4, task 4.8): rebuild a ``ProofTest`` from a stored finding.

A confirmed proof-protocol finding carries a **retest record** (``finding["retest"]``)::

    {test_id, kind, params, identities, failing_request, expected_safe}

* ``kind``        — key into the builder registry (``bola_read``, ``unauth_read`` …).
* ``params``      — what the builder needs: urls, route template, owner ids. **No secrets**:
  the record is validated and a secret-looking key is rejected.
* ``identities``  — role → *name of a stored identity* (``{"owner": "alice", "attacker": "bob"}``).
  Credentials are loaded from ``api_identities`` at retest time, never copied into the finding.
* ``failing_request`` — the masked attack request, for humans.
* ``expected_safe``   — the outcome that means "fixed", e.g. ``HTTP 403 for identity bob``.

Adding a retestable check: have the check store ``retest_params`` on its finding
(``{"kind": "<kind>", "params": {...}, "identities": {...}, "expected_safe": "..."}``) and call
``register_retest("<kind>", builder, writes=<mutates target data>, test_ids=("FK-XX001",))`` once at
import time. ``builder(record, sessions)`` receives the validated ``RetestRecord`` and a role →
``IdentitySession`` map (``owner``, ``attacker``, ``anon``) and returns the same ``ProofTest`` the scan
ran, so the oracle and negative control are identical. ``writes=True`` makes production retests require
an approval.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from engines.api_testing.credential_store import SECRET_FIELDS
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest
from engines.api_testing.proofs_owner import forged_owner_proof
from engines.api_testing.proofs_read import cross_user_read_proof, unauthenticated_read_proof
from engines.api_testing.proofs_write import UPDATE_METHODS, cross_user_delete_proof, cross_user_update_proof
from engines.specialized.multi_role_probe import _owner_of

_SECRETISH = re.compile(r"token|password|secret|authorization|cookie|api[_-]?key", re.IGNORECASE)


class RetestError(ValueError):
    """The finding cannot be retested (unknown kind, missing params, unusable record)."""


class RetestRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    test_id: str = Field(min_length=1, max_length=64)
    kind: str = Field(min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    identities: dict[str, str] = Field(default_factory=dict)
    failing_request: dict[str, Any] | None = None
    expected_safe: str = ""


Sessions = Mapping[str, IdentitySession]
Builder = Callable[[RetestRecord, Sessions], ProofTest]
_BUILDERS: dict[str, Builder] = {}
_WRITE_KINDS: set[str] = set()
_TEST_ID_KIND: dict[str, str] = {}


def register_retest(kind: str, builder: Builder, *, writes: bool = False, test_ids: tuple[str, ...] = ()) -> None:
    """Register ``builder`` for ``kind``; ``test_ids`` map legacy findings (no record) to it."""
    _BUILDERS[kind] = builder
    _WRITE_KINDS.discard(kind)
    if writes:
        _WRITE_KINDS.add(kind)
    for test_id in test_ids:
        _TEST_ID_KIND[test_id] = kind


def is_write_kind(kind: str) -> bool:
    return kind in _WRITE_KINDS


def registered_kinds() -> list[str]:
    return sorted(_BUILDERS)


def _check_no_secrets(value: Any, path: str = "params") -> None:
    if isinstance(value, dict):
        for key, inner in value.items():
            if key in SECRET_FIELDS or _SECRETISH.search(str(key)):
                raise RetestError(f"{path}.{key}: retest records must not contain secrets")
            _check_no_secrets(inner, f"{path}.{key}")
    elif isinstance(value, list):
        for inner in value:
            _check_no_secrets(inner, path)


def parse_record(raw: Mapping[str, Any]) -> RetestRecord:
    try:
        record = RetestRecord.model_validate(dict(raw))
    except ValidationError as exc:
        raise RetestError("invalid retest record: " + "; ".join(
            ".".join(map(str, e["loc"])) + ": " + e["msg"] for e in exc.errors())) from exc
    _check_no_secrets(record.params)
    return record


def build_retest(record: RetestRecord, sessions: Sessions) -> ProofTest:
    builder = _BUILDERS.get(record.kind)
    if builder is None:
        raise RetestError(f"no retest builder registered for kind {record.kind!r}")
    try:
        return builder(record, sessions)
    except KeyError as exc:
        raise RetestError(f"retest record is missing {exc.args[0]!r}") from exc


def build_retests(record: RetestRecord, sessions: Sessions) -> list[ProofTest]:
    """One test per method the finding covers: it is fixed only when all of them pass."""
    methods = record.params.get("methods") or []
    if not methods:
        return [build_retest(record, sessions)]
    return [build_retest(record.model_copy(update={"params": {**record.params, "method": m}}), sessions)
            for m in methods]


def _roles(record: RetestRecord, sessions: Sessions, *names: str) -> list[IdentitySession]:
    try:
        return [sessions[n] for n in names]
    except KeyError as exc:
        raise RetestError(f"retest needs identity role {exc.args[0]!r}") from exc


def _read(record: RetestRecord, s: Sessions) -> ProofTest:
    owner, attacker, anon = _roles(record, s, "owner", "attacker", "anon")
    p = record.params
    return cross_user_read_proof(p["url"], owner=owner, attacker=attacker, anon=anon,
                                 owner_id=str(p["owner_id"]), attacker_id=p.get("attacker_id"),
                                 test_id=record.test_id, template=p.get("template"))


def _unauth(record: RetestRecord, s: Sessions) -> ProofTest:
    owner, anon = _roles(record, s, "owner", "anon")
    p = record.params
    return unauthenticated_read_proof(p["url"], owner=owner, anon=anon, base_url=p.get("base_url") or p["url"],
                                      owner_id=str(p["owner_id"]), test_id=record.test_id,
                                      template=p.get("template"))


def _write(proof: Callable[..., ProofTest]) -> Builder:
    def build(record: RetestRecord, s: Sessions) -> ProofTest:
        owner, attacker = _roles(record, s, "owner", "attacker")
        p, extra = record.params, {}
        if proof is forged_owner_proof:
            extra["owner_id"] = str(p["owner_id"])
        if proof is cross_user_update_proof:
            extra["method"] = p.get("method", "PUT")
        return proof(p["collection_url"], owner=owner, attacker=attacker, test_id=record.test_id,
                     template=p.get("template"), **extra)
    return build


register_retest("bola_read", _read, test_ids=("FK-BL001",))
register_retest("unauth_read", _unauth, test_ids=("FK-BL011",))
register_retest("bola_update", _write(cross_user_update_proof), writes=True, test_ids=("FK-BL005",))
register_retest("bola_delete", _write(cross_user_delete_proof), writes=True, test_ids=("FK-BL006",))
register_retest("forged_owner", _write(forged_owner_proof), writes=True, test_ids=("FK-MA001",))


# ----------------------------------------------------- record from a finding

def _expected_safe(kind: str, attacker: str | None) -> str:
    who = f" for identity {attacker}" if attacker else ""
    if kind in ("bola_read", "unauth_read"):
        return f"HTTP 401/403/404 (no owner data){who}"
    return "owner read-back unchanged after the attacker's request"


def _failing_request(attack: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not attack:
        return None
    return {"method": attack.get("method"), "url": attack.get("url"),
            "headers": attack.get("request_headers") or {}, "body": attack.get("body")}


def _from_chain(finding: Mapping[str, Any], kind: str) -> dict[str, Any]:
    """Best-effort params/identities from the evidence chain of a proof finding."""
    chain = list((finding.get("evidence_bundle") or {}).get("chain") or [])
    attack = next((s for s in reversed(chain) if s.get("label") == "attack"), None)
    first = next((s for s in chain if s.get("label") in ("baseline", "setup")), None)
    if not attack or not first:
        raise RetestError("finding has no evidence chain to derive a retest from")
    url = str(attack.get("url") or "")
    identities = {"owner": str(first.get("identity")), "attacker": str(attack.get("identity"))}
    if kind == "unauth_read":
        identities.pop("attacker")
    params: dict[str, Any] = {"template": finding.get("url") or finding.get("file_path")}
    if kind in ("bola_read", "unauth_read"):
        owner_id = _owner_of(str(first.get("body_excerpt") or ""))
        if owner_id is None:
            raise RetestError("owner id not recoverable from evidence; store retest_params")
        params.update(url=url, owner_id=owner_id, base_url=f"{urlparse(url).scheme}://{urlparse(url).netloc}")
    else:
        parsed = urlparse(url)
        item = kind in ("bola_update", "bola_delete")
        path = parsed.path.rsplit("/", 1)[0] if item else parsed.path
        params["collection_url"] = f"{parsed.scheme}://{parsed.netloc}{path}"
        if kind == "bola_update" and attack.get("method") in UPDATE_METHODS:
            params["method"] = attack["method"]
        if kind == "forged_owner":
            read_back = next((s for s in chain if s.get("label") == "read_back"), None)
            owner_id = _owner_of(str((read_back or {}).get("body_excerpt") or ""))
            if owner_id is None:
                raise RetestError("owner id not recoverable from evidence; store retest_params")
            params["owner_id"] = owner_id
            # The attacker makes the first record too: the named owner is who read it back, and only
            # with that user's session can the retest show the new record and delete it.
            identities["owner"] = str(read_back.get("identity"))
    return {"params": params, "identities": identities}


def retest_record_from_finding(finding: Mapping[str, Any]) -> RetestRecord:
    """The record, with every method of a finding that stands for more than one."""
    record = _record_from_finding(finding)
    methods = [m for m in finding.get("methods") or [] if m in UPDATE_METHODS]
    if record.kind == "bola_update" and methods:
        record.params["methods"] = methods
    return record


def _record_from_finding(finding: Mapping[str, Any]) -> RetestRecord:
    """Derive the retest record: stored ``retest`` > ``retest_params`` > probe ``replay`` > evidence chain."""
    test_id = str(finding.get("test_id") or finding.get("rule_id") or "")
    chain = list((finding.get("evidence_bundle") or {}).get("chain") or [])
    attack = next((s for s in reversed(chain) if s.get("label") == "attack"), None)
    if isinstance(finding.get("retest"), dict):
        return parse_record(finding["retest"])
    if isinstance(finding.get("retest_params"), dict):
        raw = finding["retest_params"]
        return parse_record({"test_id": test_id, "failing_request": _failing_request(attack), **raw})
    replay = finding.get("replay")
    if isinstance(replay, dict) and replay.get("kind"):
        attacker = replay.get("attacker", "secondary")
        keys = ("url", "collection_url", "method", "owner_id", "attacker_id", "base_url", "template")
        ident = {"owner": "primary" if attacker == "secondary" else "secondary", "attacker": attacker}
        if replay["kind"] == "unauth_read":
            ident = {"owner": "primary"}
        return parse_record({"test_id": test_id, "kind": replay["kind"],
                             "params": {k: replay[k] for k in keys if replay.get(k) is not None},
                             "identities": ident, "failing_request": _failing_request(attack),
                             "expected_safe": _expected_safe(replay["kind"], ident.get("attacker"))})
    kind = _TEST_ID_KIND.get(test_id)
    if kind is None:
        raise RetestError(f"no retest kind known for test_id {test_id!r}")
    derived = _from_chain(finding, kind)
    return parse_record({"test_id": test_id, "kind": kind, "failing_request": _failing_request(attack),
                         "expected_safe": _expected_safe(kind, derived["identities"].get("attacker")), **derived})
