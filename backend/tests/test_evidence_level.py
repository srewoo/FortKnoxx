"""The evidence level never claims more than was seen."""

from __future__ import annotations

import pytest

from engines.triage.evidence_level import evidence_level
from services.finding_shape import complete_finding


@pytest.mark.parametrize(
    ("finding", "level"),
    [
        ({}, "matched"),
        ({"dataflow": {"status": "unknown"}}, "matched"),
        ({"dataflow": {"status": "confirmed"}}, "traced"),
        ({"reachable": True}, "traced"),
        ({"reachable": False}, "matched"),
        ({"runtime_verified": True}, "tested"),
        ({"runtime_verified": True, "proof_outcome": "confirmed", "proof_kind": "signature"}, "tested"),
        ({"runtime_verified": True, "proof_outcome": "confirmed"}, "tested"),  # stored before the kind was
        ({"runtime_verified": True, "proof_outcome": "confirmed", "proof_kind": "read_back"}, "proven"),
        ({"proof_outcome": "likely", "proof_kind": "read_back"}, "matched"),
        ({"verified": True}, "proven"),
        ({"verified": False}, "matched"),
    ],
)
def test_level(finding, level):
    assert evidence_level(finding) == level
    assert complete_finding({**finding, "evidence_level": "proven"})["evidence_level"] == level
