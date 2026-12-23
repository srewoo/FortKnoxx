"""How much is known about a finding, in one word a reader can act on.

``proven``   the effect was seen: another user's data came back, a change was
             read back, a callback arrived, the provider accepted a key.
``tested``   a live request showed the behaviour, without such an effect.
``traced``   the code was followed: attacker input reaches the dangerous call,
             or the program calls the vulnerable function of a package.
``matched``  a rule or an advisory fits. Nobody has checked more than that.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

PROVEN, TESTED, TRACED, MATCHED = "proven", "tested", "traced", "matched"
# What the proof protocol's oracles see (engines/api_testing/proof.py).
_EFFECTS = frozenset({"marker", "read_back", "callback"})


def evidence_level(finding: Mapping[str, Any]) -> str:
    if finding.get("verified"):  # the provider of a leaked key was asked
        return PROVEN
    outcome = finding.get("proof_outcome")
    if outcome == "confirmed":
        return PROVEN if finding.get("proof_kind") in _EFFECTS else TESTED
    if outcome is None and finding.get("runtime_verified"):
        return TESTED
    if (finding.get("dataflow") or {}).get("status") == "confirmed" or finding.get("reachable") is True:
        return TRACED
    return MATCHED
