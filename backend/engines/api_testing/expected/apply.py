"""What a scan hands the access runner: the active declaration, or none, and the route leads."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from engines.api_testing.expected import leads as leads_mod
from engines.api_testing.expected.decide import Actor
from engines.api_testing.expected.judge import Judged, judge
from engines.api_testing.expected.leads import Lead
from engines.api_testing.expected.model import AccessPolicy
from engines.api_testing.proof import ProofResult, ProofTest


def seats(sessions: dict[str, Any]) -> dict[str, Actor]:
    """Each seat of the scan with the role and tenant its saved test user was given."""
    out = {}
    for seat, session in sessions.items():
        who = session.identity
        role = "anonymous" if seat == "anonymous" else (who.declared_role or who.role or "user")
        out[seat] = Actor(role, who.app_tenant, seat)
    return out


@dataclass
class Declared:
    """``policy`` None: nothing is declared; results are recorded and nothing changes."""

    policy: AccessPolicy | None
    number: int | None
    routes: list[tuple[str, str]] = field(default_factory=list)
    leads: list[Lead] = field(default_factory=list)
    added_back: int = 0

    def add_back(self, cut: list[ProofTest]) -> list[ProofTest]:
        """Tests the cap dropped that try an unguarded route are run after all."""
        kept = leads_mod.add_back(self.leads, cut)
        self.added_back = len(kept)
        return kept

    def judge(self, results: list[ProofResult], sessions: dict[str, Any]) -> Judged:
        judged = judge(self.policy, self.number, results, seats(sessions), self.routes)
        judged.summary["route_leads"] = leads_mod.report(self.leads, results, self.added_back)
        return judged
