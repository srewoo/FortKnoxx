"""Cross-role / multi-step agent planner combining compound chains + adversarial verification."""

from __future__ import annotations

from typing import Any

from engines.triage.adversarial_verifier import adversarial_verify_findings
from services.attack_chain import correlate_attack_chains


class MultiStepAttackPlanner:
    """Plans and executes multi-step, non-destructive compound vulnerability verification."""

    def build_plan(
        self,
        *,
        findings: list[dict[str, Any]],
        discovered_endpoints: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        chains = correlate_attack_chains(findings, discovered_endpoints=discovered_endpoints)
        steps: list[dict[str, Any]] = []

        if chains:
            steps.append(
                {
                    "step": 1,
                    "action": "adversarial_verify_chain_nodes",
                    "description": f"Adversarially verify {len(chains)} correlated attack chain(s).",
                    "chain_ids": [c["chain_id"] for c in chains],
                }
            )
        if (discovered_endpoints or {}).get("graphql_urls"):
            steps.append(
                {
                    "step": len(steps) + 1,
                    "action": "verify_graphql_authz",
                    "description": "Verify GraphQL endpoints with multi-role replay.",
                    "targets": discovered_endpoints["graphql_urls"],
                }
            )
        if (discovered_endpoints or {}).get("openapi_urls"):
            steps.append(
                {
                    "step": len(steps) + 1,
                    "action": "verify_openapi_contracts",
                    "description": "Run non-destructive OpenAPI contract checks.",
                    "targets": discovered_endpoints["openapi_urls"],
                }
            )

        return {"chains": chains, "planned_steps": steps}

    async def execute_plan(
        self,
        *,
        findings: list[dict[str, Any]],
        discovered_endpoints: dict[str, Any] | None = None,
        db: Any = None,
        orchestrator: Any = None,
    ) -> dict[str, Any]:
        plan = self.build_plan(findings=findings, discovered_endpoints=discovered_endpoints)
        verified_findings = await adversarial_verify_findings(
            findings,
            db=db,
            orchestrator=orchestrator,
        )
        verified_count = sum(
            1
            for f in verified_findings
            if (f.get("adversarial_triage") or {}).get("verdict") == "verified"
        )
        return {
            "chains": plan["chains"],
            "planned_steps": plan["planned_steps"],
            "verified_candidates": verified_count,
            "findings": verified_findings,
        }
