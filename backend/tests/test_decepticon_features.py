"""Tests for Decepticon-inspired features: repo attack graph, specialist containers, onboard CLI, agent planner."""

from __future__ import annotations

import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from cli.onboard import main as onboard_main
from engines.triage.agent_planner import MultiStepAttackPlanner
from services.attack_chain import correlate_repo_attack_graph
from services.specialist_containers import SpecialistContainerManager


class _MemCol:
    def __init__(self, docs=None) -> None:
        self.docs: list[dict[str, Any]] = list(docs or [])

    def find(self, query=None, projection=None):
        docs = [dict(d) for d in self.docs]

        class _Cursor:
            async def to_list(self, _n=100):
                return docs

        return _Cursor()


@pytest.mark.asyncio
async def test_correlate_repo_attack_graph_links_static_and_dast():
    db = SimpleNamespace(
        vulnerabilities=_MemCol(
            [
                {"id": "v1", "repo_id": "r1", "detected_by": "Gitleaks", "category": "secret", "title": "JWT signing key in git", "cwe": "CWE-798"},
                {"id": "v2", "repo_id": "r1", "detected_by": "MultiRoleProber", "category": "unauthenticated-access", "title": "Unauth admin API", "cwe": "CWE-306"},
            ]
        ),
        scans=_MemCol(
            [
                {"id": "s1", "repo_id": "r1", "discovered_endpoints": {"graphql_urls": ["https://app.example/graphql"]}},
            ]
        ),
    )
    graph = await correlate_repo_attack_graph(db, "r1")
    assert graph["total_findings"] == 2
    assert len(graph["nodes"]) == 2
    assert len(graph["chains"]) >= 1
    assert graph["chains"][0]["chain_risk"] == "critical"


def test_specialist_container_manager_builds_hardened_cmd():
    captured: list[list[str]] = []

    def fake_runner(cmd, **kwargs):
        captured.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    mgr = SpecialistContainerManager(runner=fake_runner)
    res = mgr.spawn("zap", extra_args=["zap.sh", "-cmd"], volume_mounts=[("/tmp/out", "/zap/wrk", False)])
    assert res["returncode"] == 0
    cmd = captured[0]
    assert "--read-only" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges:true" in cmd
    assert "ghcr.io/zaproxy/zaproxy:stable" in cmd


def test_onboard_cli_writes_0600_env(tmp_path: Path):
    env_path = tmp_path / ".env"
    rc = onboard_main(
        [
            "--non-interactive",
            "--provider",
            "openrouter",
            "--model",
            "anthropic/claude-3.5-sonnet",
            "--api-key",
            "sk-or-test",
            "--env-file",
            str(env_path),
        ]
    )
    assert rc == 0
    text = env_path.read_text()
    assert "FORTKNOXX_LLM_PROVIDER=openrouter" in text
    assert "OPENROUTER_API_KEY=sk-or-test" in text
    assert "FORTKNOXX_PAT=fk_pat_" in text
    assert "JWT_SECRET_KEY=" in text
    assert "ENCRYPTION_MASTER_KEY=" in text
    mode = stat.S_IMODE(env_path.stat().st_mode)
    assert mode == 0o600


@pytest.mark.asyncio
async def test_multi_step_agent_planner_executes_with_adversarial_verifier():
    async def fake_generate(**kwargs):
        return '{"verdict": "verified", "confidence": 0.94, "reason": "Confirmed unauth path"}'

    orch = SimpleNamespace(generate_completion=fake_generate)
    planner = MultiStepAttackPlanner()
    findings = [
        {
            "id": "v1",
            "severity": "high",
            "category": "cors-reflection",
            "title": "CORS reflection",
            "cwe": "CWE-942",
            "triage": {"verdict": "true_positive"},
        },
        {
            "id": "v2",
            "severity": "high",
            "category": "unauthenticated-access",
            "title": "Unauth endpoint",
            "cwe": "CWE-306",
            "triage": {"verdict": "true_positive"},
        },
    ]
    out = await planner.execute_plan(
        findings=findings,
        discovered_endpoints={"graphql_urls": ["https://app.example/graphql"]},
        orchestrator=orch,
    )
    assert len(out["chains"]) >= 1
    assert len(out["planned_steps"]) >= 2
    assert out["verified_candidates"] == 2
