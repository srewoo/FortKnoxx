"""Tests for Cloudflare Separation Rule adversarial verifier."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from engines.triage.adversarial_verifier import adversarial_verify_findings


def _candidate(**overrides):
    base = {
        "id": "v-1",
        "fingerprint": "fp-1",
        "file_path": "app/api/users.py",
        "line_start": 42,
        "severity": "high",
        "cwe": "CWE-89",
        "title": "SQL Injection",
        "code": "cursor.execute('SELECT * FROM u WHERE id=' + uid)",
        "triage": {
            "verdict": "true_positive",
            "confidence": 0.9,
            "reason": "SECRET_PRIOR_TRIAGE_REASONING_SHOULD_NOT_LEAK",
            "cached": False,
        },
    }
    base.update(overrides)
    return base


class TestAdversarialVerifier:
    @pytest.mark.asyncio
    async def test_skips_cleanly_when_orchestrator_is_none(self):
        findings = [_candidate()]
        out = await adversarial_verify_findings(findings, db=None, orchestrator=None)
        assert len(out) == 1
        assert out[0]["adversarial_triage"]["verdict"] == "needs_validation"

    @pytest.mark.asyncio
    async def test_separation_rule_excludes_prior_triage_reasoning(self):
        captured_prompts: list[str] = []

        async def _fake_generate(*, prompt: str, system_prompt: str = "", **kwargs):
            captured_prompts.append(prompt)
            return '{"verdict": "verified", "confidence": 0.95, "reason": "No sanitizer on request param"}'

        orchestrator = SimpleNamespace(generate=_fake_generate)
        findings = [_candidate()]
        out = await adversarial_verify_findings(findings, db=None, orchestrator=orchestrator)

        assert len(captured_prompts) == 1
        assert "SECRET_PRIOR_TRIAGE_REASONING_SHOULD_NOT_LEAK" not in captured_prompts[0]
        assert out[0]["adversarial_triage"]["verdict"] == "verified"

    @pytest.mark.asyncio
    async def test_disproved_finding_is_kept_and_annotated_not_deleted(self):
        async def _fake_generate(**kwargs):
            return '{"verdict": "disproved", "confidence": 0.88, "reason": "Parameterized query used"}'

        orchestrator = SimpleNamespace(generate=_fake_generate)
        findings = [_candidate()]
        out = await adversarial_verify_findings(findings, db=None, orchestrator=orchestrator)

        assert len(out) == 1
        assert out[0]["adversarial_triage"]["verdict"] == "disproved"
        assert "Parameterized" in out[0]["adversarial_triage"]["reason"]

    @pytest.mark.asyncio
    async def test_caches_adversarial_verdict_in_db(self):
        cached_doc = {
            "fingerprint": "fp-1",
            "adversarial_verdict": "verified",
            "adversarial_confidence": 0.92,
            "adversarial_reason": "Cached proof",
        }
        cache_col = SimpleNamespace(
            find_one=AsyncMock(return_value=cached_doc),
            update_one=AsyncMock(),
        )
        db = SimpleNamespace(triage_cache=cache_col)
        orchestrator = SimpleNamespace(generate=AsyncMock())

        out = await adversarial_verify_findings([_candidate()], db=db, orchestrator=orchestrator)
        assert out[0]["adversarial_triage"]["verdict"] == "verified"
        assert out[0]["adversarial_triage"]["cached"] is True
        orchestrator.generate.assert_not_called()
