"""Evidence check on LLM verdicts and fix diffs (PRD Part II task 1.4)."""

from __future__ import annotations

import json

import pytest

from engines.triage import llm_evidence
from engines.triage.adversarial_verifier import _parse_adversarial_verdict
from engines.triage.llm_evidence import check_citation, check_diff_scope, enforce_llm_evidence
from engines.triage.llm_triage import _parse_verdict

SOURCE = [
    "import sqlite3",
    "",
    "def get_user(conn, uid):",
    "    query = \"SELECT * FROM users WHERE id=\" + uid",
    "    return conn.execute(query).fetchone()",
]


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "users.py").write_text("\n".join(SOURCE) + "\n")
    (tmp_path / "big.py").write_text("x = 1\n" * 400)
    return tmp_path


def _ev(**kw):
    base = {"file": "app/users.py", "line_start": 4, "line_end": 5,
            "quote": 'query = "SELECT * FROM users WHERE id=" + uid'}
    return {**base, **kw}


def test_should_accept_verbatim_quote_with_different_whitespace(repo):
    assert check_citation(str(repo), _ev(quote='query  =  "SELECT * FROM users WHERE id="\n + uid')) is None


@pytest.mark.parametrize(("evidence", "reason"), [
    (None, "no evidence cited"),
    (_ev(file="app/missing.py"), "does not exist"),
    (_ev(file="../../etc/passwd"), "does not exist"),
    (_ev(line_start=4, line_end=99), "invalid line range"),
    (_ev(line_start=0, line_end=2), "invalid line range"),
    (_ev(line_start=5, line_end=4), "invalid line range"),
    (_ev(quote="cursor.execute(sql % params)"), "quote not found"),
    (_ev(line_start=1, line_end=2), "quote not found"),  # real code, wrong lines
    (_ev(quote="uid"), "too short"),
    (_ev(line_start="four"), "no usable line numbers"),
])
def test_should_reject_bad_citations(repo, evidence, reason):
    assert reason in check_citation(str(repo), evidence)


def test_should_reject_range_over_160_lines(repo):
    ev = {"file": "big.py", "line_start": 1, "line_end": 161, "quote": "x = 1"}
    assert "max 160" in check_citation(str(repo), ev)


def _finding(stage: str, verdict: str, evidence=None) -> dict:
    v = {"verdict": verdict, "confidence": 0.95, "reason": "r"}
    if evidence is not None:
        v["evidence"] = evidence
    return {"id": "f1", stage: v}


def test_should_downgrade_true_positive_with_fabricated_quote(repo):
    f = _finding("triage", "true_positive", _ev(quote="eval(request.args['q'])"))
    assert enforce_llm_evidence([f], str(repo)) == 1
    assert f["triage"]["verdict"] == "needs_context"
    assert f["triage"]["original_verdict"] == "true_positive"
    assert f["triage"]["confidence"] <= 0.5
    assert f["triage"]["evidence_check"]["status"] == "failed"


def test_should_leave_true_positive_with_correct_quote_unchanged(repo):
    f = _finding("triage", "true_positive", _ev())
    assert enforce_llm_evidence([f], str(repo)) == 0
    assert f["triage"]["verdict"] == "true_positive" and f["triage"]["confidence"] == 0.95
    assert f["triage"]["evidence_check"] == {"status": "passed"}


def test_should_downgrade_adversarial_verified_without_evidence(repo):
    f = _finding("adversarial_triage", "verified")
    enforce_llm_evidence([f], str(repo))
    assert f["adversarial_triage"]["verdict"] == "needs_validation"


def test_should_not_check_verdicts_that_lower_confidence(repo):
    findings = [_finding("triage", "likely_fp"), _finding("adversarial_triage", "disproved")]
    assert enforce_llm_evidence(findings, str(repo)) == 0
    assert "evidence_check" not in findings[0]["triage"]


def test_should_skip_check_when_rolled_back(repo, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_LLM_EVIDENCE_CHECK", "0")
    f = _finding("triage", "true_positive")
    assert enforce_llm_evidence([f], str(repo)) == 0
    assert f["triage"]["verdict"] == "true_positive"
    assert llm_evidence.enabled() is False


def test_should_keep_evidence_when_parsing_model_output():
    raw = json.dumps({"verdict": "true_positive", "confidence": 0.9, "reason": "r", "evidence": _ev()})
    assert _parse_verdict(raw)["evidence"]["line_start"] == 4
    raw = json.dumps({"verdict": "verified", "confidence": 0.9, "reason": "r",
                      "evidence": {"file": "a.py", "line_start": "x"}})
    assert "evidence" not in _parse_adversarial_verdict(raw)  # malformed → dropped → check fails later


# ---- autofix diff scope ---------------------------------------------------

def _diff(path: str, old_len: int = 1, new_len: int = 1) -> str:
    return f"--- a/{path}\n+++ b/{path}\n@@ -4,{old_len} +4,{new_len} @@\n-a\n+b\n"


def test_should_accept_diff_touching_only_the_finding_file():
    assert check_diff_scope(_diff("app/users.py"), "app/users.py") is None
    assert check_diff_scope(_diff("app/users.py"), "/app/users.py") is None


def test_should_reject_diff_that_edits_another_file():
    diff = _diff("app/users.py") + _diff(".github/workflows/ci.yml")
    assert ".github/workflows/ci.yml" in check_diff_scope(diff, "app/users.py")


def test_should_reject_oversized_hunk_and_fileless_diff():
    assert "exceeds 160" in check_diff_scope(_diff("app/users.py", 10, 200), "app/users.py")
    assert check_diff_scope("@@ -1 +1 @@\n-a\n+b\n", "app/users.py") == "diff names no file"


def test_should_re_ask_llm_for_cached_true_positive_without_evidence():
    """A verdict cached before citations existed must not be downgraded forever."""
    import asyncio
    from types import SimpleNamespace

    from engines.triage.llm_triage import triage_findings

    class _Col:
        async def find_one(self, _q):
            return {"_id": "fp", "verdict": "true_positive", "confidence": 0.9, "reason": "old"}

        async def update_one(self, *_a, **_k):
            return None

    calls = []

    async def gen(**_kw):
        calls.append(1)
        return json.dumps({"verdict": "true_positive", "confidence": 0.9, "reason": "r", "evidence": _ev()})

    orch = SimpleNamespace(is_provider_available=lambda _p: True, generate_completion=gen)
    findings = [{"fingerprint": "fp"}]
    asyncio.run(triage_findings(findings, db={"triage_cache": _Col()}, orchestrator=orch))
    assert calls == [1]
    assert findings[0]["triage"]["evidence"]["line_start"] == 4
