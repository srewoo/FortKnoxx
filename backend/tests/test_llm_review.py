"""The LLM review may demote a finding; it never deletes one and never sees a secret."""

from __future__ import annotations

import json

import pytest

from auth.principal import tenant_key
from services.scan_pipeline import llm_review as review
from services.scan_pipeline.llm_review import llm_review, mask_secrets

RANDOM = "q7Zp9Lk2" + "Vx4Rt8Wm1Nc6"


class Orchestrator:
    def __init__(self, *answers, available=True):
        self.answers, self.available, self.prompts = list(answers), available, []

    async def get_available_providers(self):
        return {"custom": self.available}

    def is_provider_available(self, _):
        return self.available

    async def generate_completion(self, *, messages, **_):
        self.prompts.append(messages[0]["content"])
        answer = self.answers.pop(0) if self.answers else {"verdict": "needs_context"}
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, str) else json.dumps(answer)


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "a.go").write_text(f'key := "{RANDOM}"\nrun(cmd)\n')
    return tmp_path


def _finding(**extra):
    base = {"file_path": "a.go", "line_start": 2, "cwe": "CWE-78", "severity": "medium", "title": "exec"}
    return {**base, "category": "injection", "fingerprint": "f1", **extra}


FP = {"verdict": "likely_fp", "confidence": 0.9, "reason": "constant"}


@pytest.mark.asyncio
async def test_false_positive_is_demoted_with_the_reason(repo):
    finding, llm = _finding(), Orchestrator(FP)
    counts = await llm_review([finding], str(repo), None, llm)
    assert counts["demoted"] == 1
    assert finding["review_hint"] == "AI review: constant" and finding["review_source"] == "llm"
    assert "run(cmd)" in llm.prompts[0] and RANDOM not in llm.prompts[0]
    assert "code" not in finding


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra",
    [
        {"cwe": "CWE-798"},
        {"category": "vulnerable-dependency"},
        {"triage_status": "confirmed"},
        {"dataflow": {"status": "confirmed"}},
        {"runtime_verified": True},
        {"file_path": "../outside.go"},
    ],
)
async def test_never_asked_about(repo, extra):
    llm = Orchestrator(FP)
    await llm_review([_finding(**extra)], str(repo), None, llm)
    assert llm.prompts == []


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [{**FP, "confidence": 0.5}, "not json", RuntimeError("down")])
async def test_unsure_or_broken_answers_change_nothing(repo, answer):
    finding = _finding()
    await llm_review([finding], str(repo), None, Orchestrator(answer))
    assert "review_hint" not in finding


@pytest.mark.asyncio
async def test_off_limited_or_without_provider(repo, monkeypatch):
    many = [_finding(fingerprint=str(n), severity=s) for n, s in enumerate(("low", "medium", "medium"))]
    monkeypatch.setenv("FORTKNOXX_TRIAGE_MAX_FINDINGS", "2")
    llm = Orchestrator()
    assert (await llm_review(many, str(repo), None, llm))["reviewed"] == 2
    assert all("severity: low" not in p for p in llm.prompts)
    assert (await llm_review(many, str(repo), None, Orchestrator(available=False)))["reviewed"] == 0
    monkeypatch.setenv("FORTKNOXX_TRIAGE", "0")
    assert (await llm_review(many, str(repo), None, Orchestrator()))["reviewed"] == 0


class Cache:
    """triage_cache with verdicts for the given fingerprints."""

    def __init__(self, *known):
        self.known = [tenant_key(k) for k in known]
        self.triage_cache = self

    def find(self, query, _projection):
        self.found = [{"_id": i} for i in query["_id"]["$in"] if i in self.known]
        return self

    async def to_list(self, _):
        return self.found


@pytest.mark.asyncio
async def test_earlier_verdicts_do_not_use_up_the_budget(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_TRIAGE_MAX_FINDINGS", "1")
    found = [_finding(fingerprint=n) for n in "abcd"]
    answered = await review._answered(found, Cache("b", "d"))
    assert answered == {"b", "d"}
    assert [f["fingerprint"] for f in review._candidates(found, answered)] == ["a", "b", "d"]


def test_masking_keeps_code_readable():
    text = f'client := NewClientWithVeryLongName("{RANDOM}")'
    assert mask_secrets(text) == 'client := NewClientWithVeryLongName("[masked]")'


@pytest.mark.asyncio
async def test_a_verdict_does_not_outlive_the_code_it_was_about(repo):
    keys = []
    for text in ("run(cmd)", "run(cmd)", "run(input)"):
        (repo / "a.go").write_text(f"\n{text}\n")
        finding = _finding()
        [loaded] = review._load_code([finding], str(repo))
        keys.append(loaded["fingerprint"])
        review._unload([loaded])
        assert finding == _finding()
    assert keys[0] == keys[1] != keys[2]


@pytest.mark.parametrize(
    ("severity", "confidence", "demoted"),
    [("critical", 1.0, False), ("high", 0.8, False), ("high", 0.95, False), ("medium", 0.8, True)],
)
def test_the_more_serious_the_surer_the_model_must_be(severity, confidence, demoted):
    finding = _finding(severity=severity, triage={"verdict": "likely_fp", "confidence": confidence})
    assert review._demote(finding) is demoted


@pytest.mark.parametrize(
    "line",
    [
        'password = "hunter2"',
        "db_passwd: 'hunter2'",
        'os.environ["DB_PASSWORD"] = "hunter2"',
        "12: DB_PASSWORD=hunter2",
        'if token == "hunter2":',
        "url = postgres://app:hunter2@db.corp/x",
    ],
)
def test_short_passwords_are_masked_too(line):
    assert "hunter2" not in mask_secrets(line) and "[masked]" in mask_secrets(line)


@pytest.mark.parametrize(
    "line", ["1: token = request.args.get(name)", 'run("ls", path)', "3: secret: ${SECRET}"]
)
def test_ordinary_code_is_left_alone(line):
    assert mask_secrets(line) == line
