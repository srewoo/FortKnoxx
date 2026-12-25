"""TruffleHog output in its real shape (3.91): one JSON object per line, location under Git."""

from __future__ import annotations

import json
import subprocess

import pytest

from engines.triage.secret_tier import grade_secrets
from scanners import trufflehog_scanner
from scanners.trufflehog_scanner import TruffleHogScanner
from utils import scanner_proc

SECRET = "q7Zp9Lk2" + "Vx4Rt8Wm1Nc"


def _row(name, line, **extra):
    where = {"commit": "c", "file": name, "email": "t <t@example.com>", "timestamp": "t", "line": line}
    return json.dumps(
        {
            "SourceMetadata": {"Data": {"Git": where}},
            "DetectorName": "URI",
            "Verified": False,
            "Raw": f"{SECRET}{line}",
            **extra,
        }
    )


@pytest.fixture
def scan(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(trufflehog_scanner, "fetch_history", lambda _: None)

    async def run(stdout="", code=0, error=None):
        def fake(cmd, **_):
            if error:
                raise error
            return subprocess.CompletedProcess(cmd, code, stdout, "boom")

        monkeypatch.setattr(scanner_proc, "run", fake)
        scanner = TruffleHogScanner()
        scanner.trufflehog_path = "trufflehog"
        return await scanner.scan(str(tmp_path))

    return run


@pytest.mark.asyncio
@pytest.mark.parametrize("count", [0, 1, 2, 50])
async def test_every_secret_is_reported_with_its_line(scan, tmp_path, count):
    for n in range(count):
        (tmp_path / f"{n}.py").write_text("\n" * n + f"k = '{SECRET}{n + 1}'\n")
    found = await scan("".join(_row(f"{n}.py", n + 1) + "\n" for n in range(count)))
    assert [(f["file_path"], f["line_start"]) for f in found] == [(f"{n}.py", n + 1) for n in range(count)]


@pytest.mark.asyncio
async def test_the_same_secret_in_many_commits_is_one_finding(scan):
    found = await scan("\n".join([_row("a.py", 1)] * 5))
    assert len(found) == 1 and found[0]["in_history"]
    assert SECRET not in json.dumps(found)


@pytest.mark.asyncio
async def test_a_bad_line_does_not_hide_the_others(scan):
    assert len(await scan(f"{_row('a.py', 1)}\nnot json\n{_row('b.py', 2)}\n")) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcome", [{"code": 1}, {"error": subprocess.TimeoutExpired("trufflehog", 1)}, {"stdout": "not json\n"}]
)
async def test_failure_is_not_a_clean_result(scan, outcome):
    with pytest.raises(RuntimeError, match="TruffleHog"):
        await scan(**outcome)


@pytest.mark.asyncio
async def test_rejected_and_unchecked_keys_are_graded_differently(scan, tmp_path):
    (tmp_path / "a.py").write_text("".join(f"k = '{SECRET}{n}'\n" for n in (1, 2, 3)))
    rows = [
        _row("a.py", 1),
        _row("a.py", 2, VerificationError="dial tcp: no such host"),
        _row("a.py", 3, Verified=True),
    ]
    found = await scan("\n".join(rows))
    grade_secrets(found, str(tmp_path))
    assert [(f["severity"], bool(f.get("review_hint"))) for f in found] == [
        ("medium", True),
        ("high", False),
        ("critical", False),
    ]
