"""A rule that hides findings must be narrow, explained and temporary."""

from __future__ import annotations

import datetime as dt
import os

import pytest

from engines.triage.ignore import apply_ignore_rules

TODAY = dt.date.today()
SOON = (TODAY + dt.timedelta(days=30)).isoformat()
FINDING = {"fingerprint": "abc", "cwe_family": "xss", "file_path": "src/a.js", "severity": "critical"}


def _apply(tmp_path, text: str):
    folder = tmp_path / ".fortknoxx"
    folder.mkdir(exist_ok=True)
    (folder / "ignore.yml").write_text(text)
    return apply_ignore_rules([dict(FINDING)], str(tmp_path))


def _rule(**fields) -> str:
    return "rules:\n  - {" + ", ".join(f"{k}: {v}" for k, v in fields.items()) + "}\n"


FAMILY = {"cwe_family": "xss", "path_glob": "'src/**'", "justification": "ok", "expires_at": SOON}


def test_a_complete_family_rule_applies(tmp_path):
    kept, meta = _apply(tmp_path, _rule(**FAMILY))
    assert not kept and len(meta["suppressed"]) == 1 and not meta["invalid"]


@pytest.mark.parametrize(
    ("change", "word"),
    [
        ({"justification": None}, "reason"),
        ({"justification": "'  '"}, "reason"),
        ({"expires_at": None}, "expires_at"),
        ({"expires_at": (TODAY + dt.timedelta(days=366)).isoformat()}, "365"),
        ({"expires_at": "2026-13-45"}, "expires_at"),
        ({"expires_at": "someday"}, "expires_at"),
        ({"path_glob": None}, "path_glob"),
        ({"path_glob": "'**'"}, "path_glob"),
        ({"path_glob": "'**/*'"}, "path_glob"),
        ({"path_glob": "'[!~]*'"}, "path_glob"),
        ({"path_glob": "[a, b]"}, "path_glob"),
        ({"cwe_family": "[xss]"}, "cwe_family"),
    ],
)
def test_a_broad_or_broken_family_rule_is_rejected(tmp_path, change, word):
    fields = {k: v for k, v in {**FAMILY, **change}.items() if v is not None}
    kept, meta = _apply(tmp_path, _rule(**fields))
    assert len(kept) == 1 and not meta["suppressed"]
    assert word in meta["invalid"][0]


def test_a_fingerprint_rule_needs_a_reason(tmp_path):
    kept, meta = _apply(tmp_path, _rule(fingerprint="abc"))
    assert len(kept) == 1 and "reason" in meta["invalid"][0]
    kept, meta = _apply(tmp_path, _rule(fingerprint="abc", reason="checked"))
    assert not kept and not meta["invalid"]


def test_one_bad_rule_does_not_stop_the_others(tmp_path):
    text = "rules:\n  - just text\n  - {cwe_family: xss}\n  - {fingerprint: abc, justification: ok}\n"
    kept, meta = _apply(tmp_path, text)
    assert not kept and len(meta["invalid"]) == 2
    assert meta["invalid"][0].startswith("rule 1") and meta["invalid"][1].startswith("rule 2")


@pytest.mark.parametrize(
    "text",
    ["- a\n- b\n", "just a string\n", "42\n", "rules: 5\n", "rules: {a: b}\n", "a: [\n",
     "[" * 5000, "rules:\n  - {fingerprint: abc, justification: ok, expires_at: [1]}\n",
     "rules: !!bool abc\n", "rules: !!int \"\"\n", "rules: !!float \"\"\n"],
)  # fmt: skip
def test_a_broken_file_is_reported_and_never_crashes(tmp_path, text):
    kept, meta = _apply(tmp_path, text)
    assert len(kept) == 1 and meta["invalid"]


@pytest.mark.parametrize("linked", [".fortknoxx", ".fortknoxx/ignore.yml"])
def test_a_link_is_never_followed(tmp_path, linked):
    real = tmp_path / "real"
    real.mkdir()
    (real / "ignore.yml").write_text(_rule(**FAMILY))
    if linked == ".fortknoxx":
        os.symlink("real", tmp_path / linked)
    else:
        (tmp_path / ".fortknoxx").mkdir()
        os.symlink("../real/ignore.yml", tmp_path / linked)
    kept, meta = apply_ignore_rules([dict(FINDING)], str(tmp_path))
    assert len(kept) == 1 and "link" in meta["invalid"][0]


def test_no_file_means_nothing_to_report(tmp_path):
    kept, meta = apply_ignore_rules([dict(FINDING)], str(tmp_path))
    assert len(kept) == 1 and meta == {"suppressed": [], "expired_rules": [], "invalid": []}


def _bomb(levels: int) -> str:
    lines = ["a0: &a0 {k: v}"]
    lines += [f"a{n}: &a{n} {{<<: [*a{n - 1}, *a{n - 1}]}}" for n in range(1, levels)]
    return "\n".join([*lines, "rules: []", ""])


def test_repeating_a_part_of_the_file_is_refused_at_once(tmp_path):
    """Merge keys over aliases take exponential time to read: a minute or more from 28 levels."""
    kept, meta = _apply(tmp_path, _bomb(22))
    assert len(kept) == 1 and "alias" in meta["invalid"][0]
