"""A person's decision stays with the flaw it was made about, also when lines move."""

from __future__ import annotations

import pytest

from engines.triage.identity import finding_identity, set_identities
from tests.triage_support import database, offline, run_refine, sqli  # noqa: F401 - fixture

pytestmark = pytest.mark.usefixtures("offline")

BODY = "    y = 1\n    z = 2\n    run(x)\n    c = 3\n    d = 4\n\n\n"
TWINS = "def a(x):\n" + BODY + "def b(x):\n" + BODY
HEADER = "# h\n" * 8


async def _dismiss(db, finding):
    await db.vulnerabilities.insert_one(
        {**finding, "scan_id": "old", "triage_status": "false_positive", "triage_updated_at": "2026-01-01"}
    )


async def _statuses(tmp_path, source, findings, db):
    (tmp_path / "app.py").write_text(source)
    refined = await run_refine(tmp_path, findings, db)
    found = [*refined.vulnerabilities, *refined.review_findings]
    return {f["line_start"]: f.get("triage_status") for f in found}


@pytest.mark.asyncio
async def test_a_dismissal_does_not_move_to_the_twin_above(tmp_path):
    db = database()
    (tmp_path / "app.py").write_text(TWINS)
    first = await run_refine(tmp_path, [sqli(4), sqli(12)], db)
    await _dismiss(db, next(f for f in first.vulnerabilities if f["line_start"] == 12))
    # eight new lines: a() now sits where b() was
    assert await _statuses(tmp_path, HEADER + TWINS, [sqli(12), sqli(20)], db) == {
        12: None,
        20: "false_positive",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("snippet", ['cur.execute("select " + a)', ""])
async def test_two_rules_on_one_line_keep_their_decisions_when_lines_move(tmp_path, snippet):
    source = "x = 0\n" * 30 + 'cur.execute("select " + a)\ny = 1\n'

    def pair(line):
        return [
            sqli(line, category="python.rule-one", code_snippet=snippet),
            sqli(line, id="b", category="python.rule-two", title="other", code_snippet=snippet),
        ]

    db = database()
    (tmp_path / "app.py").write_text(source)
    first = await run_refine(tmp_path, pair(31), db)
    for finding in first.vulnerabilities:
        await _dismiss(db, finding)
    assert await _statuses(tmp_path, "import os\n" + source, pair(32), db) == {32: "false_positive"}


@pytest.mark.asyncio
async def test_twins_inside_one_function_lose_the_decision_when_the_function_changes(tmp_path):
    block = "    y = 1\n    z = 2\n    run(x)\n    c = 3\n    d = 4\n"
    source = "def a(x):\n" + block + block
    db = database()
    (tmp_path / "app.py").write_text(source)
    first = await run_refine(tmp_path, [sqli(4), sqli(9)], db)
    await _dismiss(db, next(f for f in first.vulnerabilities if f["line_start"] == 9))
    assert await _statuses(tmp_path, "import os\n" + source, [sqli(5), sqli(10)], db) == {
        5: None,
        10: "false_positive",
    }
    # five lines added inside: the first twin moves to the second one's old place
    grown = source.replace("def a(x):\n", "def a(x):\n" + "    log()\n" * 5)
    assert set((await _statuses(tmp_path, grown, [sqli(9), sqli(14)], db)).values()) == {None}


def test_twins_nothing_tells_apart_have_stable_distinct_identities(tmp_path):
    (tmp_path / "app.py").write_text(("def a(x):\n" + BODY) * 3)

    def prints(*lines):
        found = [sqli(line) for line in lines]
        set_identities(found, str(tmp_path))
        return [f["fingerprint"] for f in found]

    pair = prints(4, 12)
    assert len(set(pair)) == 2 and prints(4, 12) == pair and prints(12, 4) == pair[::-1]
    assert not set(pair) & set(prints(4, 12, 20))  # another copy: nobody knows which one was meant


async def _decide_all(db, findings):
    for finding in findings:
        await _dismiss(db, finding)


def _found(refined):
    return [*refined.vulnerabilities, *refined.review_findings]  # a dismissed one is held for review


def _rules(line, *names):
    return [sqli(line, id=name, category=f"python.{name}", title=name) for name in names]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "before, after", [(("one",), ("one", "two")), (("one", "two"), ("one",))], ids=["second", "gone"]
)
async def test_a_look_alike_appearing_or_going_keeps_the_decision(tmp_path, before, after):
    db = database()
    source = "x = 0\n" * 10 + "run(a)\ny = 1\n"
    (tmp_path / "app.py").write_text(source)
    first = await run_refine(tmp_path, _rules(11, *before), db)
    await _decide_all(db, [f for f in _found(first) if f["title"] == "one"])
    refined = await run_refine(tmp_path, _rules(11, *after), db)
    statuses = {f["title"]: f.get("triage_status") for f in _found(refined)}
    assert statuses == {name: "false_positive" if name == "one" else None for name in after}


@pytest.mark.asyncio
async def test_a_dismissed_twin_stays_dismissed_when_the_other_function_is_fixed(tmp_path):
    db = database()
    (tmp_path / "app.py").write_text(TWINS)
    first = await run_refine(tmp_path, [sqli(4), sqli(12)], db)
    await _decide_all(db, [f for f in first.vulnerabilities if f["line_start"] == 12])
    fixed = TWINS.replace("run(x)", "safe(x)", 1)
    assert await _statuses(tmp_path, fixed, [sqli(12)], db) == {12: "false_positive"}


@pytest.mark.asyncio
async def test_top_level_twins_keep_decisions_when_an_import_is_added(tmp_path):
    window = "a = 1\nb = 2\nrun(x)\nc = 3\nd = 4\n"
    source = window + "mid = 0\nmid2 = 0\n" + window
    db = database()
    (tmp_path / "app.py").write_text(source)
    first = await run_refine(tmp_path, [sqli(3), sqli(10)], db)
    await _decide_all(db, first.vulnerabilities)
    assert await _statuses(tmp_path, "import os\n" + source, [sqli(4), sqli(11)], db) == {
        4: "false_positive",
        11: "false_positive",
    }


def _function(name):
    return f"def {name}(x):\n" + BODY


@pytest.mark.asyncio
async def test_a_new_function_with_the_same_lines_does_not_inherit_a_dismissal(tmp_path):
    db = database()
    (tmp_path / "app.py").write_text("# head\n" * 3 + _function("b"))
    first = await run_refine(tmp_path, [sqli(7)], db)
    await _decide_all(db, first.vulnerabilities)
    assert await _statuses(tmp_path, "# head\n" * 3 + _function("a"), [sqli(7)], db) == {7: None}


@pytest.mark.asyncio
async def test_a_decision_stored_under_the_earlier_identity_is_carried_once(tmp_path):
    db = database()
    source = "# head\n" * 3 + _function("b")
    (tmp_path / "app.py").write_text(source)
    await _dismiss(db, {**sqli(7), "fingerprint": finding_identity(sqli(7), str(tmp_path))})
    refined = await run_refine(tmp_path, [sqli(7)], db)
    assert _found(refined)[0]["triage_status"] == "false_positive"
    await db.vulnerabilities.insert_many([dict(f) for f in _found(refined)])
    # carried to the new identity, so the earlier one can't be inherited by another function
    assert await _statuses(tmp_path, "# head\n" * 3 + _function("a"), [sqli(7)], db) == {7: None}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "found",
    [_rules(7, "other"), _rules(7, "sqli", "other")],
    ids=["another rule", "two findings on that code"],
)
async def test_the_earlier_identity_is_not_used_when_it_is_ambiguous(tmp_path, found):
    db = database()
    (tmp_path / "app.py").write_text("# head\n" * 3 + _function("b"))
    await _dismiss(db, {**sqli(7), "fingerprint": finding_identity(sqli(7), str(tmp_path))})
    refined = await run_refine(tmp_path, found, db)
    assert {f.get("triage_status") for f in _found(refined)} == {None}


@pytest.mark.asyncio
async def test_an_ignore_rule_written_for_the_earlier_identity_still_matches(tmp_path):
    (tmp_path / "app.py").write_text("# head\n" * 3 + _function("b"))
    (tmp_path / ".fortknoxx").mkdir()
    old = finding_identity(sqli(7), str(tmp_path))
    (tmp_path / ".fortknoxx" / "ignore.yml").write_text(
        f"rules:\n  - fingerprint: '{old}'\n    justification: reviewed\n"
    )
    refined = await run_refine(tmp_path, [sqli(7)], database())
    assert refined.vulnerabilities == []
    assert refined.suppressed[0]["suppressed_stage"] == "ignore_rule"
