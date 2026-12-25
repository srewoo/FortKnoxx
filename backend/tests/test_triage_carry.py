"""A decision survives pull request scans and rescans of code that did not change."""

from __future__ import annotations

from pathlib import Path

import pytest

from engines.triage.identity import finding_identity, set_identities
from services.triage_memory import load_decisions
from tests.triage_support import database, offline, run_refine, sqli  # noqa: F401 - fixture

pytestmark = pytest.mark.usefixtures("offline")

BODY = "    a = 0\n    b = 0\n    y = 1\n    z = 2\n    run(x)\n    c = 3\n    d = 4\n"
HANDLER = "def handler(x):\n" + BODY
RENAMED = "def handler_renamed(x):\n" + BODY


async def _decide(db, finding, status="false_positive", when="2026-01-01", into="vulnerabilities"):
    row = {**finding, "scan_id": "old", "triage_status": status, "triage_updated_at": when}
    await db[into].insert_one(row)


async def _scan(root: Path, source: str, findings, db, name="app.py"):
    root.mkdir(exist_ok=True)
    (root / name).write_text(source)
    refined = await run_refine(root, findings, db)
    return [*refined.vulnerabilities, *refined.review_findings]


async def _decided_before_the_upgrade(db, root: Path):
    root.mkdir(exist_ok=True)
    (root / "app.py").write_text(HANDLER)
    await _decide(db, {**sqli(6), "fingerprint": finding_identity(sqli(6), str(root))})


@pytest.mark.asyncio
async def test_a_pull_request_scan_does_not_take_the_decision_from_the_main_branch(tmp_path):
    db = database()
    await _decided_before_the_upgrade(db, tmp_path / "main")
    [found] = await _scan(tmp_path / "pr", RENAMED, [sqli(6)], db)
    assert found["triage_status"] == "false_positive"
    await db.pull_request_findings.insert_one(dict(found))
    [main] = await _scan(tmp_path / "main", HANDLER, [sqli(6)], db)
    assert main.get("triage_status") == "false_positive"


@pytest.mark.asyncio
async def test_the_copy_a_pull_request_scan_made_is_not_a_second_decision(tmp_path):
    db = database()
    await _decided_before_the_upgrade(db, tmp_path / "main")
    [found] = await _scan(tmp_path / "pr", HANDLER, [sqli(6)], db)
    await db.pull_request_findings.insert_one(dict(found))
    assert len(await load_decisions(db, "r")) == 1


@pytest.mark.asyncio
async def test_a_later_decision_on_main_wins_over_the_pull_requests_copy(tmp_path):
    db = database()
    await _decided_before_the_upgrade(db, tmp_path / "main")
    [found] = await _scan(tmp_path / "pr", HANDLER, [sqli(6)], db)
    await db.pull_request_findings.insert_one(dict(found))
    await db.vulnerabilities.update_one(
        {"scan_id": "old"}, {"$set": {"triage_status": "open", "triage_updated_at": "2026-02-01"}}
    )
    [main] = await _scan(tmp_path / "main", HANDLER, [sqli(6)], db)
    assert main.get("triage_status") is None


@pytest.mark.asyncio
async def test_a_decision_made_on_the_pull_request_still_retires_the_earlier_identity(tmp_path):
    db = database()
    await _decided_before_the_upgrade(db, tmp_path / "main")
    [found] = await _scan(tmp_path / "pr", HANDLER, [sqli(6)], db)
    await _decide(db, found, "accepted_risk", "2026-02-01", into="pull_request_findings")
    [main] = await _scan(tmp_path / "main", HANDLER, [sqli(6)], db)
    assert main["triage_status"] == "accepted_risk" and main["carried_from"]


POD = (
    "kind: Pod\nmetadata:\n  name: {n}\nspec:\n  containers:\n    - name: app\n      image: x\n"
    "      securityContext:\n        privileged: true\n        runAsUser: 0\n        a: 1\n---\n"
)
PODS = POD.format(n="one") + POD.format(n="two")


def _pods(*lines):
    return [
        sqli(line, id=str(line), file_path="k.yaml", category="CKV_K8S_16", detected_by="Checkov")
        for line in lines
    ]


async def _pod_statuses(root, source, lines, db):
    found = await _scan(root, source, _pods(*lines), db, "k.yaml")
    return {f["line_start"]: f.get("triage_status") for f in found}


@pytest.mark.asyncio
@pytest.mark.parametrize("dismissed", [(9, 21), (21,)], ids=["both", "second"])
async def test_identical_blocks_keep_their_decisions_while_the_file_is_unchanged(tmp_path, dismissed):
    db = database()
    first = await _scan(tmp_path, PODS, _pods(9, 21), db, "k.yaml")
    for finding in first:
        if finding["line_start"] in dismissed:
            await _decide(db, finding)
    expected = {line: "false_positive" if line in dismissed else None for line in (9, 21)}
    for lines in ((9, 21), (21, 9)):  # a scanner may report them in any order
        assert await _pod_statuses(tmp_path, PODS, lines, db) == expected


@pytest.mark.asyncio
async def test_another_identical_copy_drops_the_decisions(tmp_path):
    db = database()
    for finding in await _scan(tmp_path, PODS, _pods(9, 21), db, "k.yaml"):
        await _decide(db, finding)
    three = PODS + POD.format(n="three")
    assert await _pod_statuses(tmp_path, three, (9, 21, 33), db) == {9: None, 21: None, 33: None}


@pytest.mark.asyncio
async def test_a_function_with_a_multi_line_signature_keeps_its_own_decision(tmp_path):
    def source(name):
        return "# h\n" * 3 + f"def {name}(\n    x,\n) -> None:\n" + BODY

    db = database()
    [first] = await _scan(tmp_path, source("only_admin_constant"), [sqli(11)], db)
    await _decide(db, first)
    [second] = await _scan(tmp_path, source("public_endpoint"), [sqli(11)], db)
    assert second.get("triage_status") is None


def test_a_source_file_is_read_once_however_many_findings_it_has(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("".join(f"def f{i}():\n    run(x{i})\n" for i in range(50)))
    reads: list[Path] = []
    read_text = Path.read_text

    def counting(self, *args, **kwargs):
        reads.append(self)
        return read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", counting)
    found = [sqli(2 * i + 2, id=str(i)) for i in range(50)]
    set_identities(found, str(tmp_path))
    assert len(reads) == 1 and len({f["fingerprint"] for f in found}) == 50
