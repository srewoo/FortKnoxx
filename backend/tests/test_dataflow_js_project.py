"""JS/TS verifier: cross-file and same-file helper resolution."""

from __future__ import annotations

from pathlib import Path

import pytest

from engines.triage.dataflow.js_project import JsProject
from tests.dataflow_js_cases import CMD, SQL
from tests.test_dataflow_js import build, run


# ---------------------------------------------------------------- cross-file
def _project(tmp_path: Path, files: dict[str, str]) -> JsProject:
    for name, text in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    return JsProject(tmp_path)


def _verify(tmp_path: Path, project: JsProject, name: str, family: str = CMD) -> str:
    target = tmp_path / name
    return run(target.read_text(), family, path=str(target), project=project)


HANDLER = "app.get('/x', (req, res) => {\n  exec(build(req.query.a)) // SINK\n})\n"


@pytest.mark.parametrize(
    ("main", "helper", "name", "expected"),
    [
        ("const { build } = require('./lib/h')\n", "exports.build = (a) => 'ls'\n", "h.js", "refuted"),
        ("const { build } = require('./lib/h')\n", "exports.build = (a) => 'ls ' + a\n", "h.js", "confirmed"),
        (
            "const { build } = require('./lib/h')\n",
            "module.exports = { build: (a) => Number(a) }\n",
            "h.js",
            "refuted",
        ),
        (
            "import { build } from './lib/h'\n",
            "export function build(a) { return 'ls ' + a }\n",
            "h.ts",
            "confirmed",
        ),
        (
            "import { build } from './lib/h.js'\n",
            "export const build = (a: string) => 'ls'\n",
            "h.ts",
            "refuted",
        ),
        ("import build from './lib/h'\n", "export default (a) => `ls ${a}`\n", "h.js", "confirmed"),
        (
            "const h = require('./lib/h')\nconst build = h.build\n",
            "exports.build = () => 'ls'\n",
            "h.js",
            "unknown",
        ),
        (
            "const { build } = require('./lib/h')\n",
            "exports.build = () => 'ls'\nexports.build = () => other()\n",
            "h.js",
            "unknown",
        ),
        ("const { build } = require('lodash')\n", "", "h.js", "unknown"),
    ],
)
def test_should_resolve_project_helpers(
    tmp_path: Path, main: str, helper: str, name: str, expected: str
) -> None:
    project = _project(tmp_path, {"main.js": main + HANDLER, f"lib/{name}": helper})
    assert _verify(tmp_path, project, "main.js") == expected


def test_should_resolve_helper_through_module_object(tmp_path: Path) -> None:
    main = "const h = require('./h')\napp.get('/x', (req) => {\n  exec(h.build(req.query.a)) // SINK\n})\n"
    project = _project(tmp_path, {"main.js": main, "h.js": "exports.build = () => 'ls'\n"})
    assert _verify(tmp_path, project, "main.js") == "refuted"


def test_should_resolve_imported_constants_but_not_shared_objects(tmp_path: Path) -> None:
    main = "import { TABLE, CONF } from './c'\nexport function f() {\n  db.query(`from ${TABLE}`) // SINK\n}\nexport function g() {\n  db.query(CONF.sql) // OBJ\n}\n"
    constants = "export const TABLE = 'users'\nexport const CONF = { sql: 'select 1' }\n"
    project = _project(tmp_path, {"main.ts": main, "c.ts": constants})
    source = str(tmp_path / "main.ts")
    assert run(main, SQL, path=source, project=project) == "refuted"
    assert run(main, SQL, "// OBJ", path=source, project=project) == "unknown"


def test_should_stop_at_cycles_and_never_leave_the_checkout(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (tmp_path / "outside.js").write_text("exports.build = () => 'ls'\n")
    files = {
        "main.js": "const { build } = require('./a')\n" + HANDLER,
        "a.js": "const { other } = require('./b')\nexports.build = (x) => other(x)\n",
        "b.js": "const { build } = require('./a')\nexports.other = (x) => build(x)\n",
        "esc.js": "const { build } = require('../outside')\n" + HANDLER,
    }
    project = _project(root, files)
    assert _verify(root, project, "main.js") == "unknown"
    assert _verify(root, project, "esc.js") == "unknown"


def test_should_resolve_same_file_helpers() -> None:
    safe = build("const q = () => 'ls';\nexec(q()); // SINK")
    assert run(safe, CMD) == "refuted"
    recursive = build("function r(a) { return r(a) + a }\nexec(r(req.query.c)); // SINK")
    assert run(recursive, CMD) != "refuted"
