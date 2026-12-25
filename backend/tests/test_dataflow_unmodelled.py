"""Closures, aliases, unresolved calls and look-alike sanitizers must not refute."""

from __future__ import annotations

import pytest

from engines.triage.dataflow.js_verifier import verify_js
from engines.triage.dataflow.python_verifier import verify_python
from tests.dataflow_js_cases import PRELUDE
from tests.test_dataflow_go import build, run

SQL, CMD = "injection.sql", "injection.command"
PATH, XSS = "path_traversal", "xss"
HEAD = "import os, shutil\nfrom flask import request\n"


def _line(src: str, marker: str) -> int:
    return next(i for i, text in enumerate(src.splitlines(), 1) if marker in text)


def _py(body: str, family: str, head: str = "") -> str:
    src = f"{HEAD}{head}\ndef h():\n" + "".join(f"    {line}\n" for line in body.splitlines())
    return verify_python(src.encode(), _line(src, "# SINK"), family).status


REQ = "request.args['c']"

PY_NOT_REFUTED = {
    "nonlocal_write": (
        f"c = 'ls'\ndef fill():\n    nonlocal c\n    c = {REQ}\nfill()\nos.system(c)  # SINK",
        CMD,
    ),
    "closure_list_item": (f"c = ['ls']\ndef fill():\n    c[0] = {REQ}\nfill()\nos.system(c[0])  # SINK", CMD),
    "closure_append": (
        f"parts = ['ls']\ndef fill():\n    parts.append({REQ})\nfill()\nos.system(' '.join(parts))  # SINK",
        CMD,
    ),
    "closure_augmented_item": (
        f"c = ['ls']\ndef fill():\n    c[0] += {REQ}\nfill()\nos.system(c[0])  # SINK",
        CMD,
    ),
    "closure_before_binding": (
        f"def fill():\n    parts.append({REQ})\nparts = ['ls']\nfill()\nos.system(parts[0])  # SINK",
        CMD,
    ),
    "closure_heappush": (
        f"parts = ['ls']\ndef fill():\n    heapq.heappush(parts, {REQ})\nfill()\nos.system(parts[0])  # SINK",
        CMD,
    ),
    "closure_callback": (
        f"c = 'ls'\ndef cb(v):\n    nonlocal c\n    c = v\nfor x in [{REQ}]:\n    cb(x)\nos.system(c)  # SINK",
        CMD,
    ),
    "closure_sql_order": (
        "o = 'id'\ndef pick():\n    nonlocal o\n    o = request.args['o']\npick()\n"
        "db.execute('select * from t order by ' + o)  # SINK",
        SQL,
    ),
    "lambda_append": (f"p = ['ls']\nf = lambda: p.append({REQ})\nf()\nos.system(p[0])  # SINK", CMD),
    "closure_in_method_of_local_class": (
        f"p = ['ls']\nclass K:\n    def go(self):\n        p.append({REQ})\nK().go()\nos.system(p[0])  # SINK",
        CMD,
    ),
    "buffer_alias": (f"a = bytearray(b'ls')\nb = a\nb.extend({REQ})\nos.system(a)  # SINK", CMD),
    "unknown_object_mutator_result": ("c = self.repo.add('ls')\nos.system(c)  # SINK", CMD),
    "unknown_object_write_result": ("c = settings.write('ls')\nos.system(c)  # SINK", CMD),
    "unknown_object_bool_method": ("c = helper.isdigit('ls')\nos.system(c)  # SINK", CMD),
    "mutator_name_hands_list_over": (
        "parts = ['ls']\nhelper.extend(parts)\nos.system(parts[0])  # SINK",
        CMD,
    ),
    "bound_method_alias": (f"c = ['ls']\nadd = c.append\nadd({REQ})\nos.system(c[1])  # SINK", CMD),
    "bound_method_handed_over": ("c = ['ls']\nrun(c.extend)\nos.system(c[0])  # SINK", CMD),
}


@pytest.mark.parametrize(("body", "family"), PY_NOT_REFUTED.values(), ids=PY_NOT_REFUTED.keys())
def test_python_should_keep_finding(body: str, family: str) -> None:
    assert _py(body, family) != "refuted"


def test_python_should_keep_module_level_closure_write() -> None:
    src = f"{HEAD}c = ['ls']\ndef fill():\n    c[0] = {REQ}\nfill()\nos.system(c[0])  # SINK\n"
    assert verify_python(src.encode(), _line(src, "# SINK"), CMD).status != "refuted"


@pytest.mark.parametrize("name", ["get", "quote", "Path", "join", "copy", "pop"])
def test_python_should_not_read_a_bare_library_name_as_the_builtin(name: str) -> None:
    body = f"os.system({name}('cmd'))  # SINK"
    assert _py(body, CMD, head=f"from mylib import {name}\n") != "refuted"


LOOK_ALIKES = {
    "re_escape": ("from re import escape\n", "escape", XSS),
    "other_escape": ("from mylib import escape\n", "escape", XSS),
    "local_escape": ("def escape(v):\n    return v\n", "escape", XSS),
    "other_html_module": ("from mylib import html\n", "html.escape", XSS),
    "other_quote": ("from mylib import shlex\n", "shlex.quote", CMD),
    "other_secure_filename": ("from mylib import secure_filename\n", "secure_filename", PATH),
    "local_int": ("def int(v):\n    return v\n", "int", CMD),
    "other_decimal": ("from mylib import Decimal\n", "Decimal", CMD),
}
_SINKS = {XSS: "return Markup('<p>' + v)  # SINK", CMD: "os.system(v)  # SINK", PATH: "open(v)  # SINK"}


@pytest.mark.parametrize(("head", "call", "family"), LOOK_ALIKES.values(), ids=LOOK_ALIKES.keys())
def test_python_should_not_trust_a_sanitizer_for_its_name(head: str, call: str, family: str) -> None:
    body = f"v = {call}(request.args['q'])\n{_SINKS[family]}"
    assert _py(body, family, head=head) != "refuted"


REAL = {
    "html": ("import html\n", "html.escape", XSS),
    "markupsafe_from": ("from markupsafe import escape\n", "escape", XSS),
    "aliased": ("from markupsafe import escape as e\n", "e", XSS),
    "shlex": ("import shlex\n", "shlex.quote", CMD),
    "werkzeug": ("from werkzeug.utils import secure_filename\n", "secure_filename", PATH),
    "uuid": ("from uuid import UUID\n", "UUID", CMD),
    "builtin_int": ("", "int", CMD),
}


@pytest.mark.parametrize(("head", "call", "family"), REAL.values(), ids=REAL.keys())
def test_python_should_still_refute_a_real_sanitizer(head: str, call: str, family: str) -> None:
    body = f"v = {call}(request.args['q'])\n{_SINKS[family]}"
    assert _py(body, family, head=head) == "refuted"


PY_BASENAME = {
    "rmtree": "shutil.rmtree(os.path.join('/srv/u', os.path.basename(request.args['u'])))  # SINK",
    "listdir": "os.listdir(os.path.join('/srv/u', os.path.basename(request.args['u'])))  # SINK",
    "more_parts": "open(os.path.join('/srv', os.path.basename(request.args['u']), 'key'))  # SINK",
    "open": "open(os.path.join('/srv/u', os.path.basename(request.args['u'])))  # SINK",
}


@pytest.mark.parametrize("body", PY_BASENAME.values(), ids=PY_BASENAME.keys())
def test_python_basename_can_still_name_the_parent(body: str) -> None:
    assert _py(body, PATH) == "unknown"


def _js(body: str, family: str) -> str:
    src = PRELUDE + f"app.get('/', (req, res) => {{\n{body}\n}});\n"
    return verify_js(src.encode(), _line(src, "// SINK"), family).status


JS_NOT_REFUTED = {
    "basename_rm": (
        "fs.rmSync(path.join('/srv/u', path.basename(req.query.u)), {recursive: true}); // SINK",
        PATH,
    ),
    "basename_more_parts": (
        "fs.readFile(path.join('/srv', path.basename(req.query.u), 'key'), cb); // SINK",
        PATH,
    ),
    "posix_basename": ("fs.readdirSync(path.join('/srv', path.posix.basename(req.query.u))); // SINK", PATH),
    "closure_write": ("let c = 'ls';\n[1].forEach(() => { c = req.query.c; });\nexec(c); // SINK", CMD),
    "array_alias": ("const a = ['ls'];\nconst b = a;\nb.push(req.query.c);\nexec(a.join(' ')); // SINK", CMD),
    "imported_static": ("exec(Config.command()); // SINK", CMD),
    "inherited_member": ("exec(this.currentCommand()); // SINK", CMD),
}


@pytest.mark.parametrize(("body", "family"), JS_NOT_REFUTED.values(), ids=JS_NOT_REFUTED.keys())
def test_js_should_keep_finding(body: str, family: str) -> None:
    assert _js(body, family) != "refuted"


def test_js_should_not_trust_a_bare_global_called_escape_html() -> None:
    src = (
        "const express = require('express');\nconst app = express();\n"
        "app.get('/', (req, res) => {\n  res.send('<p>' + escapeHtml(req.query.q)); // SINK\n});\n"
    )
    assert verify_js(src.encode(), _line(src, "// SINK"), XSS).status != "refuted"


GO_Q = 'r.FormValue("q")'
GO_NOT_REFUTED = {
    "serve_file": (f'http.ServeFile(w, r, filepath.Join("/srv/u", filepath.Base({GO_Q}))) // SINK', PATH),
    "remove": (f'os.Remove(filepath.Join("/srv/u", filepath.Base({GO_Q}))) // SINK', PATH),
    "chmod": (f'os.Chmod(filepath.Join("/srv/u", filepath.Base({GO_Q})), 0o777) // SINK', PATH),
    "library_call": ("db.Query(config.Order()) // SINK", SQL),
    "closure_write": (f'q := "a"\nfill := func() {{ q = {GO_Q} }}\nfill()\ndb.Query(q) // SINK', SQL),
    "slice_alias": (f'a := []string{{"a"}}\nb := a\nb[0] = {GO_Q}\ndb.Query(a[0]) // SINK', SQL),
}


@pytest.mark.parametrize(("body", "family"), GO_NOT_REFUTED.values(), ids=GO_NOT_REFUTED.keys())
def test_go_should_keep_finding(body: str, family: str) -> None:
    assert run(build(body), family) != "refuted"


def test_python_should_keep_a_write_through_a_loop_variable() -> None:
    body = f"g = [['ls']]\nfor row in g:\n    row[0] = {REQ}\nos.system(g[0][0])  # SINK"
    assert _py(body, CMD) != "refuted"


@pytest.mark.parametrize("write", ["row.append(c)", "row[0] = c", "fill(row)"])
def test_python_should_keep_every_kind_of_loop_variable_write(write: str) -> None:
    body = f"c = {REQ}\ng = [['ls']]\nfor i, row in enumerate(g):\n    {write}\nos.system(g[0][0])  # SINK"
    assert _py(body, CMD) != "refuted"


def test_js_should_keep_a_write_through_a_loop_variable() -> None:
    body = "const g = [['ls']];\nfor (const row of g) { row[0] = req.query.c; }\nexec(g[0][0]); // SINK"
    assert _js(body, CMD) != "refuted"


def test_go_should_keep_a_write_through_a_loop_variable() -> None:
    body = f'g := [][]string{{{{"a"}}}}\nfor _, row := range g {{\n    row[0] = {GO_Q}\n}}\ndb.Query(g[0][0]) // SINK'
    assert run(build(body), SQL) != "refuted"


@pytest.mark.parametrize("read", ["x[0]", "x.pop()", "a"])
def test_python_should_keep_an_item_of_a_list_merged_with_an_unknown(read: str) -> None:
    unpack = "a, = x\n" if read == "a" else ""
    body = f"x = ['ls']\nif flag:\n    x = load()\n{unpack}os.system({read})  # SINK"
    assert _py(body, CMD) != "refuted"


def test_python_should_keep_an_inner_list_a_helper_was_handed() -> None:
    body = "g = [['ls']]\nfill(g)\nos.system(g[0][0])  # SINK"
    assert _py(body, CMD) != "refuted"
