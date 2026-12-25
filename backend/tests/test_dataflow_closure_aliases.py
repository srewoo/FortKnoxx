"""Writes through closure aliases, comprehensions and merged containers must keep the finding."""

from __future__ import annotations

import pytest

from engines.triage.dataflow.js_verifier import verify_js
from engines.triage.dataflow.python_verifier import verify_python
from tests.test_dataflow_go import build, run

CMD, PATH, XSS = "injection.command", "path_traversal", "xss"
HEAD = "import functools, os, shlex\nfrom flask import request\n"
REQ = "request.args['c']"
JOINED = "os.system(' '.join(parts))  # SINK"


def _line(src: str, marker: str) -> int:
    return next(i for i, text in enumerate(src.splitlines(), 1) if marker in text)


def _py(body: str) -> str:
    src = f"{HEAD}\ndef h():\n" + "".join(f"    {line}\n" for line in body.splitlines())
    return verify_python(src.encode(), _line(src, "# SINK"), CMD).status


def _closure(body: str, params: str = "") -> str:
    inner = "".join(f"    {line}\n" for line in body.splitlines())
    return f"parts = ['ls']\ndef fill({params}):\n{inner}fill()\n{JOINED}"


KEPT = {
    "local_alias": _closure(f"p = parts\np.append({REQ})"),
    "default_value": _closure(f"p.append({REQ})", "p=parts"),
    "keyword_argument": _closure("modify(target=parts)"),
    "nested_argument": _closure("modify([parts])"),
    "loop_variable": f"rows = [['ls']]\ndef fill():\n    for r in rows:\n        r.append({REQ})\n"
    "fill()\nos.system(rows[0][1])  # SINK",
    "alias_defined_before_binding": f"def fill():\n    p = parts\n    p.append({REQ})\n"
    f"parts = ['ls']\nfill()\n{JOINED}",
    "comprehension_variable": f"a = [['ls']]\n[x.append({REQ}) for x in a]\nos.system(a[0][1])  # SINK",
    "comprehension_direct": f"parts = ['ls']\n[parts.append({REQ}) for _ in range(1)]\n{JOINED}",
    "set_comprehension": f"parts = ['ls']\n{{parts.append(v) for v in [{REQ}]}}\n{JOINED}",
    "generator": f"parts = ['ls']\nany(parts.append(v) for v in [{REQ}])\n{JOINED}",
    "dict_get": f"d = {{'k': ['ls']}}\ny = d.get('k')\ny.append({REQ})\nos.system(d['k'][1])  # SINK",
    "setdefault": f"d = {{'k': ['ls']}}\nd.setdefault('k', []).append({REQ})\nos.system(d['k'][1])  # SINK",
    "next_item": f"g = [['ls']]\ny = next(iter(g))\ny.append({REQ})\nos.system(g[0][1])  # SINK",
    "slice_copy": f"g = [['ls']]\nh = g[:]\nh[0].append({REQ})\nos.system(g[0][1])  # SINK",
    "concatenated_copy": f"g = [['ls']]\nh = g + []\nh[0].append({REQ})\nos.system(g[0][1])  # SINK",
    "ternary": f"parts = ['ls']\nb = parts if request else None\nb.append({REQ})\n{JOINED}",
    "or_default": f"parts = ['ls']\nb = parts or []\nb.append({REQ})\n{JOINED}",
    "attribute_store": f"parts = ['ls']\no.x = parts\no.x.append({REQ})\n{JOINED}",
    "returned_by_a_function": f"parts = ['ls']\ndef get():\n    return parts\nget().append({REQ})\n{JOINED}",
    "returned_then_named": f"parts = ['ls']\ndef get():\n    return parts\np = get()\np.append({REQ})\n{JOINED}",
    "getter_passed_as_value": f"parts = ['ls']\ndef get():\n    return parts\nLib.use(get)\n{JOINED}",
    "returned_inside_a_tuple": f"parts = ['ls']\ndef get():\n    return parts, 1\nget()[0].append({REQ})\n{JOINED}",
    "yielded_by_a_generator": f"parts = ['ls']\ndef gen():\n    yield parts\nnext(gen()).append({REQ})\n{JOINED}",
    "returned_by_a_lambda": f"parts = ['ls']\ng = lambda: parts\ng().append({REQ})\n{JOINED}",
    "star_unpack": f"rows = [['ls']]\nfirst, *rest = rows\nfirst.append({REQ})\nos.system(rows[0][1])  # SINK",
    "splat_copy": f"rows = [['ls']]\nc = [*rows]\nc[0].append({REQ})\nos.system(rows[0][1])  # SINK",
    "dunder_setitem": f"parts = ['ls']\nparts.__setitem__(0, {REQ})\n{JOINED}",
    "dunder_iadd": f"parts = ['ls']\nparts.__iadd__([{REQ}])\n{JOINED}",
    "partial_of_a_bound_method": f"parts = ['ls']\nfunctools.partial(parts.append, {REQ})()\n{JOINED}",
    "augmented_loop_variable": f"parts = ['ls']\nfor p in [[], parts]:\n    p += [{REQ}]\n{JOINED}",
    "returned_through_a_local": f"parts = ['ls']\ndef get():\n    q = parts\n    return q\nget().append({REQ})\n{JOINED}",
    "returned_by_walrus": f"parts = ['ls']\ndef get():\n    return (q := parts)\nget().append({REQ})\n{JOINED}",
    "returned_default": f"parts = ['ls']\ndef get(a=parts):\n    return a\nget().append({REQ})\n{JOINED}",
}


@pytest.mark.parametrize("body", KEPT.values(), ids=KEPT.keys())
def test_python_should_keep_a_write_through_an_alias(body: str) -> None:
    assert _py(body) != "refuted"


SAFE = {
    "closure_that_writes_nothing": f"parts = ['ls']\ndef show():\n    return parts\nshow()\n{JOINED}",
    "closure_with_its_own_list": f"parts = ['ls']\ndef other():\n    mine = []\n    mine.append({REQ})\n"
    f"other()\n{JOINED}",
    "quoting_comprehension": "parts = ['ls']\nq = [shlex.quote(x) for x in parts]\n" + JOINED,
    "read_only_comprehension": f"parts = ['ls']\nn = [x.lower() for x in parts]\n{JOINED}",
    "constant_dict_get": "d = {'k': 'ls'}\nos.system(d.get('k'))  # SINK",
    "getter_whose_result_is_dropped": f"parts = ['ls']\ndef get():\n    return parts\nget()\n{JOINED}",
    "returned_string": "name = 'ls'\ndef get():\n    return name\nx = get()\nos.system(name)  # SINK",
    "splat_of_strings": "words = ['ls', '-l']\nfirst, *rest = words\nos.system(' '.join(words))  # SINK",
}


@pytest.mark.parametrize("body", SAFE.values(), ids=SAFE.keys())
def test_python_should_still_refute_untouched_values(body: str) -> None:
    assert _py(body) == "refuted"


def _js(body: str, head: str = "") -> str:
    src = (
        f"const express = require('express');\nconst app = express();\n{head}\n"
        f"app.get('/', (req, res) => {{\n  {body} // SINK\n}});\n"
    )
    return verify_js(src.encode(), _line(src, "// SINK"), XSS).status


@pytest.mark.parametrize("call", ["_.escape", "validator.escape", "he.encode", "DOMPurify.sanitize"])
def test_js_should_not_trust_an_unbound_global_as_a_library_escaper(call: str) -> None:
    assert _js(f"res.send('<p>' + {call}(req.query.a));") != "refuted"


BOUND = {
    "lodash": ("const _ = require('lodash');", "_.escape"),
    "lodash_named": ("const { escape } = require('lodash');", "escape"),
    "validator": ("const validator = require('validator');", "validator.escape"),
    "he": ("import he from 'he';", "he.encode"),
    "dompurify": ("const DOMPurify = require('dompurify');", "DOMPurify.sanitize"),
    "language_global": ("", "encodeURIComponent"),
}


@pytest.mark.parametrize(("head", "call"), BOUND.values(), ids=BOUND.keys())
def test_js_should_still_trust_an_imported_escaper(head: str, call: str) -> None:
    assert _js(f"res.send('<p>' + {call}(req.query.a));", head) == "refuted"


BASE = 'filepath.Join("/srv/u", filepath.Base(r.FormValue("u")))'


@pytest.mark.parametrize("call", ["os.Open", "os.Stat", "os.Lstat"])
def test_go_base_can_still_open_the_parent_directory(call: str) -> None:
    assert run(build(f"{call}({BASE}) // SINK"), PATH) != "refuted"


def test_go_reading_a_directory_as_a_file_fails_so_base_holds() -> None:
    assert run(build(f"os.ReadFile({BASE}) // SINK"), PATH) == "refuted"


GO_SINK = 'exec.Command("sh", "-c", parts[0]) // SINK'
GO_SHARED = {
    "slice": "[]string { return parts }",
    "named_slice_type": "Words { return parts }",
    "tuple": "([]string, error) { return parts, nil }",
    "through_a_local": "[]string { q := parts; return q }",
}


@pytest.mark.parametrize("closure", GO_SHARED.values(), ids=GO_SHARED.keys())
def test_go_should_keep_a_write_through_a_returned_slice(closure: str) -> None:
    body = f'parts := []string{{"ls"}}\nget := func() {closure}\nget()[0] = r.FormValue("c")\n{GO_SINK}'
    assert run(build(body), CMD) != "refuted"


def test_go_returning_a_string_from_a_closure_shares_nothing() -> None:
    body = 'name := "ls"\nget := func() string { return name }\nlog.Print(get())\nexec.Command(name) // SINK'
    assert run(build(body), CMD) == "refuted"
