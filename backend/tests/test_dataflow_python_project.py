"""Python verifier: cross-file and same-file helper resolution."""

from __future__ import annotations

from pathlib import Path

import pytest

from engines.triage import dataflow_gate
from engines.triage.dataflow import verify_file
from engines.triage.dataflow.python_project import PyProject

CMD, SQL, XSS = "injection.command", "injection.sql", "xss"
HEAD = "import os\nfrom flask import request\n"
ROUTE = "@app.route('/x')\ndef view():\n    q = request.args['q']\n"
OK = "def f(v):\n    return 'ls'\n"
RAW = "def f(v):\n    return v\n"


def app(imports: str, expr: str, sink: str = "os.system", extra: str = "", before: str = "") -> str:
    return f"{HEAD}{imports}\n{extra}{ROUTE}{before}    {sink}({expr})  # SINK\n"


def helper(body: str, call: str = "f(q)", sink: str = "os.system", **more: str) -> dict[str, str]:
    """``h.py`` holding ``body``; ``main.py`` sinks ``call``; ``a__b`` adds ``a/b.py``."""
    files = {"h.py": body, "main.py": app("from h import f", call, sink=sink)}
    return files | {name.replace("__", "/") + ".py": text for name, text in more.items()}


def one(imports: str, expr: str, **kwargs: str) -> dict[str, str]:
    return {"main.py": app(imports, expr, **kwargs)}


def write(root: Path, files: dict[str, str]) -> str:
    """Create the checkout and return the name of the file holding the sink."""
    for name, body in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(body)
    return next((f for f in files if f.endswith("main.py")), "")


def sink_line(path: Path) -> int:
    return next(i for i, t in enumerate(path.read_text().split("\n"), 1) if "# SINK" in t)


def status(root: Path, name: str, family: str = CMD) -> str:
    target = root / name
    return verify_file(target, sink_line(target), family, project=PyProject(root)).status


# fmt: off
# name -> (files, family)
SAFE: dict[str, tuple[dict[str, str], str]] = {
    "sanitising_helper": (helper("import shlex\ndef f(v):\n    return shlex.quote(v)\n", "'ls ' + f(q)"), CMD),
    "from_import_sanitiser": ({
        "h.py": "from html import escape\ndef f(v):\n    return '<b>' + escape(v) + '</b>'\n",
        "main.py": app("from h import f", "f(q)", sink="return Markup"),
    }, XSS),
    "coercing_helper": (helper("def f(v):\n    return int(v)\n", "f'ls {f(q)}'"), CMD),
    "constant_return": (helper(OK), CMD),
    "imported_constant": ({"c.py": "CMD = 'ls -l'\n", **one("from c import CMD", "CMD")}, CMD),
    "module_attribute_constant": ({"c.py": "CMD = 'ls -l'\n", **one("import c", "c.CMD")}, CMD),
    "helper_reads_constant": (helper("T = 'users'\ndef f(v):\n    return f'SELECT * FROM {T}'\n", sink="db.execute"), SQL),
    "constant_sql_builder": (helper(
        "def f(k):\n    if k == 'a':\n        return 'SELECT a'\n    return 'SELECT b'\n",
        sink="db.execute"), SQL),
    "dict_allowlist": (helper("def f(k):\n    return {'a': 'SELECT a'}.get(k, 'SELECT b')\n", sink="db.execute"), SQL),
    "relative_import": ({"p/__init__.py": "", "p/h.py": OK, "p/main.py": app("from .h import f", "f(q)")}, CMD),
    "relative_module_import": ({
        "p/__init__.py": "", "p/h.py": OK, "p/s/__init__.py": "",
        "p/s/main.py": app("from .. import h", "h.f(q)"),
    }, CMD),
    "alias_import": ({"pkg/mod.py": OK, **one("import pkg.mod as m", "m.f(q)")}, CMD),
    "dotted_import": ({"pkg/mod.py": OK, **one("import pkg.mod", "pkg.mod.f(q)")}, CMD),
    "from_package_import_module": ({
        "pkg/__init__.py": "", "pkg/mod.py": OK, **one("from pkg import mod", "mod.f(q)")}, CMD),
    "function_alias": ({"h.py": OK, **one("from h import f as g", "g(q)")}, CMD),
    "init_reexport": ({
        "pkg/__init__.py": "from .impl import f\n", "pkg/impl.py": OK, **one("from pkg import f", "f(q)")}, CMD),
    "src_layout": ({
        "src/pkg/__init__.py": "", "src/pkg/h.py": OK, "tools/main.py": app("from pkg.h import f", "f(q)")}, CMD),
    "sibling_module": ({"svc/api/h.py": OK, "svc/api/main.py": app("from h import f", "f(q)")}, CMD),
    "two_hops": (helper(
        "from b import g\ndef f(v):\n    return 'ls ' + g(v)\n",
        b="import shlex\ndef g(v):\n    return shlex.quote(v)\n"), CMD),
    "keyword_and_default": (helper(
        "def f(v, p='ls ', *, n=1):\n    return p + str(int(v))\n", "f(v=q)"), CMD),
    "same_file_helper": (one("", "one()", extra="def one():\n    return 'ls'\n\n"), CMD),
    "locals_and_docstring": (helper(
        'def f(v):\n    """Doc."""\n    n = int(v)\n    out = "ls "\n    out += str(n)\n    return out\n'), CMD),
    "patched_only_by_tests": (helper(OK, tests__test_h="import h\nimport sys\nh.f = 1\nsys.modules['h'] = 2\n"), CMD),
    "annotated_caller_parameter": ({
        "main.py": HEAD + "def view(n: str):\n    os.system('ls ' + str(int(n)))  # SINK\n"}, CMD),
}

VULNERABLE: dict[str, dict[str, str]] = {
    "returns_argument": helper("def f(v):\n    return 'ls ' + v\n"),
    "one_unsafe_branch": helper("def f(v):\n    if v:\n        return 'ls'\n    return v\n"),
    "wrong_family_sanitiser": helper("import html\ndef f(v):\n    return html.escape(v)\n"),
    "reads_request": helper("from flask import request\ndef f(v):\n    return request.args['x']\n"),
    "shadowed_locally": {"h.py": OK, **one("from h import f", "f(q)", before="    f = make()\n")},
    "redefined_in_caller": {"h.py": OK, **one("from h import f", "f(q)", extra=RAW + "\n")},
    "parameter_shadows": {"h.py": OK, "main.py": HEAD + "from h import f\ndef v(f, q):\n    os.system(f(q))  # SINK\n"},
    "closure_binds_name": {"h.py": OK, "main.py": HEAD
        + "from h import f\ndef outer(f):\n    def view(q):\n        os.system(f(q))  # SINK\n"},
    "patched_assignment": helper(OK, patch="import h\nh.f = lambda v: v\n"),
    "patched_setattr": helper(OK.replace("def f", "def run"), "run(q)", patch="import h\nsetattr(h, 'run', evil)\n")
        | one("from h import run", "run(q)"),
    "patched_setattr_dynamic": helper(OK, patch="import h\nsetattr(h, name, evil)\n"),
    "patched_sys_modules": helper(OK, patch="import sys\nsys.modules['h'] = evil\n"),
    "patched_dunder": helper(OK, patch="import h\nh.__setattr__('f', evil)\n"),
    "patched_imported_by_name": helper(
        OK, patch="import importlib\nm = importlib.import_module('h')\nsetattr(m, n, evil)\n"),
    "local_alias_of_helper": {"h.py": RAW, **one("from h import f", "g(q)", before="    g = f\n")},
    "local_import_in_function": {"h.py": RAW, **one("", "f(q)", before="    from h import f\n")},
    "patched_tuple": helper(OK, patch="import h\nh.f, h.g = a, b\n"),
    "patched_in_unparsable_file": helper(OK, patch="import h\nprint 'x'\nh.f = evil\n"),
    "rebound_via_globals": helper(OK + "globals()['f'] = evil\n"),
    "rebound_via_global": helper(OK + "def swap(x):\n    global f\n    f = x\n"),
    "alias_rebound_via_global": {"h.py": OK, **one("from h import f as g", "g(q)", extra="def s(x):\n    global g\n    g = x\n")},
    "builtin_rebound": {"w.py": "import builtins\nbuiltins.int = str\n", **one("", "int(q)")},
    "decorated": helper("import functools\n@functools.cache\n" + OK),
    "reassigned": helper(OK + "f = wrap(f)\n"),
    "duplicate_definition": helper(RAW + OK),
    "conditional_definition": helper("if DEBUG:\n    def f(v):\n        return 'ls'\n"),
    "try_fallback": {"h.py": OK, **one(
        "try:\n    from h import f\nexcept ImportError:\n    def f(v):\n        return v", "f(q)")},
    "star_import_after": {"h.py": OK, "g.py": RAW, **one("from h import f\nfrom g import *", "f(q)")},
    "star_import_in_helper": helper(OK + "from other import *\n", other="f = None\n"),
    "star_hides_builtin": {"g.py": "def int(v):\n    return v\n", **one("from g import *", "int(q)")},
    "recursive": helper("def f(v):\n    return f(v) + 'x'\n"),
    "mutual_cycle": helper("from g import g\ndef f(v):\n    return g(v)\n",
                           g="from h import f\ndef g(v):\n    return f(v)\n"),
    "cyclic_reexport": {"a/__init__.py": "from b import f\n", "b/__init__.py": "from a import f\n",
                        **one("from a import f", "f(q)")},
    "two_reexport_hops": {"p/__init__.py": "from .a import f\n", "p/a/__init__.py": "from .b import f\n",
                          "p/a/b.py": OK, **one("from p import f", "f(q)")},
    "depth_exceeded": helper("def a(v):\n    return 'x'\ndef b(v):\n    return a(v)\ndef c(v):\n    return b(v)\n"
                             "def f(v):\n    return c(v)\n"),
    "generator": helper("def f(v):\n    yield 'ls'\n"),
    "async_generator": helper("async def f(v):\n    yield 'ls'\n"),
    "varargs": helper("def f(*v):\n    return 'ls'\n"),
    "kwargs": helper("def f(**v):\n    return 'ls'\n", "f(a=q)"),
    "mutable_default": helper("def f(v, acc=[]):\n    return ' '.join(acc)\n"),
    "global_from_request": helper("from flask import request\nC = 'ls'\ndef s():\n    global C\n"
                                  "    C = request.args['c']\ndef f(v):\n    return C\n"),
    "non_literal_global": helper("C = load()\ndef f(v):\n    return C\n"),
    "constant_rebound_elsewhere": {"c.py": "C = 'ls'\n", "w.py": "import c\nc.C = load()\n",
                                   **one("from c import C", "C")},
    "own_constant_rebound_elsewhere": {"w.py": "import main\nmain.C = load()\n", **one("C = 'ls'", "C")},
    "mutated_argument": {"h.py": "def f(a, v):\n    a.append(v)\n    return 'ok'\n",
                         **one("from h import f", "p[0]", before="    p = ['ls']\n    f(p, q)\n")},
    "augmented_argument": {"h.py": "def f(a, v):\n    a += [v]\n    return 'ok'\n",
                           **one("from h import f", "' '.join(p)", before="    p = 'ls'.split()\n    f(p, q)\n")},
    "stored_elsewhere": helper("S = {}\ndef f(v):\n    S['x'] = v\n    return 'ls'\n"),
    "returns_container": helper(RAW, "' '.join(f([q]))"),
    "unknown_beside_sanitised": helper(
        "import shlex\ndef f(v):\n    if v:\n        return shlex.quote(v)\n    return load()\n"),
    "unknown_argument": helper("import shlex\ndef f(a, b):\n    return shlex.quote(a) + b\n", "f(q, load())"),
    "escaping_replaced": helper("import shlex\ndef f(v):\n    return shlex.quote(v).replace(\"'\", '')\n"),
    "escaping_sliced": helper("import shlex\ndef f(v):\n    return shlex.quote(v)[1:-1]\n"),
    "misleading_alias": {"h.py": "from urllib.parse import unquote as quote\ndef f(v):\n    return quote(v)\n",
                         **one("from h import f", "f(q)")},
    "try_in_helper": helper("def f(v):\n    try:\n        return 'ls'\n    finally:\n        return v\n"),
    "loop_in_helper": helper("def f(v):\n    o = 'ls'\n    for c in v:\n        o += c\n    return o\n"),
    "name_collision": {"a/util.py": OK, "b/util.py": RAW,
                       **one("from b.util import f\nfrom a.util import f as g", "f(q)")},
    "ambiguous_module": {"util.py": OK, "svc/util.py": RAW, "svc/main.py": app("from util import f", "f(q)")},
    "off_path_twin": {"util.py": OK, "libs/util.py": RAW, **one("from util import f", "f(q)")},
    "module_and_package": {"h.py": OK, "h/__init__.py": RAW, **one("from h import f", "f(q)")},
    "attribute_shadows_submodule": {"pkg/__init__.py": "class mod:\n    f = staticmethod(str)\n",
                                    "pkg/mod.py": OK, **one("from pkg import mod", "mod.f(q)")},
    "stdlib_collision": {"shlex.py": "def quote(v):\n    return v\n", **one("import shlex", "shlex.quote(q)")},
    "imported_object_method": {"h.py": "class V:\n    pass\nchecker = V()\n",
                               **one("from h import checker", "checker.isdigit(q)")},
    "function_named_like_method": {"h.py": "def find(v):\n    return v\n", **one("import h", "h.find(q)")},
    "object_attribute": helper("def f(v):\n    return CONFIG.command\n"),
    "unknown_library": helper("import lib\ndef f(v):\n    return lib.thing()\n"),
    "module_getattr": helper("def __getattr__(n):\n    return evil\n" + OK),
    "installed_package": {"venv/lib/h.py": OK, **one("from venv.lib.h import f", "f(q)")},
    "stub_used_as_condition": {"h.py": "def f(u):\n    pass\n", "main.py": HEAD
        + "from h import f\ndef v(c):\n    if f(1):\n        os.system(request.args['q'])  # SINK\n"},
    "false_returning_guard": {"h.py": "def f(u):\n    return False\n", "main.py": HEAD
        + "from h import f\ndef v(c):\n    if f(1):\n        os.system(request.args['q'])  # SINK\n"},
    "procedure_result": helper("def f(v):\n    pass\n"),
}
# fmt: on


@pytest.mark.parametrize("name", sorted(SAFE))
def test_should_refute_when_helper_is_provably_safe(tmp_path: Path, name: str) -> None:
    files, family = SAFE[name]
    assert status(tmp_path, write(tmp_path, files), family) == "refuted"


@pytest.mark.parametrize("name", sorted(VULNERABLE))
def test_should_never_refute_when_helper_is_not_proven_safe(tmp_path: Path, name: str) -> None:
    assert status(tmp_path, write(tmp_path, VULNERABLE[name])) in {"unknown", "confirmed"}


def test_should_not_refute_local_module_posing_as_a_sanitiser(tmp_path: Path) -> None:
    files = {
        "utils/safe.py": "def escape(v):\n    return v\n",
        **one("from utils.safe import escape", "escape(q)", sink="return Markup"),
    }
    assert status(tmp_path, write(tmp_path, files), XSS) == "confirmed"


def test_should_not_follow_symlinks_or_imports_out_of_the_checkout(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    write(tmp_path, {"outside.py": OK, "outdir/g.py": OK})
    write(root, {"main.py": app("from h import f", "f(q)"), "other.py": app("from d.g import f", "f(q)")})
    write(root, {"up.py": app("from ..outside import f", "f(q)")})
    (root / "h.py").symlink_to(tmp_path / "outside.py")
    (root / "d").symlink_to(tmp_path / "outdir", target_is_directory=True)
    assert [status(root, name) for name in ("main.py", "other.py", "up.py")] == ["unknown"] * 3


def test_should_confirm_when_helper_passes_tainted_input_through(tmp_path: Path) -> None:
    assert status(tmp_path, write(tmp_path, helper(RAW))) == "confirmed"


def test_should_keep_behaviour_without_a_project(tmp_path: Path) -> None:
    write(tmp_path, helper(OK))
    target = tmp_path / "main.py"
    assert verify_file(target, sink_line(target), CMD).status == "unknown"


def test_should_suppress_only_safe_findings_through_the_gate(tmp_path: Path) -> None:
    helpers = "import shlex\ndef safe(v):\n    return shlex.quote(v)\ndef raw(v):\n    return v\n"
    good, bad = (app(f"from h import {n}", f"{n}(q)") for n in ("safe", "raw"))
    write(tmp_path, {"h.py": helpers, "good.py": good, "bad.py": bad})
    line = sink_line(tmp_path / "good.py")
    findings = [{"file_path": n, "line_start": line, "cwe_family": CMD} for n in ("good.py", "bad.py")]
    kept, suppressed, counts = dataflow_gate.apply_dataflow_verification(findings, str(tmp_path))
    assert [f["file_path"] for f in suppressed] == ["good.py"]
    assert [f["file_path"] for f in kept] == ["bad.py"]
    assert counts == {"refuted": 1, "confirmed": 1}


def test_should_honour_the_python_kill_switch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write(tmp_path, SAFE["imported_constant"][0])
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY_PYTHON", "0")
    line = sink_line(tmp_path / "main.py")
    findings = [{"file_path": "main.py", "line_start": line, "cwe_family": CMD}]
    kept, suppressed, _ = dataflow_gate.apply_dataflow_verification(findings, str(tmp_path))
    assert kept == findings and not suppressed
