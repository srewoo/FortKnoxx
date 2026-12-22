"""Independent soundness probes for the Python dataflow verifier.

Written separately from tests/dataflow_python_cases.py: every case here is
genuinely vulnerable, so the verifier may confirm it or keep it as unknown,
but must never refute it (refuted findings are suppressed from the report).
"""

from __future__ import annotations

import pytest

from engines.triage.dataflow.python_verifier import verify_python

REQ = "from flask import request\n"
SQL, CMD = "injection.sql", "injection.command"

VULNERABLE = {
    "format": (REQ + 'def f(c):\n    q = "SELECT {}".format(request.args["id"])\n    c.execute(q)\n', 4, SQL),
    "percent": (REQ + 'def f(c):\n    c.execute("SELECT %s" % request.form.get("x"))\n', 3, SQL),
    "branch_reassign": (
        REQ
        + 'def f(c, flag):\n    q = "SELECT 1"\n    if flag:\n        q = request.args["q"]\n    c.execute(q)\n',
        6,
        SQL,
    ),
    "dict_value": (
        REQ + 'def f(c):\n    d = {"a": request.args["a"]}\n    c.execute("SELECT " + d["a"])\n',
        4,
        SQL,
    ),
    "loop_accumulate": (
        REQ
        + 'def f(c):\n    q = ""\n    for p in request.args.getlist("p"):\n        q += p\n    c.execute(q)\n',
        6,
        SQL,
    ),
    "try_except": (
        REQ
        + 'def f(c):\n    try:\n        q = request.args["q"]\n    except KeyError:\n        q = "x"\n    c.execute(q)\n',
        7,
        SQL,
    ),
    "fstring_command": (
        "import os\n" + REQ + "def f():\n    os.system(f\"ping {request.args['h']}\")\n",
        4,
        CMD,
    ),
    "plain_param": ('def f(c, uid):\n    c.execute("SELECT " + uid)\n', 2, SQL),
    "walrus": (REQ + 'def f(c):\n    if (q := request.args.get("q")):\n        c.execute(q)\n', 4, SQL),
    "with_block": (
        REQ + 'def f(c):\n    with open("x") as fh:\n        q = request.args["q"]\n    c.execute(q)\n',
        5,
        SQL,
    ),
    "join": (
        REQ + 'def f(c):\n    parts = ["SELECT", request.args["c"]]\n    c.execute(" ".join(parts))\n',
        4,
        SQL,
    ),
    "method_chain": (
        REQ + 'def f(c):\n    q = request.args["q"].strip().lower()\n    c.execute(q)\n',
        4,
        SQL,
    ),
    "while_loop": (
        REQ
        + 'def f(c):\n    q = "a"\n    i = 0\n    while i < 2:\n        if i == 1:\n            q = request.args["q"]\n        i += 1\n    c.execute(q)\n',
        9,
        SQL,
    ),
    "tuple_unpack": (REQ + 'def f(c):\n    a, b = "x", request.args["q"]\n    c.execute(b)\n', 4, SQL),
    "closure": (
        REQ + 'def f(c):\n    q = request.args["q"]\n    def g():\n        c.execute(q)\n    g()\n',
        5,
        SQL,
    ),
    "self_attr": (
        REQ
        + 'class A:\n    def f(self, c):\n        self.q = request.args["q"]\n        c.execute(self.q)\n',
        5,
        SQL,
    ),
    "match": (
        REQ
        + 'def f(c, k):\n    match k:\n        case 1:\n            q = request.args["q"]\n        case _:\n            q = "x"\n    c.execute(q)\n',
        8,
        SQL,
    ),
    "fastapi_param": (
        'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/u")\nasync def u(uid: str, c=None):\n    await c.execute("SELECT " + uid)\n',
        5,
        SQL,
    ),
    "decorated_helper": ("import functools\n@functools.lru_cache\ndef f(c, q):\n    c.execute(q)\n", 4, SQL),
    "global_mutated": (
        REQ
        + 'Q = "SELECT 1"\ndef set_q():\n    global Q\n    Q = request.args["q"]\ndef f(c):\n    c.execute(Q)\n',
        7,
        SQL,
    ),
    "module_attr": ("import cfg\n" + REQ + "def f(c):\n    c.execute(cfg.Q)\n", 4, SQL),
    "list_mutated": (
        REQ
        + 'QS = ["SELECT 1"]\ndef add():\n    QS.append(request.args["q"])\ndef f(c):\n    for q in QS:\n        c.execute(q)\n',
        7,
        SQL,
    ),
    "default_arg": (REQ + 'def f(c, q="SELECT 1"):\n    c.execute(q)\n', 3, SQL),
}


@pytest.mark.parametrize("name", sorted(VULNERABLE))
def test_vulnerable_code_is_never_refuted(name):
    source, line, family = VULNERABLE[name]
    verdict = verify_python(source.encode(), line, family)
    assert verdict.status != "refuted", f"{name}: {verdict.reason}"


MIXED = REQ + "import html, shlex, os\n"
# An unknown value next to a sanitised one: the sanitizer says nothing about the
# unknown part. All of these used to come back "refuted" (hidden from the report).
UNKNOWN_BESIDE_SANITISED = {
    "concat": ("def f():\n    return HttpResponse(banner() + html.escape(request.args['q']))\n", 4, "xss"),
    "fstring": ("def f():\n    os.system(f\"{prog()} {shlex.quote(request.args['q'])}\")\n", 4, CMD),
    "variable": (
        "def f():\n    s = shlex.quote(request.args['q'])\n    s = cfg() + s\n    os.system(s)\n",
        6,
        CMD,
    ),
    "branch": (
        "def f(z):\n    s = shlex.quote(request.args['q'])\n    if z:\n        s = cfg()\n    os.system('ls ' + s)\n",
        7,
        CMD,
    ),
    "join": (
        "def f():\n    p = [cfg(), shlex.quote(request.args['q'])]\n    os.system(' '.join(p))\n",
        5,
        CMD,
    ),
    "format": ("def f():\n    os.system('{} {}'.format(cfg(), shlex.quote(request.args['q'])))\n", 4, CMD),
    "augmented": (
        "def f():\n    s = shlex.quote(request.args['q'])\n    s += cfg()\n    os.system(s)\n",
        6,
        CMD,
    ),
}


@pytest.mark.parametrize("name", sorted(UNKNOWN_BESIDE_SANITISED))
def test_unknown_beside_a_sanitised_value_is_kept(name):
    body, line, family = UNKNOWN_BESIDE_SANITISED[name]
    assert verify_python((MIXED + body).encode(), line, family).status == "unknown"


def test_sanitiser_over_the_whole_mixed_value_still_refutes():
    source = MIXED + "def f():\n    os.system('ls ' + shlex.quote(cfg() + request.args['q']))\n"
    assert verify_python(source.encode(), 4, CMD).status == "refuted"
