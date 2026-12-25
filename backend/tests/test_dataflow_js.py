"""JS/TS dataflow verifier: paired fixtures, fail-open, TS/TSX, registry, gate."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from engines.triage import dataflow_gate
from engines.triage.dataflow import registry, verify_file
from engines.triage.dataflow.js_verifier import verify_js
from tests.dataflow_js_cases import CASES, CMD, PATH, PRELUDE, REDIR, SQL, SSRF, XSS
from tests.dataflow_js_fail_open import FAIL_OPEN

IDS = [c[0] for c in CASES]


def build(body: str) -> str:
    return PRELUDE + "app.post('/h', async (req, res) => {\n" + textwrap.indent(body, "  ") + "\n});\n"


def run(src: str, family: str, tag: str = "// SINK", path: str = "a.js", **kw) -> str:
    line = next(i + 1 for i, text in enumerate(src.split("\n")) if tag in text)
    return verify_js(src.encode(), line, family, path=path, **kw).status


# ``path.basename("..")`` is "..", so neither safe variant is proven harmless.
EXPECTED_UNKNOWN = {"path_readfile": "unknown", "path_join_stream": "unknown"}


@pytest.mark.parametrize(("name", "family", "vuln", "safe"), CASES, ids=IDS)
def test_should_confirm_vulnerable_variant(name: str, family: str, vuln: str, safe: str) -> None:
    assert run(build(vuln), family) == "confirmed"


@pytest.mark.parametrize(("name", "family", "vuln", "safe"), CASES, ids=IDS)
def test_should_refute_safe_variant(name: str, family: str, vuln: str, safe: str) -> None:
    assert run(build(safe), family) == EXPECTED_UNKNOWN.get(name, "refuted")


@pytest.mark.parametrize("name", sorted(FAIL_OPEN))
def test_should_not_refute_when_flow_is_not_modelled(name: str) -> None:
    body, family = FAIL_OPEN[name]
    assert run(build(body), family) == "unknown"


# ---------------------------------------------------------------- frameworks
@pytest.mark.parametrize(
    ("source", "family"),
    [
        ("router.get('/a', (q, s) => { s.redirect(q.query.u) }) // SINK", REDIR),
        ("app.use((err, q, s, next) => { s.send(q.body.m) }) // SINK", XSS),
        ("router.get('/a', auth, (q, s) => { exec(q.query.c) }) // SINK", CMD),
        ("async (ctx) => { await fetch(ctx.query.url) } // SINK", SSRF),
        ("async (ctx) => { const { url } = ctx.request.body; await fetch(url) } // SINK", SSRF),
        ("fastify.get('/a', async (r, reply) => { db.query('x' + r.params.id) }) // SINK", SQL),
        (
            "export async function GET(request) { await fetch(request.nextUrl.searchParams.get('u')) } // SINK",
            SSRF,
        ),
        (
            "export async function POST(request) { const b = await request.json(); eval(b.x) } // SINK",
            "injection.code",
        ),
    ],
)
def test_should_recognise_framework_sources(source: str, family: str) -> None:
    assert run(source + "\n", family) == "confirmed"


TS_CASES = {
    "nest_query": (
        "class C {\n  @Get()\n  find(@Query('q') q: string) {\n    return this.db.query(`select ${q}`); // SINK\n  }\n}",
        SQL,
        "confirmed",
    ),
    "nest_parse_int": (
        "class C {\n  one(@Param('id', ParseIntPipe) id: number) {\n    return this.db.query(`select ${id}`); // SINK\n  }\n}",
        SQL,
        "refuted",
    ),
    "express_typed": (
        "export function f() {\n  return (req: Request, res: Response) => {\n    res.redirect(req.query.to as string) // SINK\n  }\n}",
        REDIR,
        "confirmed",
    ),
    "non_null_and_satisfies": (
        "export const h = (req: Request) => {\n  const p = (req.params.f! satisfies string)\n  fs.readFileSync(p) // SINK\n}",
        PATH,
        "confirmed",
    ),
    "typed_constant": (
        "const DIR: string = '/srv/app'\nexport const h = () => {\n  fs.readFileSync(<string>DIR) // SINK\n}",
        PATH,
        "refuted",
    ),
    "ambient_declare": (
        "declare const PATHS: string\nexport const h = () => {\n  fs.readFileSync(PATHS) // SINK\n}",
        PATH,
        "unknown",
    ),
    "constructor_field": (
        "class S {\n  constructor(private base: string) {}\n  go() {\n    return fetch(this.base) // SINK\n  }\n}",
        SSRF,
        "unknown",
    ),
}


@pytest.mark.parametrize("name", sorted(TS_CASES))
def test_should_handle_typescript(name: str) -> None:
    source, family, expected = TS_CASES[name]
    assert run(source + "\n", family, path="a.ts") == expected


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            "const html = location.search;\n  return <div dangerouslySetInnerHTML={{ __html: html }} /> // SINK",
            "confirmed",
        ),
        ("return <div dangerouslySetInnerHTML={{ __html: '<b>x</b>' }} /> // SINK", "refuted"),
        (
            "return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(location.hash) }} /> // SINK",
            "refuted",
        ),
        ("return <div dangerouslySetInnerHTML={{ __html: props.html }} /> // SINK", "unknown"),
        ("return <div dangerouslySetInnerHTML={markup} /> // SINK", "unknown"),
    ],
)
def test_should_judge_tsx_dangerous_html(body: str, expected: str) -> None:
    src = "import DOMPurify from 'dompurify'\nexport function C(props: P) {\n  " + body + "\n}\n"
    assert run(src, XSS, path="c.tsx") == expected


def test_should_return_unknown_on_parse_error_and_unsupported_family() -> None:
    assert verify_js(b"const = (;", 1, SQL, path="a.js").status == "unknown"
    assert verify_js(b"x", 1, "crypto.weak_hash", path="a.js").status == "unsupported"


def test_should_not_trust_top_level_let_in_classic_script() -> None:
    src = "var target = '/a';\nfunction go() {\n  location.href = target; // SINK\n}\n"
    assert run(src, REDIR) == "unknown"


def test_should_treat_shadowed_builtin_as_unknown() -> None:
    src = build("const Number = (x) => x;\ndb.query('a' + Number(req.query.a)); // SINK")
    assert run(src, SQL) != "refuted"


def test_should_cover_every_line_of_a_finding_range() -> None:
    src = build("exec('ls');\nexec(req.query.c);")
    first = src.split("\n").index("  exec('ls');") + 1
    assert verify_js(src.encode(), first, CMD, first + 1, path="a.js").status == "confirmed"


def test_should_not_refute_inner_line_from_an_outer_callback_sink() -> None:
    src = build("db.query('select 1', (e) => {\n  runIt(e.sql) // SINK\n});")
    assert run(src, SQL) == "unknown"


# ---------------------------------------------------------- registry and gate
@pytest.mark.parametrize("suffix", [".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"])
def test_should_register_every_js_suffix(suffix: str) -> None:
    assert registry.adapter_for("a" + suffix).language == "js"


def test_should_honour_kill_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY_JS", "0")
    assert registry.adapter_for("a.ts") is None and registry.adapter_for("a.py") is not None
    monkeypatch.delenv("FORTKNOXX_DATAFLOW_VERIFY_JS")
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY", "0")
    assert registry.adapter_for("a.ts") is None


def test_should_pick_the_grammar_from_the_file_suffix(tmp_path: Path) -> None:
    f = tmp_path / "a.ts"
    f.write_text("const c = <string>'ls'\nexec(c)\n")
    assert verify_file(f, 2, CMD).status == "refuted"


def test_should_suppress_refuted_and_confirm_across_files_in_gate(tmp_path: Path) -> None:
    (tmp_path / "h.js").write_text("exports.build = () => 'ls'\n")
    (tmp_path / "safe.js").write_text("const { build } = require('./h')\nexec(build())\n")
    (tmp_path / "vuln.js").write_text("app.get('/', (req) => {\n  exec(req.query.c)\n})\n")
    findings = [
        {"file_path": p, "line_start": 2, "cwe": "CWE-78", "confidence": "medium"}
        for p in ("safe.js", "vuln.js")
    ]
    kept, suppressed, counts = dataflow_gate.apply_dataflow_verification(findings, str(tmp_path))
    assert [f["file_path"] for f in suppressed] == ["safe.js"]
    assert suppressed[0]["dataflow"]["engine"] == "fortknoxx-dataflow-js/1"
    assert kept[0]["confidence"] == "high"
    assert counts == {"refuted": 1, "confirmed": 1}


@pytest.mark.parametrize(
    "body",
    [
        "if (!isAllowed(req.query.u)) return;\nres.redirect(req.query.u); // SINK",
        "if (ALLOWED.includes(req.query.u)) {\n  res.redirect(req.query.u); // SINK\n}",
        "if (req.query.u !== '/a') throw new Error('no');\nres.redirect(req.query.u); // SINK",
    ],
)
def test_should_not_confirm_behind_an_allow_list_guard(body: str) -> None:
    assert run(build(body), REDIR) == "unknown"
