"""Attacks on the JS verifier: genuinely vulnerable code must never be refuted."""

from __future__ import annotations

import textwrap

import pytest

from engines.triage.dataflow.js_verifier import verify_js
from tests.dataflow_js_cases import CMD, PATH, PRELUDE, REDIR, SQL, SSRF, XSS

Q = "req.query.c"

ATTACKS: dict[str, tuple[str, str]] = {
    "nested_destructure_default": (
        "const { a: { b = 'ls' } = {} } = req.body;\nexec(b); // SINK",
        CMD,
    ),
    "array_destructure": (f"const [, second = 'x'] = {Q}.split(' ');\nexec(second); // SINK", CMD),
    "reassign_branch": (f"let c = 'ls';\nif (flag) {{ c = {Q}; }}\nexec(c); // SINK", CMD),
    "reassign_loop_after_sink": (f"let c = 'ls';\nfor (;;) {{\n  exec(c); // SINK\n  c = {Q};\n}}", CMD),
    "reassign_switch": (
        f"let c = 'ls';\nswitch (k) {{ case 1: c = {Q}; break; default: c = 'a'; }}\nexec(c); // SINK",
        CMD,
    ),
    "reassign_try": (
        f"let c = 'ls';\ntry {{ c = JSON.parse({Q}); }} catch (e) {{}} finally {{ exec(c); }} // SINK",
        CMD,
    ),
    "destructure_assignment": ("let c = 'ls';\n({ c } = req.body);\nexec(c); // SINK", CMD),
    "array_swap": (f"let a = 'ls', b = {Q};\n[a, b] = [b, a];\nexec(a); // SINK", CMD),
    "arrow_chain": (f"const a = (x) => x;\nconst b = (x) => a(x) + ' -l';\nexec(b({Q})); // SINK", CMD),
    "map_join": (f"const c = [{Q}, 'x'].map((s) => s.trim()).join(' ');\nexec(c); // SINK", CMD),
    "map_callback_injects": (f"const c = ['a'].map(() => {Q}).join(' ');\nexec(c); // SINK", CMD),
    "reduce": (f"const c = ['a'].reduce((acc) => acc + {Q}, '');\nexec(c); // SINK", CMD),
    "object_assign": ("const o = { c: 'ls' };\nObject.assign(o, req.body);\nexec(o.c); // SINK", CMD),
    "object_spread": ("const o = { c: 'ls', ...req.body };\nexec(o.c); // SINK", CMD),
    "array_spread": ("const p = ['ls', ...req.query.list];\nexec(p.join(' ')); // SINK", CMD),
    "template_tag": (f"const c = shell`ls ${{{Q}}}`;\nexec(c); // SINK", CMD),
    "ternary": (f"const c = flag ? {Q} : 'ls';\nexec(c); // SINK", CMD),
    "closure_later": (f"let c = 'ls';\nconst go = () => exec(c); // SINK\nc = {Q};\ngo();", CMD),
    "closure_setter": (f"let c = 'ls';\nfunction set(v) {{ c = v; }}\nset({Q});\nexec(c); // SINK", CMD),
    "class_field": ("class R { cmd = 'ls'; run() { exec(this.cmd); } } // SINK\nnew R().run();", CMD),
    "async_await": (f"const c = await Promise.resolve({Q});\nexec(c); // SINK", CMD),
    "or_default": (f"const c = {Q} || 'ls';\nexec(c); // SINK", CMD),
    "nullish": (f"let c;\nc ??= {Q};\nexec(c); // SINK", CMD),
    "optional_chaining": ("exec(req.body?.tool?.cmd); // SINK", CMD),
    "alias_via_or": (f"const o = {{ c: 'ls' }};\nconst p = o || {{}};\np.c = {Q};\nexec(o.c); // SINK", CMD),
    "alias_via_ternary": (
        f"const o = ['ls'];\nconst p = flag ? o : [];\np.push({Q});\nexec(o.join()); // SINK",
        CMD,
    ),
    "nested_alias": (
        f"const o = {{ i: {{ c: 'ls' }} }};\nconst {{ i }} = o;\ni.c = {Q};\nexec(o.i.c); // SINK",
        CMD,
    ),
    "object_values_alias": (
        f"const o = {{ i: {{ c: 'ls' }} }};\nObject.values(o)[0].c = {Q};\nexec(o.i.c); // SINK",
        CMD,
    ),
    "bound_push": (
        f"const a = ['ls'];\nconst add = a.push.bind(a);\nadd({Q});\nexec(a.join(' ')); // SINK",
        CMD,
    ),
    "for_of_mutation": (
        f"const l = [{{ c: 'ls' }}];\nfor (const x of l) x.c = {Q};\nexec(l[0].c); // SINK",
        CMD,
    ),
    "for_var_leaks": (
        "const c = 'ls';\nfunction f() {\n  for (var c of req.query.l) {}\n  exec(c); // SINK\n}\nf();",
        CMD,
    ),
    "for_of_assign": ("let c = 'ls';\nfor (c of req.query.l) {}\nexec(c); // SINK", CMD),
    "named_fn_expression": ("const g = 'ls';\nconst f = function g() { exec(g); }; // SINK", CMD),
    "rest_helper": (
        f"function f(a, ...r) {{ return a + r.join(' '); }}\nexec(f('ls', 'x', {Q})); // SINK",
        CMD,
    ),
    "helper_arguments": (f"function f() {{ return arguments[0]; }}\nexec(f({Q})); // SINK", CMD),
    "helper_outer_state": (f"let s = 'ls';\nfunction f() {{ return s; }}\ns = {Q};\nexec(f()); // SINK", CMD),
    "getter": (f"const o = {{ get c() {{ return {Q}; }} }};\nexec(o.c); // SINK", CMD),
    "to_string": (f"const o = {{ toString: () => {Q} }};\nexec('ls ' + o); // SINK", CMD),
    "computed_key": (f"const o = {{ [k]: {Q} }};\nexec(o.z); // SINK", CMD),
    "literal_eval_rebinds": ("let c = 'ls';\neval('c = req.query.c');\nexec(c); // SINK", CMD),
    "other_sink_same_line": ("exec('ls'); legacyShell(userCmd); // SINK", CMD),
    "builder_chain": (f"knex('t').where('a', 1).whereRaw({Q}); // SINK", SQL),
    "builder_chain_unknown": ("User.where('a').equals(value).exec(); // SINK", SQL),
    "redirect_status_last": ("res.redirect(req.query.u, 301); // SINK", REDIR),
    "sendfile_root": ("res.sendFile('a.txt', { root: req.query.r }); // SINK", PATH),
    "symlink_target": ("fs.symlinkSync('/safe', req.query.p); // SINK", PATH),
    "config_spread": ("axios({ url: '/a', ...req.body }); // SINK", SSRF),
    "base_url": ("axios({ url: '/a', baseURL: req.body.b }); // SINK", SSRF),
    "sanitised_then_decoded": ("res.send(decodeURIComponent(encodeURIComponent(req.query.q))); // SINK", XSS),
    "sanitised_then_sliced": ("res.send(escapeHtml(req.query.q).substring(1)); // SINK", XSS),
    "sanitised_wrong_family": ("fs.readFileSync(encodeURIComponent(req.query.q)); // SINK", PATH),
    "sanitised_or_raw": ("res.send(flag ? escapeHtml(req.query.q) : req.query.q); // SINK", XSS),
    "shadowed_sanitiser": ("const escapeHtml = (s) => s;\nres.send(escapeHtml(req.query.q)); // SINK", XSS),
    "purify_with_options": ("res.send(DOMPurify.sanitize(req.query.q, opts)); // SINK", XSS),
    "spawn_opaque_options": (f"spawn('ls', [{Q}], options); // SINK", CMD),
    "spawn_interpreter": (f"spawn('/usr/bin/python', ['-c', {Q}]); // SINK", CMD),
    "json_body_length": ("res.send(req.body.length); // SINK", XSS),
    "sql_params_but_concat": ("db.query('select ' + req.query.a + ' where x=?', [1]); // SINK", SQL),
    "sql_object_text": ("db.query({ sql: 'select ' + req.query.a }); // SINK", SQL),
    "multiline": (f"db.query(\n  'select ' +\n  {Q} // SINK\n);", SQL),
    "inner_function_param_shadow": (f"const c = 'ls';\n[{Q}].forEach((c) => exec(c)); // SINK", CMD),
    "catch_shadow": (f"const e = 'ls';\ntry {{ go({Q}); }} catch (e) {{ exec(e); }} // SINK", CMD),
    "while_true_dead_false": (f"let on = false;\non = true;\nif (on) exec({Q}); // SINK", CMD),
    "object_flag_mutated": (
        f"const cfg = {{ debug: false }};\ncfg.debug = true;\nif (cfg.debug) exec({Q}); // SINK",
        CMD,
    ),
    "flag_via_alias": (
        f"const cfg = {{ debug: false }};\nenable(cfg);\nif (cfg.debug) exec({Q}); // SINK",
        CMD,
    ),
}


def run(body: str, family: str) -> str:
    src = PRELUDE + "app.post('/h', async (req, res) => {\n" + textwrap.indent(body, "  ") + "\n});\n"
    line = next(i + 1 for i, text in enumerate(src.split("\n")) if "// SINK" in text)
    return verify_js(src.encode(), line, family, path="a.js").status


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_should_never_refute_a_vulnerable_snippet(name: str) -> None:
    body, family = ATTACKS[name]
    assert run(body, family) != "refuted"


def test_should_not_refute_a_query_given_only_a_callback() -> None:
    assert run("db.where(function () { return this.x > req.query.a; }); // SINK", SQL) != "refuted"


@pytest.mark.parametrize(
    "body",
    [
        "const o = { c: 'ls' };\nsetTimeout(() => { o.c = req.query.c; });\nexec(o.c); // SINK",
        "const l = ['ls'];\nl.fill(req.query.c);\nexec(l.join(' ')); // SINK",
        "const o = { c: 'ls' };\nconst get = () => o;\nget().c = req.query.c;\nexec(o.c); // SINK",
        "const o = { c: 'ls' };\nconst all = [];\nall.push(o);\nall[0].c = req.query.c;\nexec(o.c); // SINK",
        "const o = {};\no.c = req;\nexec(o.c.query.x); // SINK",
        "const c = helper(req);\nfunction helper(r) { return r.query.c; }\nexec(c); // SINK",
        "function pick(x) { if (x) return 'ls'; return req.query.c; }\nexec(pick(1)); // SINK",
        "class K { static cmd = 'ls'; }\nK.cmd = req.query.c;\nexec(K.cmd); // SINK",
        "let c = 'ls';\nc = d = req.query.c;\nexec(c); // SINK",
        "for (const k in req.body) {\n  exec(k); // SINK\n}",
    ],
)
def test_should_never_refute_mutation_through_references(body: str) -> None:
    assert run(body, CMD) != "refuted"


@pytest.mark.parametrize(
    ("source", "family"),
    [
        ("setTimeout(() => {\n  runIt(x) // SINK\n}, 250)", "injection.code"),
        ("axios({ url: '/a', onProgress: () => {\n  go(x) // SINK\n} })", SSRF),
        ("db.find({ a: 1 }, (e) => {\n  legacy(e.sql) // SINK\n})", SQL),
        ("el.innerHTML = items.map((i) => {\n  return i.x // SINK\n}).join('')", XSS),
    ],
)
def test_should_not_judge_callback_bodies_by_the_enclosing_sink(source: str, family: str) -> None:
    line = next(i + 1 for i, text in enumerate(source.split("\n")) if "// SINK" in text)
    assert verify_js(source.encode(), line, family, path="a.js").status == "unknown"
