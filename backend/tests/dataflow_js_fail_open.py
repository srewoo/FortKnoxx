"""Snippets whose flow is deliberately unmodelled: the verdict must be ``unknown``."""

from __future__ import annotations

from tests.dataflow_js_cases import CMD, SQL, XSS

FAIL_OPEN: dict[str, tuple[str, str]] = {
    "unknown_helper": ("const c = makeCmd('ls');\nexec(c); // SINK", CMD),
    "unknown_parameter": ("run((c) => exec(c)); // SINK", CMD),
    "this_field": ("exec(this.command); // SINK", CMD),
    "dynamic_property": ("exec(registry[req.query.k]); // SINK", CMD),
    "spread_unknown": ("const a = [...pieces];\nexec(a.join(' ')); // SINK", CMD),
    "spread_args": ("exec(...argsFor('x')); // SINK", CMD),
    "proxy": ("const p = new Proxy({ c: 'ls' }, h);\nexec(p.c); // SINK", CMD),
    "eval_elsewhere": ("let c = 'ls';\neval(req.body.x);\nexec(c); // SINK", CMD),
    "promise_chain": ("load().then((c) => exec(c)); // SINK", CMD),
    "awaited_unknown": ("const c = await db.lookup('x');\nexec(c); // SINK", CMD),
    "closure_mutation": ("let c = 'ls';\nitems.forEach((i) => { c = i.cmd; });\nexec(c); // SINK", CMD),
    "aliased_object": (
        "const o = { c: 'ls' };\nconst p = o;\np.c = fromElsewhere();\nexec(o.c); // SINK",
        CMD,
    ),
    "object_passed_out": ("const o = { c: 'ls' };\nfill(o);\nexec(o.c); // SINK", CMD),
    "regex_guard": (
        "const h = req.query.h;\nif (!/^[a-z]+$/.test(h)) return;\nexec('ping ' + h); // SINK",
        CMD,
    ),
    "implicit_global": ("exec(globalCmd); // SINK", CMD),
    "env_var": ("exec(process.env.CMD); // SINK", CMD),
    "session_value": ("db.query('SELECT ' + req.session.col); // SINK", SQL),
    "tagged_template": ("const q = sql`select ${req.query.c}`;\ndb.query(q); // SINK", SQL),
    "replace_sanitiser": ("exec('ls ' + req.query.d.replace(/[^a-z]/g, '')); // SINK", CMD),
    "no_sink_on_line": ("const y = 1; // SINK", CMD),
    "argv_tainted_element": ("execFile('git', ['clone', req.query.repo]); // SINK", CMD),
    "for_of_elements": ("for (const c of jobs) {\n  exec(c.line); // SINK\n}", CMD),
    "catch_param": ("try { go(); } catch (e) { exec(e.hint); } // SINK", CMD),
    "sanitiser_wrong_family": ("exec('ls ' + encodeURI(someName)); // SINK", CMD),
    "sanitised_plus_unknown": ("res.send(banner() + escapeHtml(req.query.q)); // SINK", XSS),
}
