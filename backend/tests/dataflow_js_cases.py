"""Paired vulnerable/safe JavaScript snippets for the dataflow verifier tests.

Each body goes inside an Express handler; the sink line carries ``// SINK``.
``vuln`` must never be refuted (and is confirmed); ``safe`` must be refuted.
"""

from __future__ import annotations

PRELUDE = """const express = require('express');
const fs = require('fs');
const path = require('path');
const { exec, execSync, execFile, spawn } = require('child_process');
const escapeHtml = require('escape-html');
const DOMPurify = require('dompurify');
const validator = require('validator');
const axios = require('axios');
const vm = require('vm');
const yaml = require('js-yaml');
const app = express();
const TABLE = 'users';
const BASE = 'https://api.internal.example';
const COLORS = { red: '#f00', blue: '#00f' };
"""

SQL, CMD, PATH, SSRF = "injection.sql", "injection.command", "path_traversal", "ssrf"
CODE, TPL, DESER, XSS, REDIR = (
    "injection.code",
    "injection.template",
    "deserialization",
    "xss",
    "open_redirect",
)

CASES: list[tuple[str, str, str, str]] = [
    (
        "sql_concat_vs_params",
        SQL,
        "db.query('SELECT * FROM t WHERE id=' + req.query.id); // SINK",
        "db.query('SELECT * FROM t WHERE id=?', [req.query.id]); // SINK",
    ),
    (
        "sql_template_vs_number",
        SQL,
        "const id = req.params.id;\ndb.query(`SELECT * FROM t WHERE id=${id}`); // SINK",
        "const id = Number(req.params.id);\ndb.query(`SELECT * FROM t WHERE id=${id}`); // SINK",
    ),
    (
        "sql_sequelize_replacements",
        SQL,
        "sequelize.query(`SELECT * FROM u WHERE n='${req.body.n}'`); // SINK",
        "sequelize.query('SELECT * FROM u WHERE n=:n', { replacements: { n: req.body.n } }); // SINK",
    ),
    (
        "sql_knex_raw",
        SQL,
        "knex.raw('select ' + req.query.c); // SINK",
        "knex.raw('select ??', [req.query.c]); // SINK",
    ),
    (
        "sql_const_table_parseint",
        SQL,
        "const n = req.query.n;\ndb.execute(`SELECT * FROM ${TABLE} LIMIT ${n}`); // SINK",
        "const n = parseInt(req.query.n, 10);\ndb.execute(`SELECT * FROM ${TABLE} LIMIT ${n}`); // SINK",
    ),
    (
        "sql_literal_unary_plus",
        SQL,
        "sequelize.literal('id > ' + req.query.min); // SINK",
        "sequelize.literal('id > ' + +req.query.min); // SINK",
    ),
    (
        "sql_config_object",
        SQL,
        "client.query({ text: 'SELECT ' + req.query.c }); // SINK",
        "client.query({ text: 'SELECT $1', values: [req.query.c] }); // SINK",
    ),
    (
        "sql_destructured_source",
        SQL,
        'const { name } = req.body;\nconnection.query("SELECT \'" + name + "\'"); // SINK',
        "const { name } = { name: 'x' };\nconnection.query(\"SELECT '\" + name + \"'\"); // SINK",
    ),
    (
        "nosql_where",
        SQL,
        "db.collection('a').find({ $where: `this.x > ${req.query.t}` }); // SINK",
        "db.collection('a').find({ x: { $gt: Number(req.query.t) } }); // SINK",
    ),
    (
        "nosql_filter",
        SQL,
        "users.findOne({ name: req.body.name }); // SINK",
        "users.findOne({ name: 'admin' }); // SINK",
    ),
    (
        "cmd_exec_concat",
        CMD,
        "exec('ls ' + req.query.dir); // SINK",
        "exec('ls -l'); // SINK",
    ),
    (
        "cmd_execsync_template",
        CMD,
        "const h = req.query.h;\nexecSync(`ping -c1 ${h}`); // SINK",
        "const h = Number(req.query.h);\nexecSync(`ping -c1 ${h}`); // SINK",
    ),
    (
        "cmd_spawn_shell",
        CMD,
        "spawn('ls', [req.query.d], { shell: true }); // SINK",
        "spawn('ls', ['-l'], { shell: true }); // SINK",
    ),
    (
        "cmd_spawn_binary",
        CMD,
        "spawn(req.query.bin, ['-l']); // SINK",
        "spawn('ls', ['-l', '/tmp']); // SINK",
    ),
    (
        "cmd_execfile_binary",
        CMD,
        "execFile(req.body.tool, () => {}); // SINK",
        "execFile('/usr/bin/uptime', () => {}); // SINK",
    ),
    (
        "cmd_shell_dash_c",
        CMD,
        "spawn('sh', ['-c', req.query.c]); // SINK",
        "spawn('sh', ['-c', 'uptime']); // SINK",
    ),
    (
        "cmd_const_lookup",
        CMD,
        "const tools = { a: 'uptime' };\nexec(req.query.k); // SINK",
        "const tools = { a: 'uptime' };\nexec(tools[req.query.k]); // SINK",
    ),
    (
        "code_eval",
        CODE,
        "eval(req.body.expr); // SINK",
        "eval('1 + 1'); // SINK",
    ),
    (
        "code_new_function",
        CODE,
        "const f = new Function('a', req.body.src); // SINK",
        "const f = new Function('a', 'return a'); // SINK",
    ),
    (
        "code_settimeout_string",
        CODE,
        "setTimeout('run(' + req.query.a + ')', 10); // SINK",
        "setTimeout(() => done(), 10); // SINK",
    ),
    (
        "code_vm",
        CODE,
        "vm.runInNewContext(req.body.code, {}); // SINK",
        "vm.runInNewContext('2 * 3', {}); // SINK",
    ),
    (
        "code_template_family",
        TPL,
        "const preTax = eval(req.body.preTax); // SINK",
        "const preTax = eval('100'); // SINK",
    ),
    (
        "path_readfile",
        PATH,
        "fs.readFile(req.query.f, cb); // SINK",
        "fs.readFile(path.basename(req.query.f), cb); // SINK",
    ),
    (
        "path_join_stream",
        PATH,
        "fs.createReadStream(path.join('/srv', req.params.f)); // SINK",
        "fs.createReadStream(path.join('/srv', path.basename(req.params.f))); // SINK",
    ),
    (
        "path_sendfile",
        PATH,
        "res.sendFile(path.resolve('ftp/', req.params.file)); // SINK",
        "res.sendFile(path.resolve('ftp/', 'readme.md')); // SINK",
    ),
    (
        "path_download",
        PATH,
        "const file = req.query.file;\nres.download('/data/' + file); // SINK",
        "const file = 'a.txt';\nres.download('/data/' + file); // SINK",
    ),
    (
        "xss_send_vs_escape",
        XSS,
        "res.send('<h1>' + req.query.q + '</h1>'); // SINK",
        "res.send('<h1>' + escapeHtml(req.query.q) + '</h1>'); // SINK",
    ),
    (
        "xss_write_vs_encode",
        XSS,
        'res.write(`<a href="/s?q=${req.query.q}">`); // SINK',
        'res.write(`<a href="/s?q=${encodeURIComponent(req.query.q)}">`); // SINK',
    ),
    (
        "xss_status_send_purify",
        XSS,
        "res.status(400).send(req.body.html); // SINK",
        "res.status(400).send(DOMPurify.sanitize(req.body.html)); // SINK",
    ),
    (
        "xss_validator",
        XSS,
        "res.end(req.headers['user-agent']); // SINK",
        "res.end(validator.escape(req.headers['user-agent'])); // SINK",
    ),
    (
        "xss_inner_html",
        XSS,
        "el.innerHTML = location.hash; // SINK",
        "el.innerHTML = '<b>ok</b>'; // SINK",
    ),
    (
        "xss_document_write",
        XSS,
        "document.write(document.URL); // SINK",
        "document.write('<p></p>'); // SINK",
    ),
    (
        "xss_adjacent",
        XSS,
        "el.insertAdjacentHTML('beforeend', window.name); // SINK",
        "el.insertAdjacentHTML('beforeend', COLORS.red); // SINK",
    ),
    (
        "ssrf_fetch",
        SSRF,
        "await fetch(req.query.url); // SINK",
        "await fetch(BASE + '/health'); // SINK",
    ),
    (
        "ssrf_axios_get",
        SSRF,
        "axios.get(`http://${req.query.host}/x`); // SINK",
        "axios.get(`${BASE}/x`); // SINK",
    ),
    (
        "ssrf_config",
        SSRF,
        "axios({ url: req.body.url, method: 'get' }); // SINK",
        "axios({ url: BASE, data: req.body.url }); // SINK",
    ),
    (
        "redirect_query",
        REDIR,
        "res.redirect(req.query.to); // SINK",
        "res.redirect('/home'); // SINK",
    ),
    (
        "redirect_status",
        REDIR,
        "res.redirect(302, req.body.next); // SINK",
        "res.redirect(302, `/item/${parseInt(req.body.next)}`); // SINK",
    ),
    (
        "redirect_location",
        REDIR,
        "window.location.href = location.search; // SINK",
        "window.location.href = '/login'; // SINK",
    ),
    (
        "deser_unserialize",
        DESER,
        "serialize.unserialize(req.cookies.profile); // SINK",
        "serialize.unserialize('{\"a\":1}'); // SINK",
    ),
    (
        "deser_yaml",
        DESER,
        "yaml.load(req.body.doc); // SINK",
        "yaml.load('a: 1'); // SINK",
    ),
    (
        "constant_branch",
        CMD,
        "const DEBUG = true;\nif (DEBUG) {\n  exec(req.query.c); // SINK\n}",
        "const DEBUG = false;\nif (DEBUG) {\n  exec(req.query.c); // SINK\n}",
    ),
    (
        "ternary_constants",
        CMD,
        "const c = req.query.a ? req.query.c : 'ls';\nexec(req.query.c || 'ls'); // SINK",
        "const c = req.query.a ? 'ls -a' : 'ls';\nexec(c); // SINK",
    ),
    (
        "array_join",
        CMD,
        "const parts = ['ls'];\nparts.push(req.query.d);\nexec(parts.join(' ')); // SINK",
        "const parts = ['ls'];\nparts.push('-l');\nexec(parts.join(' ')); // SINK",
    ),
]
