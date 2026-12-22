"""Paired vulnerable/safe Python snippets for the dataflow verifier tests.

Each body goes inside ``@app.route`` handler ``h()``; the sink line carries
``# SINK``. ``vuln`` must never be refuted; ``safe`` must be refuted.
"""

from __future__ import annotations

PRELUDE = """import os, sys, subprocess, shlex, pickle, yaml, html, ast, requests, httpx
from flask import request, redirect, url_for, render_template_string, send_file, send_from_directory, Markup, make_response
from markupsafe import escape
from werkzeug.utils import secure_filename
from urllib.request import urlopen
from django.http import HttpResponse, HttpResponseRedirect
TABLE = "users"
BASE = "https://api.internal.example"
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
        'uid = request.args["id"]\ncur.execute("SELECT * FROM t WHERE id=" + uid)  # SINK',
        'uid = request.args["id"]\ncur.execute("SELECT * FROM t WHERE id=%s", (uid,))  # SINK',
    ),
    (
        "sql_fstring_vs_int",
        SQL,
        'uid = request.form["id"]\ncur.execute(f"SELECT * FROM t WHERE id={uid}")  # SINK',
        'uid = int(request.form["id"])\ncur.execute(f"SELECT * FROM t WHERE id={uid}")  # SINK',
    ),
    (
        "sql_percent_vs_const_table",
        SQL,
        'n = request.values["n"]\nq = "SELECT * FROM t WHERE n=\'%s\'" % n\ncur.execute(q)  # SINK',
        'n = request.values["n"]\nq = f"SELECT * FROM {TABLE} WHERE n=?"\ncur.execute(q, [n])  # SINK',
    ),
    (
        "sql_django_raw",
        SQL,
        'n = request.GET["n"]\nUser.objects.raw("SELECT * FROM u WHERE n=\'" + n + "\'")  # SINK',
        'n = request.GET["n"]\nUser.objects.raw("SELECT * FROM u WHERE n=%s", [n])  # SINK',
    ),
    (
        "sql_json_body",
        SQL,
        'd = request.get_json()\ncur.executemany("INSERT INTO t VALUES (" + d["v"] + ")", [])  # SINK',
        'd = request.get_json()\ncur.executemany("INSERT INTO t VALUES (?)", [d["v"]])  # SINK',
    ),
    (
        "cmd_system_vs_quote",
        CMD,
        'name = request.args["n"]\nos.system("ls " + name)  # SINK',
        'name = request.args["n"]\nos.system("ls " + shlex.quote(name))  # SINK',
    ),
    (
        "cmd_shell_true_vs_list",
        CMD,
        'h = request.args["h"]\nsubprocess.run("ping -c1 " + h, shell=True)  # SINK',
        'h = request.args["h"]\nsubprocess.run(["ping", "-c1", "localhost"], timeout=h)  # SINK',
    ),
    ("cmd_popen_input_vs_const", CMD, "os.popen(input())  # SINK", 'os.popen("uptime")  # SINK'),
    (
        "cmd_fstring_vs_const",
        CMD,
        'host = request.cookies["h"]\ncmd = f"nslookup {host}"\nsubprocess.check_output(cmd, shell=True)  # SINK',
        'cmd = f"nslookup {BASE}"\nsubprocess.check_output(cmd, shell=True)  # SINK',
    ),
    ("cmd_argv", CMD, "os.system(sys.argv[1])  # SINK", 'os.system(len(sys.argv) and "true")  # SINK'),
    (
        "path_open_vs_basename",
        PATH,
        'f = request.args["f"]\nopen(os.path.join("/srv", f))  # SINK',
        'f = request.args["f"]\nopen(os.path.join("/srv", os.path.basename(f)))  # SINK',
    ),
    (
        "path_send_file_vs_secure_filename",
        PATH,
        'return send_file("/srv/" + request.args["f"])  # SINK',
        'return send_file("/srv/" + secure_filename(request.args["f"]))  # SINK',
    ),
    (
        "path_send_from_directory",
        PATH,
        'return send_from_directory(request.args["d"], "a.txt")  # SINK',
        'return send_from_directory("/srv", request.args["f"])  # SINK',
    ),
    (
        "path_pathlib_div",
        PATH,
        'from pathlib import Path\nopen(Path("/srv") / request.args["f"])  # SINK',
        'from pathlib import Path\nopen(Path("/srv") / "fixed.txt")  # SINK',
    ),
    (
        "ssrf_requests",
        SSRF,
        'requests.get(request.args["u"])  # SINK',
        'requests.get(BASE + "/status", params={"q": request.args["u"]})  # SINK',
    ),
    (
        "ssrf_urlopen",
        SSRF,
        'urlopen(request.args["u"])  # SINK',
        'urlopen("https://example.org/feed")  # SINK',
    ),
    (
        "ssrf_httpx_fstring",
        SSRF,
        "httpx.get(f\"http://{request.args['host']}/x\")  # SINK",
        'httpx.get(f"{BASE}/x")  # SINK',
    ),
    (
        "ssrf_session_request",
        SSRF,
        'session.request("GET", request.json["u"])  # SINK',
        'session.request(request.json["m"], BASE)  # SINK',
    ),
    ("code_eval", CODE, 'return str(eval(request.args["e"]))  # SINK', 'return str(eval("1 + 1"))  # SINK'),
    ("code_exec", CODE, 'exec(request.form["c"])  # SINK', 'exec("x = 1")  # SINK'),
    (
        "code_literal_eval_safe",
        CODE,
        'eval(request.args["e"])  # SINK',
        'ast.literal_eval(request.args["e"])  # SINK',
    ),
    (
        "tpl_render_string",
        TPL,
        'return render_template_string("Hello " + request.args["n"])  # SINK',
        'return render_template_string("Hello {{ n }}", n=request.args["n"])  # SINK',
    ),
    (
        "tpl_jinja_template",
        TPL,
        'from jinja2 import Template\nTemplate(request.args["t"]).render()  # SINK',
        'from jinja2 import Template\nTemplate("static {{ x }}").render(x=request.args["t"])  # SINK',
    ),
    (
        "deser_pickle",
        DESER,
        "return pickle.loads(request.data)  # SINK",
        'return pickle.loads(b"\\x80\\x04N.")  # SINK',
    ),
    (
        "deser_yaml_load_vs_safe_load",
        DESER,
        "return yaml.load(request.data)  # SINK",
        "return yaml.safe_load(request.data)  # SINK",
    ),
    (
        "deser_yaml_loader_kw",
        DESER,
        "return yaml.load(request.data, Loader=yaml.Loader)  # SINK",
        "return yaml.load(request.data, Loader=yaml.SafeLoader)  # SINK",
    ),
    (
        "xss_return_fstring",
        XSS,
        'n = request.args["n"]\nreturn f"<h1>{n}</h1>"  # SINK',
        'n = request.args["n"]\nreturn f"<h1>{escape(n)}</h1>"  # SINK',
    ),
    (
        "xss_httpresponse_html_escape",
        XSS,
        'return HttpResponse("<b>" + request.GET["n"] + "</b>")  # SINK',
        'return HttpResponse("<b>" + html.escape(request.GET["n"]) + "</b>")  # SINK',
    ),
    (
        "xss_markup",
        XSS,
        'return Markup(request.args["x"])  # SINK',
        'return Markup(escape(request.args["x"]))  # SINK',
    ),
    (
        "xss_int_coercion",
        XSS,
        'return "<p>" + request.args["n"] + "</p>"  # SINK',
        'return "<p>" + str(int(request.args["n"])) + "</p>"  # SINK',
    ),
    (
        "redirect_flask",
        REDIR,
        'return redirect(request.args["next"])  # SINK',
        'return redirect(url_for("home", next=request.args["next"]))  # SINK',
    ),
    (
        "redirect_django",
        REDIR,
        'return HttpResponseRedirect(request.GET["u"])  # SINK',
        'return HttpResponseRedirect("/home")  # SINK',
    ),
    (
        "dead_branch",
        CMD,
        'if request.args:\n    os.system(request.args["c"])  # SINK',
        'if False:\n    os.system(request.args["c"])  # SINK',
    ),
    (
        "branch_merge",
        CMD,
        'x = "ls"\nif request.args:\n    x = request.args["q"]\nos.system(x)  # SINK',
        'x = "ls"\nif request.args:\n    x = "pwd"\nos.system(x)  # SINK',
    ),
    (
        "dict_precision",
        CMD,
        'cfg = {"cmd": "ls", "arg": request.args["a"]}\nos.system(cfg["arg"])  # SINK',
        'cfg = {"cmd": "ls", "arg": request.args["a"]}\nos.system(cfg["cmd"])  # SINK',
    ),
    (
        "list_append",
        CMD,
        'p = ["ls"]\np.append(request.args["x"])\nos.system(" ".join(p))  # SINK',
        'p = ["ls"]\np.append("-l")\nos.system(" ".join(p))  # SINK',
    ),
    (
        "augmented_assign",
        SQL,
        'q = "SELECT 1 WHERE "\nq += request.args["w"]\ncur.execute(q)  # SINK',
        'q = "SELECT 1 WHERE "\nq += "x = 1"\ncur.execute(q)  # SINK',
    ),
    (
        "for_loop_items",
        CMD,
        'for c in request.args.getlist("c"):\n    os.system(c)  # SINK',
        'for c in ["ls", "pwd"]:\n    os.system(c)  # SINK',
    ),
    (
        "try_except_merge",
        CMD,
        'try:\n    x = "ls"\nexcept Exception:\n    x = request.args["c"]\nos.system(x)  # SINK',
        'try:\n    x = "ls"\nexcept Exception:\n    x = "pwd"\nos.system(x)  # SINK',
    ),
    (
        "tuple_unpack",
        CMD,
        'a, b = "x", request.args["b"]\nos.system(b)  # SINK',
        'a, b = "x", request.args["b"]\nos.system(a)  # SINK',
    ),
]
