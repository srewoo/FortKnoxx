"""Escaping only counts while the escaped text is intact and correctly placed.

Every ``unknown`` case here was once ``refuted``, i.e. a real finding hidden.
"""

import pytest

from engines.triage.dataflow.go_verifier import GoAdapter
from engines.triage.dataflow.js_verifier import JsAdapter
from engines.triage.dataflow.python_verifier import verify_python
from engines.triage.dataflow.verifier import verify_java

CMD = "injection.command"
Q = "shlex.quote(request.args['q'])"
E = "html.escape(request.args['q'])"


def _python(body: str, family: str) -> str:
    lines = body.split("\n")
    head = "from flask import request\nimport html, shlex, os\ndef f(db, x):\n"
    source = head + "".join(f"    {line}\n" for line in lines)
    return verify_python(source.encode(), 3 + len(lines), family).status


@pytest.mark.parametrize(
    ("body", "family", "expected"),
    [
        (f"os.system('ls ' + {Q})", CMD, "refuted"),
        (f"os.system('ls {{}}'.format({Q}))", CMD, "refuted"),
        (f"m = \"can't list\"\nos.system('ls ' + {Q})", CMD, "refuted"),
        ("os.system('ls ' + str(request.args['q'].find('x')))", CMD, "refuted"),
        (f"os.system('ls ' + {Q}.replace(\"'\", ''))", CMD, "unknown"),
        (f"s = {Q}.strip(\"'\")\nos.system('ls ' + s)", CMD, "unknown"),
        (f"s = {Q}\nos.system('ls ' + s[1:-1])", CMD, "unknown"),
        (f"os.system(\"ls '{{}}'\".format({Q}))", CMD, "unknown"),
        (f"os.system(\"ls '%s'\" % {Q})", CMD, "unknown"),
        (f'os.system("ls \'" + {Q} + "\'")', CMD, "unknown"),
        (f"os.system('bash -c ' + {Q})", CMD, "unknown"),
        ("os.system(db.users.find(request.args['q']))", CMD, "unknown"),
        ("os.system(x.count(request.args['q']))", CMD, "unknown"),
        (f"return HttpResponse('<b>' + {E} + '</b>')", "xss", "refuted"),
        (f"return HttpResponse('<b title=\"' + {E} + '\">')", "xss", "refuted"),
        (f"return HttpResponse('<script>' + {E} + '</script>')", "xss", "unknown"),
        (f"return HttpResponse('<a href=\"' + {E} + '\">')", "xss", "unknown"),
        (f"return HttpResponse('<a href=\"/s?q=' + {E} + '\">')", "xss", "refuted"),
        (f'return HttpResponse("<b title=\'x " + {E} + "\'>")', "xss", "unknown"),
        (f"return HttpResponse('<b id=' + {E} + '>')", "xss", "unknown"),
        (f"return HttpResponse('<b id=%s>' % {E})", "xss", "unknown"),
        ("return HttpResponse(html.escape(request.args['q'], quote=False))", "xss", "unknown"),
        (f"return HttpResponse(html.unescape({E}))", "xss", "unknown"),
    ],
)
def test_python(body, family, expected):
    assert _python(body, family) == expected


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("res.send('<b>' + e(req.query.q) + '</b>')", "refuted"),
        ("res.send(`<b>${e(req.query.q)}</b>`)", "refuted"),
        ("res.send('<b>' + e(req.query.q).replace(/&lt;/g, '<'))", "unknown"),
        ("res.send('<b>' + e(req.query.q).slice(1))", "unknown"),
        ("res.send('<script>var a=' + e(req.query.q) + '</script>')", "unknown"),
        ("res.send('<a href=\"' + e(req.query.q) + '\">x</a>')", "unknown"),
        ("res.send(`<b id=${e(req.query.q)}>`)", "unknown"),
        ("res.send(db.users.indexOf(req.query.q))", "unknown"),
    ],
)
def test_javascript(body, expected):
    source = f"const e=require('escape-html');const app=require('express')();app.get('/',(req,res)=>{{\n{body}\n}});"
    assert JsAdapter().verify(source.encode(), 2, "xss", path="a.js").status == expected


@pytest.mark.parametrize(
    ("template", "value", "expected"),
    [
        ("<b>%s</b>", 'html.EscapeString(r.FormValue("q"))', "refuted"),
        ("<b>%s</b>", 'html.EscapeString(r.FormValue("q"))[1:]', "unknown"),
        ("<script>%s</script>", 'html.EscapeString(r.FormValue("q"))', "unknown"),
        ("<a href=%s>", 'html.EscapeString(r.FormValue("q"))', "unknown"),
        ("<b id=%s>", 'html.EscapeString(r.FormValue("q"))', "unknown"),
    ],
)
def test_go(template, value, expected):
    source = (
        'package m\nimport ("fmt";"html";"net/http")\n'
        f'func h(w http.ResponseWriter, r *http.Request) {{\nfmt.Fprintf(w, "{template}", {value})\n}}\n'
    )
    assert GoAdapter().verify(source.encode(), 4, "xss", path="a.go").status == expected


@pytest.mark.parametrize(
    ("argument", "expected"),
    [
        ("s", "refuted"),
        ('"<b>" + s.toString() + "</b>"', "refuted"),
        ('s.replace("&lt;", "<")', "unknown"),
        ("s.substring(1)", "unknown"),
        ("Decoder.decodeForHTML(s)", "unknown"),
        ('"<script>" + s + "</script>"', "unknown"),
        ('"<a href=\\"" + s + "\\">"', "unknown"),
        ('"<b id=" + s + ">"', "unknown"),
    ],
)
def test_java(argument, expected):
    source = (
        "class A { protected void doGet(HttpServletRequest request, HttpServletResponse response) {\n"
        ' String s = HtmlUtils.htmlEscape(request.getParameter("q"));\n'
        f" response.getWriter().write({argument});\n}} }}"
    )
    assert verify_java(source.encode(), 3, "xss").status == expected
