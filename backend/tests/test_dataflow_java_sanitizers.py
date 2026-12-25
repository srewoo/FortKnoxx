"""Java sanitizers are recognised by the library that provides them, not by name."""

from __future__ import annotations

import pytest

from tests.test_dataflow_java_unresolved import XSS, _verdict

NAME_ONLY = ["matches", "contains", "size", "length", "escapeHtml", "htmlEscape", "encodeForHTML", "parseInt"]


@pytest.mark.parametrize("name", NAME_ONLY)
@pytest.mark.parametrize("receiver", ["helper", "Helper"])
def test_should_not_trust_a_method_for_its_name(receiver: str, name: str) -> None:
    src = (
        "class A extends HttpServlet {\n  private Helper helper;\n"
        "  public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        f'    String p = request.getParameter("p");\n    String v = {receiver}.{name}(p);\n'
        "    response.getWriter().println(v); // SINK\n  }\n}\n"
    )
    assert _verdict(src, XSS) != "refuted"


def _xss(expr: str, imports: str = "") -> str:
    return (
        f"{imports}\nclass A extends HttpServlet {{\n"
        "  public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        f'    String p = request.getParameter("p");\n    String v = {expr};\n'
        "    response.getWriter().println(v); // SINK\n  }\n}\n"
    )


REAL_SANITIZERS = {
    "esapi_qualified": _xss("org.owasp.esapi.ESAPI.encoder().encodeForHTML(p)"),
    "wrapped_over_lines": _xss("org.owasp\n  .esapi\n  .ESAPI\n  .encoder()\n  .encodeForHTML(p)"),
    "commons": _xss("org.apache.commons.lang.StringEscapeUtils.escapeHtml(p)"),
    "commons_imported": _xss(
        "StringEscapeUtils.escapeHtml4(p)", "import org.apache.commons.text.StringEscapeUtils;"
    ),
    "spring": _xss("org.springframework.web.util.HtmlUtils.htmlEscape(p)"),
    "owasp_encoder": _xss("Encode.forHtml(p)", "import org.owasp.encoder.Encode;"),
    "encoder_variable": (
        "class A extends HttpServlet {\n"
        "  public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        '    String p = request.getParameter("p");\n    Encoder encoder = ESAPI.encoder();\n'
        "    String v = encoder.encodeForHTML(p);\n    response.getWriter().println(v); // SINK\n  }\n}\n"
    ),
    "number": _xss('"" + Integer.parseInt(p)'),
    "string_length": _xss('"" + p.length()'),
}


@pytest.mark.parametrize("src", REAL_SANITIZERS.values(), ids=REAL_SANITIZERS.keys())
def test_should_still_refute_a_real_sanitizer(src: str) -> None:
    assert _verdict(src, XSS) == "refuted"


def test_should_not_trust_a_look_alike_library_class() -> None:
    src = _xss("StringEscapeUtils.escapeHtml4(p)", "import com.acme.StringEscapeUtils;")
    assert _verdict(src, XSS) != "refuted"
