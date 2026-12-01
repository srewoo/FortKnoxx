"""Generate rules/fortknoxx/java-taint.yaml.

WHY generated: Semgrep's YAML loader rejects anchors/aliases, but the same
source + sanitizer lists repeat across every rule. Keeping them once here
avoids drift. Run: ``python rules/gen_java_taint.py`` then commit the YAML.

Sources follow CodeQL's default *remote* threat model for Java (servlet
request data, cookies, headers, sockets, URL connections). Operator-
controlled inputs (env vars, system properties, local files) are excluded.
"""

from __future__ import annotations

from pathlib import Path

import yaml

SOURCES = [
    {"pattern": "(javax.servlet.http.HttpServletRequest $REQ).$M(...)"},
    {"pattern": "(jakarta.servlet.http.HttpServletRequest $REQ).$M(...)"},
    {"pattern": "(javax.servlet.ServletRequest $REQ).$M(...)"},
    {"pattern": "(HttpServletRequest $REQ).$M(...)"},
    {"pattern": "(java.net.Socket $S).getInputStream()"},
    {"pattern": "(Socket $S).getInputStream()"},
    {"pattern": "(java.net.URLConnection $C).getInputStream()"},
    {"pattern": "(URLConnection $C).getInputStream()"},
    {"pattern": "(HttpURLConnection $C).getInputStream()"},
]
SOURCE_METHOD_FILTER = {
    "metavariable-regex": {
        "metavariable": "$M",
        "regex": "^(getParameter|getParameterValues|getParameterMap|getParameterNames|getHeader|getHeaders"
                 "|getHeaderNames|getCookies|getQueryString|getInputStream|getReader|getRequestURI"
                 "|getRequestURL|getPathInfo|getPart|getParts)$",
    }
}


def _sources() -> list[dict]:
    servlet = {"patterns": [{"pattern-either": SOURCES[:4]}, SOURCE_METHOD_FILTER]}
    return [servlet, *SOURCES[4:]]


NUMERIC_SANITIZERS = [
    {"pattern": "Integer.parseInt(...)"},
    {"pattern": "Integer.valueOf(...)"},
    {"pattern": "Long.parseLong(...)"},
    {"pattern": "Long.valueOf(...)"},
    {"pattern": "Double.parseDouble(...)"},
    {"pattern": "Boolean.parseBoolean(...)"},
    {"pattern": "java.util.UUID.fromString(...)"},
]


def rule(rid: str, cwe: str, msg: str, sinks: list[str], *, sanitizers: list[str] = (), focus: bool = True,
         severity: str = "ERROR", owasp: str = "A03:2021 - Injection") -> dict:
    sink_patterns = [{"pattern": s} for s in sinks]
    sink: dict = {"patterns": [{"pattern-either": sink_patterns}, {"focus-metavariable": "$X"}]} if focus \
        else {"pattern-either": sink_patterns}
    return {
        "id": rid,
        "languages": ["java"],
        "severity": severity,
        "message": msg,
        "metadata": {
            "cwe": cwe,
            "owasp": owasp,
            "category": "security",
            "confidence": "HIGH",
            "source": "fortknoxx",
            "threat-model": "remote",
        },
        "mode": "taint",
        "pattern-sources": _sources(),
        "pattern-sanitizers": [*NUMERIC_SANITIZERS, *({"pattern": s} for s in sanitizers)],
        "pattern-sinks": [sink],
    }


RULES = [
    rule("fortknoxx-java-sqli", "CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
         "Remote input is concatenated into SQL. Use PreparedStatement with bound parameters.",
         ["(java.sql.Statement $S).executeQuery($X, ...)", "(java.sql.Statement $S).execute($X, ...)",
          "(java.sql.Statement $S).executeUpdate($X, ...)", "(java.sql.Statement $S).executeLargeUpdate($X, ...)",
          "(java.sql.Statement $S).addBatch($X)", "(java.sql.Connection $C).prepareStatement($X, ...)",
          "(java.sql.Connection $C).prepareCall($X, ...)", "(Statement $S).executeQuery($X, ...)",
          "(Statement $S).execute($X, ...)", "(Statement $S).executeUpdate($X, ...)", "(Statement $S).addBatch($X)",
          "(Connection $C).prepareStatement($X, ...)", "(Connection $C).prepareCall($X, ...)",
          "$JDBC.queryForObject($X, ...)", "$JDBC.queryForList($X, ...)", "$JDBC.update($X, ...)",
          "$EM.createNativeQuery($X, ...)", "$EM.createQuery($X, ...)"],
         sanitizers=["$ENC.encodeForSQL(...)"]),
    rule("fortknoxx-java-cmdi", "CWE-78: Improper Neutralization of Special Elements used in an OS Command",
         "Remote input reaches an OS command. Avoid shells; pass a fixed argv and validate against an allow-list.",
         ["(Runtime $R).exec($X, ...)", "Runtime.getRuntime().exec($X, ...)", "new ProcessBuilder($X, ...)",
          "(ProcessBuilder $P).command($X, ...)"],
         sanitizers=["$ENC.encodeForOS(...)"]),
    rule("fortknoxx-java-ldapi", "CWE-90: Improper Neutralization of Special Elements used in an LDAP Query",
         "Remote input is used in an LDAP search filter. Escape it (e.g. ESAPI encodeForLDAP).",
         ["(javax.naming.directory.DirContext $D).search($N, $X, ...)", "(DirContext $D).search($N, $X, ...)",
          "(InitialDirContext $D).search($N, $X, ...)", "(javax.naming.directory.InitialDirContext $D).search($N, $X, ...)"],
         sanitizers=["$ENC.encodeForLDAP(...)", "$ENC.encodeForDN(...)"]),
    rule("fortknoxx-java-xpathi", "CWE-643: Improper Neutralization of Data within XPath Expressions",
         "Remote input is used to build an XPath expression. Use XPathVariableResolver.",
         ["(javax.xml.xpath.XPath $X0).evaluate($X, ...)", "(javax.xml.xpath.XPath $X0).compile($X)",
          "(XPath $X0).evaluate($X, ...)", "(XPath $X0).compile($X)"],
         sanitizers=["$ENC.encodeForXPath(...)", "StringEscapeUtils.escapeXml(...)",
                     "StringEscapeUtils.escapeXml10(...)", "StringEscapeUtils.escapeXml11(...)"]),
    rule("fortknoxx-java-path-traversal", "CWE-22: Improper Limitation of a Pathname to a Restricted Directory",
         "Remote input is used as a file path. Canonicalise and confirm it stays inside the allowed directory.",
         ["new java.io.File($X)", "new java.io.File($D, $X)", "new File($X)", "new File($D, $X)",
          "new java.io.FileInputStream($X, ...)", "new FileInputStream($X, ...)",
          "new java.io.FileOutputStream($X, ...)", "new FileOutputStream($X, ...)",
          "new java.io.FileReader($X, ...)", "new FileReader($X, ...)", "new java.io.FileWriter($X, ...)",
          "new FileWriter($X, ...)", "java.nio.file.Paths.get($X, ...)", "Paths.get($X, ...)",
          "java.nio.file.Path.of($X, ...)", "Path.of($X, ...)", "new java.io.RandomAccessFile($X, ...)"],
         owasp="A01:2021 - Broken Access Control"),
    rule("fortknoxx-java-open-redirect", "CWE-601: URL Redirection to Untrusted Site ('Open Redirect')",
         "Remote input controls a redirect target. Validate it against an allow-list.",
         ["(HttpServletResponse $R).sendRedirect($X)", "(javax.servlet.http.HttpServletResponse $R).sendRedirect($X)",
          "(HttpServletResponse $R).setHeader(\"Location\", $X)"],
         severity="WARNING", owasp="A01:2021 - Broken Access Control"),
    rule("fortknoxx-java-xss", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
         "Remote input is written to the HTTP response without HTML encoding.",
         ["(HttpServletResponse $R).getWriter().$W($X, ...)", "(java.io.PrintWriter $O).$W($X, ...)",
          "(PrintWriter $O).$W($X, ...)", "(HttpServletResponse $R).sendError($C, $X)",
          "(ServletOutputStream $O).$W($X, ...)"],
         sanitizers=["$ENC.encodeForHTML(...)", "$ENC.encodeForHTMLAttribute(...)", "$ENC.encodeForJavaScript(...)",
                     "org.springframework.web.util.HtmlUtils.htmlEscape(...)", "HtmlUtils.htmlEscape(...)",
                     "StringEscapeUtils.escapeHtml4(...)", "StringEscapeUtils.escapeHtml(...)",
                     "Encode.forHtml(...)", "Encode.forHtmlAttribute(...)"]),
]


class _NoAliasDumper(yaml.SafeDumper):
    """Shared source/sanitizer dicts would otherwise be emitted as &id/*id."""

    def ignore_aliases(self, data: object) -> bool:
        return True


def main() -> None:
    out = Path(__file__).resolve().parent / "fortknoxx" / "java-taint.yaml"
    header = (
        "# GENERATED by backend/rules/gen_java_taint.py — edit the generator, not this file.\n"
        "# FortKnoxx Java taint pack (remote threat model). Precision is backed by the\n"
        "# dataflow verifier (engines/triage/dataflow), which re-checks every finding.\n"
    )
    out.write_text(header + yaml.dump({"rules": RULES}, Dumper=_NoAliasDumper, sort_keys=False, width=120))
    print(f"wrote {len(RULES)} rules -> {out}")


if __name__ == "__main__":
    main()
