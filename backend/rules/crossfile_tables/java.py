"""Java: servlet, Spring MVC and JAX-RS sources; JDK, JDBC, Spring and JPA sinks."""

from __future__ import annotations

from .families import calls

_SERVLET = (
    "getParameter(...)", "getParameterValues(...)", "getParameterMap()", "getParameterNames()",
    "getHeader(...)", "getHeaders(...)", "getCookies()", "getQueryString()", "getPathInfo()",
    "getRequestURI()", "getInputStream()", "getReader()",
)  # fmt: skip
_ANNOTATIONS = (
    "RequestParam", "PathVariable", "RequestBody", "RequestHeader", "CookieValue",  # Spring MVC
    "QueryParam", "PathParam", "FormParam", "HeaderParam", "CookieParam",  # JAX-RS
)  # fmt: skip


def _parameter(annotation: str) -> dict:
    shapes = [f"$RET $M(..., @{annotation}{args} $T $P, ...) {{ ... }}" for args in ("", "(...)")]
    return {
        "patterns": [
            {"pattern-either": [{"pattern-inside": shape} for shape in shapes]},
            {"focus-metavariable": "$P"},
        ]
    }


LANGUAGES = ["java"]
SOURCES = [
    *({"pattern": f"(HttpServletRequest $REQ).{call}"} for call in _SERVLET),
    *(_parameter(name) for name in _ANNOTATIONS),
]
SANITIZERS = [
    f"{call}(...)"
    for call in (
        "Integer.parseInt", "Integer.valueOf", "Long.parseLong", "Long.valueOf",
        "Boolean.parseBoolean", "UUID.fromString",
    )
]  # fmt: skip
SINKS = {
    "sql-injection": calls(
        "$S.executeQuery", "$S.executeUpdate", "$S.executeLargeUpdate", "$S.addBatch",
        "(Statement $S).execute", "$C.prepareStatement", "$C.prepareCall",
        "$J.queryForObject", "$J.queryForList", "$J.queryForMap", "$J.queryForRowSet",
        "(JdbcTemplate $J).query", "(JdbcTemplate $J).update", "(JdbcTemplate $J).execute",
        "$E.createNativeQuery", "(EntityManager $E).createQuery", "(Session $E).createQuery",
    ),
    "command-injection": [
        *calls("Runtime.getRuntime().exec", "(Runtime $R).exec", "(ProcessBuilder $P).command"),
        "new ProcessBuilder(..., $X, ...)",
    ],
    "path-traversal": [
        "new File($X)", "new File($X, ...)", "new File($DIR, $X)",
        *calls(
            "new FileInputStream", "new FileOutputStream", "new FileReader", "new FileWriter",
            "new RandomAccessFile", "Paths.get", "Path.of",
        ),
        "Paths.get($BASE, $X)", "Path.of($BASE, $X)",
    ],
    "ssrf": [
        "new URL($X)", "URI.create($X)", "new HttpGet($X)", "new HttpPost($X)",
        *calls(
            "(RestTemplate $T).getForObject", "(RestTemplate $T).getForEntity",
            "(RestTemplate $T).postForObject", "(RestTemplate $T).exchange",
        ),
    ],
    "code-injection": [
        *calls("(ScriptEngine $S).eval", "(GroovyShell $S).evaluate", "$P.parseExpression"),
    ],
}  # fmt: skip
SINK_SANITIZERS = {
    "path-traversal": ["FilenameUtils.getName(...)", "org.apache.commons.io.FilenameUtils.getName(...)"]
}
