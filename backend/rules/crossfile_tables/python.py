"""Python: Flask, Django and FastAPI sources; DB-API, ORM, OS and HTTP client sinks."""

from __future__ import annotations

from .families import calls

_FLASK = ("args", "form", "values", "json", "data", "headers", "cookies", "files", "view_args")
_DJANGO = ("GET", "POST", "COOKIES", "META", "body", "headers")
_ROUTE = "^(get|post|put|patch|delete|route|api_route|websocket)$"


# Injected by the framework, or converted to a number before the handler sees it.
_NOT_REQUEST_TEXT = ("$P = Depends(...)", "$P: int", "$P: float")


def _route_parameter(define: str) -> dict:
    """A route handler's parameter (FastAPI query and path values, Flask path values)."""
    return {
        "patterns": [
            {"pattern-inside": f"@$APP.$METHOD(...)\n{define} $F(..., $P, ...):\n  ...\n"},
            {"metavariable-regex": {"metavariable": "$METHOD", "regex": _ROUTE}},
            # Both spellings each time: "async def" also matches a plain "def" above.
            *(
                {"pattern-not-inside": f"{spelling} $F(..., {shape}, ...):\n  ...\n"}
                for shape in _NOT_REQUEST_TEXT
                for spelling in ("def", "async def")
            ),
            {"focus-metavariable": "$P"},
        ]
    }


LANGUAGES = ["python"]
SOURCES = [
    *({"pattern": f"flask.request.{name}"} for name in _FLASK),
    {"pattern": "flask.request.get_json(...)"},
    *(
        {
            "patterns": [
                {"pattern": f"$REQ.{name}"},
                {"metavariable-regex": {"metavariable": "$REQ", "regex": "^request$"}},
            ]
        }
        for name in _DJANGO
    ),
    _route_parameter("def"),
    _route_parameter("async def"),
]
SANITIZERS = [f"{call}(...)" for call in ("int", "float", "bool", "uuid.UUID")]
SINKS = {
    "sql-injection": calls(
        "$C.execute", "$C.executemany", "$C.executescript", "$M.objects.raw", "sqlalchemy.text",
    ),
    "command-injection": [
        *calls("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"),
        "subprocess.$F($X, ..., shell=True, ...)",
        'subprocess.$F(["sh", "-c", $X], ...)',
    ],
    "path-traversal": [
        "open($X, ...)",
        *calls("io.open", "flask.send_file", "os.remove", "os.unlink", "shutil.rmtree", "pathlib.Path"),
    ],
    "ssrf": [
        *calls(
            "requests.get", "requests.post", "requests.put", "requests.delete", "requests.head",
            "httpx.get", "httpx.post", "urllib.request.urlopen",
        ),
        "requests.request($METHOD, $X, ...)",
    ],
    "code-injection": ["eval($X, ...)", "exec($X, ...)"],
}  # fmt: skip
SINK_SANITIZERS = {
    "command-injection": ["shlex.quote(...)"],
    "path-traversal": ["os.path.basename(...)", "werkzeug.utils.secure_filename(...)"],
}
