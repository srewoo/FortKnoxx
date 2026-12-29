"""JavaScript and TypeScript: Express, Koa and NestJS sources; Node sinks."""

from __future__ import annotations

from .families import calls

_REQUEST = "^(req|request|ctx\\.request)$"
_NEST = ("Query", "Param", "Body", "Headers")
# A NestJS pipe that converts the value leaves nothing to inject.
_PIPES = "ParseIntPipe|ParseFloatPipe|ParseBoolPipe|ParseUUIDPipe|ParseEnumPipe"


def _express(part: str) -> dict:
    return {
        "patterns": [
            {"pattern": f"$REQ.{part}"},
            {"metavariable-regex": {"metavariable": "$REQ", "regex": _REQUEST}},
        ]
    }


def _nest(decorator: str) -> dict:
    shapes = [f"class $C {{ $M(..., @{decorator}({args}) $P: $T, ...) {{ ... }} }}" for args in ("", "...")]
    return {
        "patterns": [
            {"pattern-either": [{"pattern-inside": shape} for shape in shapes]},
            {
                "pattern-not-inside": f"class $C {{ $M(..., @{decorator}($NAME, $PIPE) $P: number, ...) {{ ... }} }}"
            },
            {"focus-metavariable": "$P"},
        ]
    }


LANGUAGES = ["javascript", "typescript"]
SOURCES = [
    *(_express(part) for part in ("query", "params", "body", "headers", "cookies")),
    {"pattern": "ctx.query"},
    *(_nest(name) for name in _NEST),
]
SANITIZERS = [f"{call}(...)" for call in ("parseInt", "parseFloat", "Number", "Boolean")]
SINKS = {
    "sql-injection": calls("$DB.query", "$DB.$queryRawUnsafe", "$DB.$executeRawUnsafe", "$KNEX.raw"),
    "command-injection": calls(
        "child_process.exec", "child_process.execSync", "require('child_process').exec",
        "require('child_process').execSync",
    ),
    "path-traversal": [
        *calls(
            "fs.readFile", "fs.readFileSync", "fs.writeFile", "fs.writeFileSync", "fs.createReadStream",
            "fs.createWriteStream", "fs.unlink", "fs.unlinkSync", "fs.promises.readFile",
            "fs.promises.writeFile", "$RES.sendFile", "$RES.download",
        ),
    ],
    "ssrf": calls(
        "fetch", "axios", "axios.get", "axios.post", "axios.put", "axios.delete", "got", "http.get",
        "https.get", "http.request", "https.request",
    ),
    "code-injection": [
        "eval($X)", "new Function(..., $X)",
        *calls("vm.runInNewContext", "vm.runInThisContext", "vm.runInContext"),
    ],
}  # fmt: skip
SINK_SANITIZERS = {"path-traversal": ["path.basename(...)"]}
