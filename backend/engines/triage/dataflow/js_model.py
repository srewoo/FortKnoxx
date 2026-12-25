"""Security model for JavaScript/TypeScript: sources, sanitizers, pure calls.

Data only. Family strings are the ``engines.triage.cwe_map`` names. Anything
not listed is UNKNOWN to the interpreter (fail open), never CLEAN.
"""

from __future__ import annotations

VERIFIABLE_FAMILIES = frozenset(
    {
        "injection.sql",  # includes NoSQL (CWE-943 maps here)
        "injection.command",
        "injection.code",
        "injection.template",  # CWE-94 maps here
        "path_traversal",
        "ssrf",
        "deserialization",
        "xss",
        "open_redirect",
    }
)

# --- sources ----------------------------------------------------------------
REQUEST_PARAM_NAMES = frozenset({"req", "request", "ctx"})
REQUEST_TAINTED_ATTRS = frozenset(
    "query params body headers cookies signedCookies url originalUrl path hostname host "
    "files file rawHeaders rawBody subdomains search querystring href nextUrl searchParams "
    "payload".split()
)
REQUEST_SUBOBJECTS = frozenset({"request", "req", "raw"})  # Koa ctx.request, Fastify request.raw
REQUEST_SAFE_ATTRS = frozenset({"method"})
REQUEST_SOURCE_METHODS = frozenset(
    {"get", "header", "param", "json", "text", "formData", "blob", "arrayBuffer"}
)
TAINTED_DECORATORS = frozenset({"Query", "Body", "Param", "Headers", "UploadedFile", "Cookies"})
REQUEST_DECORATORS = frozenset({"Req", "Request"})
COERCING_PIPES = ("ParseIntPipe", "ParseBoolPipe", "ParseUUIDPipe", "ParseFloatPipe")
ROUTE_METHODS = frozenset("get post put delete patch all use head options".split())
ROUTER_NAMES = ("app", "router", "server", "fastify")

_LOCATION_PARTS = ("href", "search", "hash", "pathname")
DOM_SOURCES = frozenset(
    [
        f"{root}{part}"
        for root in ("location", "window.location", "document.location", "self.location")
        for part in ("", *(f".{p}" for p in _LOCATION_PARTS))
    ]
    + ["document.URL", "document.documentURI", "document.referrer", "document.cookie", "window.name"]
)
CLEAN_GLOBALS = frozenset({"undefined", "NaN", "Infinity", "__dirname", "__filename"})

# --- results that cannot carry attacker strings ------------------------------
COERCIONS = frozenset(
    "Number parseInt parseFloat Boolean BigInt isNaN isFinite Number.parseInt Number.parseFloat "
    "Number.isInteger Number.isFinite Number.isNaN Date.now Date.parse Array.isArray "
    "crypto.randomUUID crypto.randomInt".split()
)
COERCION_PREFIXES = ("Math.",)
BOOL_OR_INT_METHODS = frozenset(
    "includes indexOf lastIndexOf startsWith endsWith test some every findIndex getTime "
    "toISOString".split()
)

# --- sanitizers: canonical callee -> the only families they neutralise --------
# Canonical = import-resolved. An unbound global (``_``, ``escapeHtml``) could be anything,
# so only the language's own are trusted without an import.
SANITIZERS: dict[str, frozenset[str]] = {
    "xss": frozenset(
        {
            "encodeURIComponent",
            "dompurify.sanitize",
            "isomorphic-dompurify.sanitize",
            "escape-html",
            "validator.escape",
            "lodash.escape",
            "he.encode",
            "he.escape",
        }
    ),
    "path_traversal": frozenset({"sanitize-filename"}),
}
# ``basename("..")`` is "..": narrower, but never proven harmless.
LANGUAGE_SANITIZERS = frozenset({"encodeURIComponent"})
PARTIAL_SANITIZERS = frozenset({"path.basename", "path.posix.basename", "path.win32.basename"})
# Functions/methods whose result is the taint of receiver + arguments.
PASSTHROUGH_CALLS = frozenset(
    "String JSON.stringify JSON.parse decodeURIComponent decodeURI encodeURI unescape escape "
    "atob btoa Buffer.from path.join path.resolve path.normalize path.dirname path.extname "
    "path.relative path.format url.parse url.resolve querystring.parse qs.parse util.format "
    "Object.keys Object.values Object.entries Object.fromEntries Array.from "
    "path.posix.join path.posix.normalize".split()
)
PASSTHROUGH_METHODS = frozenset(
    "trim trimStart trimEnd toLowerCase toUpperCase slice substring substr split join concat "
    "toString padStart padEnd at charAt valueOf repeat normalize reverse flat get getAll "
    "toLocaleLowerCase toLocaleUpperCase".split()
)
PASSTHROUGH_NEW = frozenset({"URL", "URLSearchParams", "String"})
# Concatenation-like pass-throughs: a sanitizer applied earlier still holds.
PRESERVING = frozenset("String path.join path.resolve path.posix.join util.format".split())
PRESERVING_METHODS = frozenset({"join", "concat", "toString"})
TRANSFORM_METHODS = PASSTHROUGH_METHODS | BOOL_OR_INT_METHODS | {"replace", "replaceAll"}
# Calls that read their arguments without mutating them.
PURE_CALLS = frozenset("JSON.stringify String Object.keys Object.values Object.entries".split())
PURE_PREFIXES = ("console.", "logger.", "log.")
READ_METHODS = frozenset("join includes indexOf slice concat toString hasOwnProperty has".split())
ARRAY_MUTATORS = frozenset({"push", "unshift", "splice", "set", "add", "append"})
