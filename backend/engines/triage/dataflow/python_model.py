"""Security model for Python: taint sources, per-family sanitizers, sinks.

Data only, so it can be reviewed without reading the interpreter. Family
strings are the ``engines.triage.cwe_map`` names. Anything not listed here is
treated as UNKNOWN by the interpreter (fail open), never as CLEAN.
"""

from __future__ import annotations

# Families the Python verifier may judge; others pass through unchanged.
VERIFIABLE_FAMILIES = frozenset(
    {
        "injection.sql",
        "injection.command",
        "injection.code",
        "injection.template",
        "path_traversal",
        "ssrf",
        "deserialization",
        "xss",
        "open_redirect",
    }
)

# --- sources ---------------------------------------------------------------
# Attributes of Flask/Django/FastAPI/Starlette ``request`` that carry attacker data.
REQUEST_TAINTED_ATTRS = frozenset(
    {
        "args",
        "form",
        "values",
        "json",
        "cookies",
        "headers",
        "data",
        "files",
        "stream",
        "get_json",
        "get_data",
        "GET",
        "POST",
        "COOKIES",
        "META",
        "FILES",
        "body",
        "query_params",
        "path_params",
        "path",
        "full_path",
        "url",
        "base_url",
        "query_string",
        "view_args",
        "host",
        "environ",
        "content",
        "text",
        "read",
        "query",
        "match_info",
        "rel_url",
    }
)
REQUEST_SAFE_ATTRS = frozenset({"method", "scheme", "is_secure", "endpoint", "is_json"})
# Decorator attribute names that make a function an HTTP handler.
ROUTE_DECORATORS = frozenset(
    {
        "route",
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "head",
        "options",
        "api_route",
        "websocket",
        "trace",
    }
)
# Calls whose result is attacker data.
TAINTED_CALLS = frozenset({"input", "raw_input", "sys.stdin.read", "sys.stdin.readline"})
TAINTED_NAMES = frozenset({"sys.argv"})

# --- sanitizers -------------------------------------------------------------
# Result is a number/bool/uuid: safe for every family.
COERCIONS = frozenset(
    {
        "int",
        "float",
        "bool",
        "complex",
        "uuid.UUID",
        "len",
        "abs",
        "round",
        "ord",
        "hash",
        "id",
        "range",
        "bytes.fromhex",
        "decimal.Decimal",
        "ipaddress.ip_address",
    }
)
# Per-family neutralisers, by import-resolved name. A bare entry would trust any
# function that happens to be called that.
SANITIZERS: dict[str, frozenset[str]] = {
    "xss": frozenset(
        {
            "html.escape",
            "markupsafe.escape",
            "cgi.escape",
            "flask.escape",
            "django.utils.html.escape",
            "django.utils.html.conditional_escape",
            "werkzeug.utils.escape",
            "jinja2.escape",
            "bleach.clean",
            "xml.sax.saxutils.escape",
            "xml.sax.saxutils.quoteattr",
        }
    ),
    "injection.command": frozenset({"shlex.quote", "pipes.quote", "shlex.join"}),
    "path_traversal": frozenset({"werkzeug.utils.secure_filename"}),
    "open_redirect": frozenset(
        {
            "flask.url_for",
            "flask.helpers.url_for",
            "django.urls.reverse",
            "django.urls.reverse_lazy",
            "django.shortcuts.reverse",
            "django.core.urlresolvers.reverse",
        }
    ),
    "injection.code": frozenset({"ast.literal_eval"}),
    "injection.template": frozenset({"ast.literal_eval"}),
}
# Narrow the value without making it harmless: the result is unknown, never clean.
PARTIAL_SANITIZERS: dict[str, frozenset[str]] = {
    "path_traversal": frozenset({"os.path.basename", "posixpath.basename", "ntpath.basename"}),
}

# Methods that return a bool/int/None and so cannot carry attacker strings.
SAFE_RESULT_METHODS = frozenset(
    {
        "isdigit",
        "isalpha",
        "isalnum",
        "isnumeric",
        "isdecimal",
        "isidentifier",
        "startswith",
        "endswith",
        "count",
        "find",
        "index",
        "rfind",
        "isupper",
        "islower",
        "isspace",
    }
)
# Pass-throughs that keep escaped text intact; any other one may undo the escaping.
PRESERVING = frozenset(
    "format format_map join str bytes bytearray encode decode list tuple set frozenset sorted reversed "
    "copy deepcopy get pop setdefault items values keys popitem enumerate zip min max next iter "
    "abspath normpath realpath Path PurePath".split()
)
# Calls/methods whose result carries the taint of receiver + arguments.
PASSTHROUGH = frozenset(
    {
        "format",
        "join",
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "title",
        "capitalize",
        "replace",
        "encode",
        "decode",
        "split",
        "rsplit",
        "splitlines",
        "partition",
        "rpartition",
        "zfill",
        "ljust",
        "rjust",
        "center",
        "swapcase",
        "casefold",
        "format_map",
        "expandtabs",
        "str",
        "repr",
        "bytes",
        "bytearray",
        "list",
        "tuple",
        "set",
        "frozenset",
        "sorted",
        "reversed",
        "os.path.join",
        "pathlib.PurePath",
        "copy.copy",
        "copy.deepcopy",
        "os.path.abspath",
        "os.path.normpath",
        "os.path.realpath",
        "os.path.dirname",
        "os.path.expanduser",
        "os.path.splitext",
        "pathlib.Path",
        "Path",
        "PurePath",
        "urllib.parse.quote",
        "quote",
        "urllib.parse.unquote",
        "unquote",
        "urllib.parse.urljoin",
        "urljoin",
        "base64.b64decode",
        "base64.b64encode",
        "json.dumps",
        "copy",
        "deepcopy",
        "get",
        "pop",
        "setdefault",
        "items",
        "values",
        "keys",
        "popitem",
        "enumerate",
        "zip",
        "getlist",
        "getvalue",
        "read_text",
        "read_bytes",
        "min",
        "max",
        "next",
        "iter",
    }
)
# Mutating methods: argument taint flows into the receiver container/variable.
MUTATORS = frozenset(
    {
        "__setitem__",
        "__iadd__",
        "__ior__",
        "append",
        "add",
        "insert",
        "extend",
        "update",
        "setdefault",
        "appendleft",
        "extendleft",
        "write",
        "writelines",
    }
)

# Sink tables live in python_sinks (kept under the 300-line file limit); re-exported here.
from .python_sinks import (  # noqa: E402,F401
    ALWAYS_SAFE,
    HTTP_RECEIVERS,
    SAFE_DESERIALIZERS,
    SAFE_YAML_LOADERS,
    SINK_KEYWORDS,
    SINK_METHODS,
    SINK_NAMES,
)

DYNAMIC_NAMES = frozenset({"exec", "eval", "globals", "locals", "vars", "setattr", "delattr", "__import__"})
