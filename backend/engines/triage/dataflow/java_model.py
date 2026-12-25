"""Security model for Java: taint sources, per-family sanitizers, sinks.

Kept as data so it can be reviewed (and extended) without touching the
interpreter. Families use ``engines.triage.cwe_map`` names.
"""

from __future__ import annotations

# Methods on an HttpServletRequest-like receiver that return attacker data.
REQUEST_SOURCE_METHODS = frozenset(
    {
        "getParameter",
        "getParameterValues",
        "getParameterMap",
        "getParameterNames",
        "getHeader",
        "getHeaders",
        "getHeaderNames",
        "getCookies",
        "getQueryString",
        "getInputStream",
        "getReader",
        "getRequestURI",
        "getRequestURL",
        "getPathInfo",
        "getPart",
        "getParts",
        "getRemoteUser",
    }
)

# Request methods that return no attacker-controlled data. Every OTHER
# method on the request is treated as a source (fail toward reporting).
REQUEST_SAFE_METHODS = frozenset(
    {
        "getSession",
        "getMethod",
        "getServletContext",
        "getContentLength",
        "isSecure",
        "getProtocol",
        "getScheme",
        "getServerPort",
        "getLocalPort",
        "getRemotePort",
        "getCharacterEncoding",
        "setCharacterEncoding",
        "getRequestDispatcher",
        "getAuthType",
        "isUserInRole",
        "getDispatcherType",
        "setAttribute",
        "removeAttribute",
    }
)

# Receiver-independent sources (console, network, persisted data).
# Read-style calls: TAINTED when the receiver is (a socket/URL stream),
# otherwise UNKNOWN (console/file/DB reads are local; never refuted, never
# reported). Remote streams are recognised by object kind, see REMOTE_KINDS.
GLOBAL_SOURCE_METHODS = frozenset(
    {
        "readLine",
        "nextLine",
        "next",
        "getString",
        "getText",
        "getQueryString",
        "readAllBytes",
        "readObject",
    }
)

# Object kinds created from network endpoints, and the calls that yield data.
REMOTE_CTORS = {"Socket": "socket", "ServerSocket": "server_socket", "URL": "url"}
REMOTE_TRANSITIONS = {
    ("server_socket", "accept"): "socket",
    ("url", "openConnection"): "urlconn",
}
REMOTE_DATA_METHODS = {
    ("socket", "getInputStream"),
    ("urlconn", "getInputStream"),
    ("url", "openStream"),
}

# Operator-controlled inputs (env vars, JVM/system properties). Remote-only
# threat models call them safe; local ones (e.g. NIST Juliet) call them
# tainted. The verifier must not silently pick a side, so they are UNKNOWN:
# a finding fed by them is never refuted and never "confirmed".
LOCAL_SOURCE_METHODS = frozenset({"getenv", "getProperty"})

# Parameter types that make a method parameter a taint source.
REQUEST_TYPES = ("HttpServletRequest", "ServletRequest", "MultipartHttpServletRequest")

# Response objects: tracked so writers obtained from them become XSS sinks.
RESPONSE_TYPES = ("HttpServletResponse", "ServletResponse")

# Framework-supplied parameter types that carry no attacker data themselves.
CLEAN_PARAM_TYPES = (
    "ServletConfig",
    "ServletContext",
    "FilterChain",
    "HttpSession",
    "Model",
    "ModelMap",
    "Locale",
    "Principal",
)

# family -> method names that neutralise data for that family only.
SANITIZERS: dict[str, frozenset[str]] = {
    "xss": frozenset(
        {
            "encodeForHTML",
            "encodeForHTMLAttribute",
            "encodeForJavaScript",
            "encodeForCSS",
            "encodeForURL",
            "htmlEscape",
            "escapeHtml",
            "escapeHtml4",
            "escapeEcmaScript",
            "forHtml",
            "forHtmlContent",
            "forHtmlAttribute",
            "forJavaScript",
        }
    ),
    "injection.sql": frozenset({"encodeForSQL"}),
    "injection.command": frozenset({"encodeForOS"}),
    "injection.ldap": frozenset({"encodeForLDAP", "encodeForDN"}),
    "injection.xpath": frozenset({"encodeForXPath", "escapeXml", "escapeXml10", "escapeXml11"}),
    # NB: deliberately no getName(): File#getName is safe but Cookie#getName
    # is attacker-controlled, and a wrong sanitizer silently hides real bugs.
}

# Calls whose result is safe for every family (type-narrowing conversions).
UNIVERSAL_SANITIZERS = frozenset(
    {
        "parseInt",
        "parseLong",
        "parseDouble",
        "parseFloat",
        "parseBoolean",
        "intValue",
        "longValue",
        "hashCode",
        "length",
        "size",
        "isEmpty",
        "equals",
        "equalsIgnoreCase",
        "contains",
        "startsWith",
        "endsWith",
        "matches",
        "compareTo",
        "indexOf",
        "lastIndexOf",
        "getClass",
        "nanoTime",
        "currentTimeMillis",
        "randomUUID",
    }
)

# String methods we constant-fold when receiver/args are constants.
FOLDABLE_STRING_METHODS = frozenset(
    {
        "charAt",
        "substring",
        "toUpperCase",
        "toLowerCase",
        "trim",
        "length",
        "equals",
        "toString",
        "concat",
        "valueOf",
    }
)

# Mutating calls whose argument taint flows into the receiver variable.
RECEIVER_MUTATORS = frozenset(
    {
        "append",
        "insert",
        "add",
        "addAll",
        "put",
        "putAll",
        "push",
        "offer",
        "write",
        "print",
        "println",
        "set",
        "setString",
        "command",
        "addHeader",
        "setHeader",
        "setAttribute",
        "putValue",
        "replace",
    }
)

# Of those, the ones that can cut into text that was already escaped.
EDITING_MUTATORS = frozenset({"replace", "insert"})
# Calls that keep escaped text intact. After any other call (substring, replace,
# a decoder, an unknown helper) an earlier sanitizer no longer counts.
PRESERVING_METHODS = (RECEIVER_MUTATORS - EDITING_MUTATORS) | frozenset(
    {
        "toString",
        "concat",
        "valueOf",
        "format",
        "printf",
        "join",
        "intern",
        "toCharArray",
        "getBytes",
        "copyValueOf",
        "get",
        "asList",
        "of",
        "toArray",
        "requireNonNull",
    }
)
PRESERVING_CTORS = frozenset({"String", "StringBuilder", "StringBuffer", "ProcessBuilder"})

# Container constructors we model with per-slot precision.
MAP_TYPES = frozenset({"HashMap", "LinkedHashMap", "TreeMap", "Hashtable", "ConcurrentHashMap"})
LIST_TYPES = frozenset({"ArrayList", "LinkedList", "Vector", "CopyOnWriteArrayList"})

# Families the verifier is allowed to judge. Anything else passes through.
VERIFIABLE_FAMILIES = frozenset(
    {
        "injection.sql",
        "injection.command",
        "injection.ldap",
        "injection.xpath",
        "path_traversal",
        "xss",
        "trust_boundary",
        "open_redirect",
        "ssrf",
    }
)


def sanitizes(method: str, family: str) -> bool:
    return method in SANITIZERS.get(family, frozenset())


def sanitized_families(method: str) -> frozenset[str]:
    return frozenset(f for f, names in SANITIZERS.items() if method in names)


# --------------------------------------------------------------------------
# Sink model for DETECTOR mode. A finding is raised only when a value that is
# provably TAINTED (remote source) reaches one of these arguments.
#   name   -> (family, CWE, argument indexes; None = every argument)
SINK_METHODS: dict[str, tuple[str, str, tuple[int, ...] | None]] = {
    "executeQuery": ("injection.sql", "CWE-89", (0,)),
    "executeUpdate": ("injection.sql", "CWE-89", (0,)),
    "executeLargeUpdate": ("injection.sql", "CWE-89", (0,)),
    "addBatch": ("injection.sql", "CWE-89", (0,)),
    "prepareStatement": ("injection.sql", "CWE-89", (0,)),
    "prepareCall": ("injection.sql", "CWE-89", (0,)),
    "createNativeQuery": ("injection.sql", "CWE-89", (0,)),
    "exec": ("injection.command", "CWE-78", None),
    "command": ("injection.command", "CWE-78", None),
    "sendRedirect": ("open_redirect", "CWE-601", (0,)),
}
# Ambiguous names only count on the right receiver kind / text.
SQL_EXECUTE_RECEIVER_HINTS = ("statement", "stmt", "st", "sql", "query")
LDAP_SEARCH = ("search", "injection.ldap", "CWE-90", (1,))
XPATH_METHODS = {"evaluate", "compile"}
WRITER_METHODS = {"print", "println", "write", "format", "printf", "append"}
PATH_CTORS = {"File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile"}
COMMAND_CTORS = {"ProcessBuilder"}
