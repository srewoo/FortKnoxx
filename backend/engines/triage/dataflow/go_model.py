"""Security model for Go: sources, sanitizers and well-known functions.

Data only. Package functions are spelled ``<import path>.<Name>``. Anything not
listed is UNKNOWN to the interpreter (fail open), never CLEAN.
"""

from __future__ import annotations

import re

VERIFIABLE_FAMILIES = frozenset(
    {
        "injection.sql",
        "injection.command",
        "injection.template",
        "path_traversal",
        "ssrf",
        "xss",
        "open_redirect",
    }
)

# Parameter types that make a value an HTTP request (import path.Name).
REQUEST_TYPES = frozenset(
    {
        "net/http.Request",
        "github.com/gin-gonic/gin.Context",
        "github.com/labstack/echo.Context",
        "github.com/labstack/echo/v4.Context",
        "github.com/gofiber/fiber.Ctx",
        "github.com/gofiber/fiber/v2.Ctx",
        "github.com/gofiber/fiber/v3.Ctx",
    }
)
WRITER_TYPES = frozenset({"net/http.ResponseWriter"})
CLIENT_TYPES = frozenset({"net/http.Client"})
# Request members whose own members are still the request (c.Request.URL ...).
REQUEST_MEMBERS = frozenset({"URL", "Request", "Req"})
# Request methods that do not hand back client data.
NEUTRAL_REQUEST_METHODS = frozenset(
    {
        "Context",
        "Get",
        "MustGet",
        "GetString",
        "GetInt",
        "GetInt64",
        "GetBool",
        "GetUint",
        "GetUint64",
        "GetFloat64",
        "GetStringSlice",
        "GetStringMap",
        "Value",
        "Done",
        "Err",
        "Deadline",
        "Set",
        "Next",
        "Abort",
        "JSON",
        "Status",
        "AbortWithStatus",
        "AbortWithStatusJSON",
        "NoContent",
        "Locals",
    }
)
BIND_METHODS = frozenset(
    {
        "Bind",
        "BindJSON",
        "BindXML",
        "BindQuery",
        "BindUri",
        "BindYAML",
        "BindHeader",
        "BindWith",
        "MustBindWith",
        "ShouldBind",
        "ShouldBindJSON",
        "ShouldBindXML",
        "ShouldBindQuery",
        "ShouldBindUri",
        "ShouldBindYAML",
        "ShouldBindHeader",
        "ShouldBindWith",
        "ShouldBindBodyWith",
        "BodyParser",
        "QueryParser",
        "ParamsParser",
        "ReqHeaderParser",
        "CookieParser",
        "Decode",
        "ReadFrom",
    }
)
BIND_FUNCS = frozenset({"encoding/json.Unmarshal", "encoding/xml.Unmarshal"})

SOURCE_FUNCS = frozenset(
    {
        "github.com/gorilla/mux.Vars",
        "github.com/go-chi/chi.URLParam",
        "github.com/go-chi/chi/v5.URLParam",
        "github.com/go-chi/chi.URLParamFromCtx",
        "github.com/go-chi/chi/v5.URLParamFromCtx",
    }
)
SOURCE_VALUES = frozenset({"os.Args"})

# Result is a number/bool/uuid (the error, if any, still quotes the input).
COERCIONS = frozenset(
    {
        "strconv.Atoi",
        "strconv.ParseInt",
        "strconv.ParseUint",
        "strconv.ParseFloat",
        "strconv.ParseBool",
        "github.com/google/uuid.Parse",
        "github.com/google/uuid.MustParse",
        "github.com/gofrs/uuid.FromString",
        "github.com/satori/go.uuid.FromString",
    }
)
SANITIZERS: dict[str, frozenset[str]] = {
    "xss": frozenset(
        {
            "html.EscapeString",
            "html/template.HTMLEscapeString",
            "text/template.HTMLEscapeString",
            "net/url.QueryEscape",
        }
    ),
    "open_redirect": frozenset({"net/url.QueryEscape"}),
    "path_traversal": frozenset({"path/filepath.Base"}),
}
HTML_ESCAPERS = frozenset(
    {
        "html.EscapeString",
        "html/template.HTMLEscapeString",
        "text/template.HTMLEscapeString",
    }
)
# Contexts where HTML entity escaping does not neutralise script injection.
RISKY_HTML = re.compile(
    r"<script|<style|javascript:|\b(href|src|action|formaction|srcdoc|on\w+)\s*=|<[^>]*=\s*(%[sv]|$)",
    re.IGNORECASE,
)
# A literal that leaves the host open: an escaped value there still redirects off-site.
OPEN_HOST = re.compile(r"//[^/?#]*(%[sv]|$)")
ABSOLUTE_PREFIX = re.compile(r"^https?://[A-Za-z0-9.\-]+(:\d+)?[/?]")

# Packages whose functions only derive new values from their arguments.
PASSTHROUGH_PACKAGES = frozenset(
    {"strings", "bytes", "path", "path/filepath", "net/url", "strconv", "errors", "unicode"}
)
PASSTHROUGH_FUNCS = frozenset(
    {
        "fmt.Sprint",
        "fmt.Sprintf",
        "fmt.Sprintln",
        "fmt.Errorf",
        "html.UnescapeString",
        "io.ReadAll",
        "io/ioutil.ReadAll",
        "io.LimitReader",
        "io.NopCloser",
        "bufio.NewReader",
        "bufio.NewScanner",
        "net/http.MaxBytesReader",
        "encoding/json.Marshal",
        "encoding/json.NewDecoder",
        "encoding/xml.NewDecoder",
        "database/sql.Named",
        "html/template.New",
        "text/template.New",
        "html/template.Must",
        "text/template.Must",
    }
)
# Passthroughs that can undo an earlier escaping.
DESANITIZERS = frozenset(
    {
        "Replace",
        "ReplaceAll",
        "Map",
        "NewReplacer",
        "UnescapeString",
        "QueryUnescape",
        "PathUnescape",
        "Unquote",
        "UnquoteChar",
        "DecodeString",
        "Decode",
    }
)
# Calls that neither mutate their arguments nor matter on a sink line.
PURE_PACKAGES = frozenset({"log", "log/slog", "time", "context", "sync"})
PURE_FUNCS = frozenset({"fmt.Println", "fmt.Printf", "fmt.Print", "os.Getenv", "os.Exit"})
PURE_METHODS = frozenset(
    {"Scan", "Printf", "Println", "Errorf", "Infof", "Warnf", "Debugf", "Info", "Warn", "Debug"}
)
BUILTINS = frozenset({"len", "cap", "append", "make", "new", "copy", "delete", "panic", "print", "println"})
NUMERIC_TYPES = frozenset(
    {
        "int",
        "int8",
        "int16",
        "int32",
        "int64",
        "uint",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "float32",
        "float64",
        "bool",
    }
)
SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh", "cmd", "cmd.exe", "powershell", "pwsh"})
