"""Go sinks per vulnerability family and which inputs of each one matter."""

from __future__ import annotations

from . import go_model as gm
from .go_values import UNKNOWN, Val, doubtful
from .values import Taint

_CLIENT_METHODS = frozenset({"Get", "Head", "Post", "PostForm"})
_FIRST = slice(0, 1)
_SECOND = slice(1, 2)
_THIRD = slice(2, 3)
_ALL = slice(0, None)
_REST = slice(1, None)


def _table(package: str, names: str, inputs: slice) -> dict[str, slice]:
    return {f"{package}.{n}": inputs for n in names.split()}


FUNCTION_SINKS: dict[str, dict[str, slice]] = {
    "path_traversal": {
        **_table(
            "os",
            "Open OpenFile ReadFile Create WriteFile Remove RemoveAll Mkdir MkdirAll Stat Lstat "
            "Chmod Chown Truncate ReadDir",
            _FIRST,
        ),
        **_table("os", "Rename Symlink Link", slice(0, 2)),
        **_table("io/ioutil", "ReadFile WriteFile ReadDir", _FIRST),
        **_table("path/filepath", "Walk WalkDir", _FIRST),
        "net/http.ServeFile": _THIRD,
    },
    "ssrf": {
        **_table("net/http", "Get Head Post PostForm", _FIRST),
        "net/http.NewRequest": _SECOND,
        "net/http.NewRequestWithContext": _THIRD,
        **_table("net", "Dial DialTimeout", _SECOND),
    },
    "xss": {
        **_table("html/template", "HTML JS HTMLAttr CSS URL JSStr Srcset", _FIRST),
        **_table("fmt", "Fprint Fprintf Fprintln", _REST),
        "io.WriteString": _REST,
    },
    "open_redirect": {"net/http.Redirect": _THIRD},
    "injection.command": {
        **_table("os/exec", "Command CommandContext", _ALL),
        "os.StartProcess": _ALL,
        "syscall.Exec": _ALL,
    },
}
# Path operations on a whole directory: ``filepath.Base`` of ".." is not enough.
DIRECTORY_SINKS = frozenset(
    {"os.RemoveAll", "os.ReadDir", "io/ioutil.ReadDir", "path/filepath.Walk", "path/filepath.WalkDir"}
)
# These act on or list a directory too, so a last component of ".." is not proven harmless.
_ON_DIRECTORIES = frozenset(
    "os.Open os.OpenFile os.Stat os.Lstat os.Remove os.Chmod os.Chown os.Rename net/http.ServeFile".split()
)
# ``template.JS`` and friends are contexts HTML escaping does not cover.
RAW_SINKS = frozenset(f"html/template.{n}" for n in ("JS", "HTMLAttr", "CSS", "URL", "JSStr", "Srcset"))

_SQL_FIRST = "Query QueryRow Exec Prepare Queryx QueryRowx MustExec Raw Where Order Group Having Joins Not Or"
_SQL_SECOND = "QueryContext QueryRowContext ExecContext PrepareContext QueryxContext QueryRowxContext"
SQL_METHODS: dict[str, slice] = {
    **{n: _FIRST for n in _SQL_FIRST.split()},
    **{n: _SECOND for n in _SQL_SECOND.split()},
}
REQUEST_SINKS: dict[str, dict[str, slice]] = {
    "xss": {
        "HTML": _REST,
        "HTMLBlob": _REST,
        "Data": slice(2, None),
        "SendString": _ALL,
        "Send": _ALL,
        "Write": _ALL,
        "WriteString": _ALL,
    },
    "open_redirect": {"Redirect": _ALL},
    "path_traversal": {
        n: _FIRST for n in ("File", "FileAttachment", "Attachment", "Inline", "SendFile", "Download")
    },
}


def _doubt_base(values: list[Val]) -> list[Val]:
    return [doubtful(v.underlying()) if v.base_only else v for v in values]


class SinkMixin:
    family: str

    def sink_inputs(
        self, qualified: str | None, recv: Val | None, method: str, args: list[Val]
    ) -> list[Val] | None:
        """Values that must be clean for this call, or ``None`` if not a sink."""
        if qualified is not None:
            picked = FUNCTION_SINKS.get(self.family, {}).get(qualified)
            if picked is None:
                return None
            if self.family == "injection.command":
                return self._command_inputs(qualified, args)
            return self._adjusted(qualified, args[picked])
        if recv is None:
            return None
        return self._method_inputs(recv, method, args)

    def _adjusted(self, qualified: str, chosen: list[Val]) -> list[Val]:
        if not chosen:
            return [UNKNOWN]
        if qualified in DIRECTORY_SINKS or qualified in RAW_SINKS:
            return [Val(taint=v.underlying()) for v in chosen]
        return _doubt_base(chosen) if qualified in _ON_DIRECTORIES else chosen

    def _method_inputs(self, recv: Val, method: str, args: list[Val]) -> list[Val] | None:
        if recv.kind == "request":
            picked = REQUEST_SINKS.get(self.family, {}).get(method)
            if picked is None:
                return None
            chosen = args[picked] or [UNKNOWN]
            return _doubt_base(chosen) if self.family == "path_traversal" else chosen
        fam = self.family
        if fam == "injection.sql" and method in SQL_METHODS and args:
            if recv.kind == "stmt":
                return [Val(taint=recv.level())]  # arguments are bound parameters
            return args[SQL_METHODS[method]] or [UNKNOWN]
        if fam == "ssrf" and (method == "Do" or recv.kind == "client" and method in _CLIENT_METHODS):
            return args[:1] or [UNKNOWN]
        if fam == "xss" and method in {"Write", "WriteString"} and recv.kind != "builder":
            return args or [UNKNOWN]
        if fam == "injection.template" and method == "Parse":
            return args[:1] or [UNKNOWN]
        return None

    def _command_inputs(self, qualified: str, args: list[Val]) -> list[Val]:
        if qualified not in {"os/exec.Command", "os/exec.CommandContext"}:
            return args or [UNKNOWN]
        argv = args[1:] if qualified.endswith("Context") else args
        if not argv:
            return [UNKNOWN]
        program, rest = argv[0], argv[1:]
        name = program.const if isinstance(program.const, str) else None
        if name is not None and name.replace("\\", "/").rsplit("/", 1)[-1] in gm.SHELLS:
            return argv if rest else [UNKNOWN]  # bare shell reads commands from stdin
        # No shell: later arguments are still argument injection (CWE-88), and a
        # non-constant program might itself be a shell.
        risky = any(v.level() != Taint.CLEAN for v in rest)
        return [program, *([UNKNOWN] if risky else [])]
