"""Which call is a sink of which family, and which of its inputs matter."""

from __future__ import annotations

SQL_TEXT = frozenset(
    "query execute raw literal $queryRawUnsafe $executeRawUnsafe executeSql queryRaw whereRaw "
    "havingRaw orderByRaw groupByRaw joinRaw selectRaw fromRaw $where".split()
)
SQL_SQLITE = frozenset("run all each prepare get exec".split())  # on db-looking receivers
NOSQL = frozenset(
    "find findOne findOneAndUpdate findOneAndDelete findOneAndReplace updateOne updateMany "
    "deleteOne deleteMany aggregate where count countDocuments remove update replaceOne".split()
)
COMMAND_SHELL = frozenset({"exec", "execSync"})
COMMAND_ARGV = frozenset({"execFile", "execFileSync", "spawn", "spawnSync", "fork"})
SHELLS = frozenset("sh bash zsh cmd cmd.exe powershell pwsh node python python3 perl ruby env".split())
CODE = frozenset(
    "eval Function setTimeout setInterval setImmediate runInThisContext runInNewContext "
    "runInContext compileFunction Script safeEval".split()
)
TEMPLATE = CODE | frozenset("compile render renderString template renderFile".split())
FS = frozenset(
    "readFile readFileSync writeFile writeFileSync appendFile appendFileSync createReadStream "
    "createWriteStream unlink unlinkSync readdir readdirSync rm rmSync rmdir rmdirSync mkdir "
    "mkdirSync rename renameSync copyFile copyFileSync open openSync stat statSync lstat access "
    "accessSync existsSync outputFile readJson readJsonSync symlink symlinkSync link linkSync cp cpSync".split()
)
TWO_PATHS = frozenset(
    "rename renameSync copyFile copyFileSync symlink symlinkSync link linkSync cp cpSync".split()
)
FS_GENERIC = frozenset("open stat access link cp rm rename".split())
SEND_FILE = frozenset({"sendFile", "sendfile", "download"})
XSS = frozenset("send write writeln end insertAdjacentHTML html".split())
HTTP_FUNCTIONS = frozenset({"fetch", "axios", "got", "request", "needle", "urllib", "node-fetch"})
HTTP_METHODS = frozenset("get post put delete patch head options request".split())
HTTP_RECEIVERS = frozenset(
    "axios http https got request superagent needle client httpclient $http fetch".split()
)
DESERIALIZE = frozenset({"unserialize", "deserialize"})
HTML_PROPERTIES = frozenset({"innerHTML", "outerHTML"})


def classify(family: str, last: str, receiver: str, name: str) -> str | None:
    """The argument mode when this callee is a sink of ``family``, else ``None``.

    Modes: first, all, sql, command, argv, index1, paths, url, code_first.
    """
    recv = receiver.split(".")[-1].lower()
    if family == "injection.sql":
        if last in SQL_TEXT:
            return "sql"
        if last in SQL_SQLITE and any(k in recv for k in ("db", "database", "sqlite", "conn")):
            return "sql"
        return "all" if last in NOSQL and receiver else None
    if family == "injection.command":
        if last in COMMAND_SHELL:
            return "command"
        return "argv" if last in COMMAND_ARGV else None
    if family in {"injection.code", "injection.template"}:
        names = CODE if family == "injection.code" else TEMPLATE
        if last not in names:
            return None
        return "code_first" if last.startswith("set") else "all"
    if family == "path_traversal":
        if name.startswith("path.") and last in {"join", "resolve"}:
            return "all"
        if last in SEND_FILE:
            return "all"
        if last in FS_GENERIC and "fs" not in recv and not name.startswith("fs"):
            return None
        if last in FS:
            return "paths" if last in TWO_PATHS else "first"
        return None
    return _classify_web(family, last, recv, name)


def _classify_web(family: str, last: str, recv: str, name: str) -> str | None:
    if family == "xss":
        if last.startswith("bypassSecurityTrust"):
            return "all"
        if last == "insertAdjacentHTML":
            return "index1"
        return "all" if last in XSS and recv else None
    if family == "ssrf":
        if not recv and (last in HTTP_FUNCTIONS or name in HTTP_FUNCTIONS):
            return "url"
        return "url" if last in HTTP_METHODS and recv in HTTP_RECEIVERS else None
    if family == "open_redirect":
        if last == "redirect":
            return "all"
        if last in {"assign", "replace"} and recv == "location":
            return "first"
        return "first" if last == "open" and recv == "window" else None
    if family == "deserialization":
        yaml = last in {"load", "loadAll"} and "yaml" in recv
        return "first" if yaml or last in DESERIALIZE else None
    return None
