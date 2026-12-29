"""The weakness families of the cross-file rules (version 1)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Family:
    cwe: str
    severity: str
    title: str
    message: str


FAMILIES = {
    "sql-injection": Family(
        "CWE-89", "high", "SQL injection across files",
        "Request data is put into the text of a SQL query. Pass it as a query parameter instead.",
    ),
    "command-injection": Family(
        "CWE-78", "critical", "Command injection across files",
        "Request data reaches a command that is run. Run the program with an argument list and no shell.",
    ),
    "path-traversal": Family(
        "CWE-22", "high", "Path traversal across files",
        "Request data is used in a file path. Keep only the file name, or check the path stays in its folder.",
    ),
    "ssrf": Family(
        "CWE-918", "high", "Server-side request forgery across files",
        "Request data chooses the address the server connects to. Allow only known hosts.",
    ),
    "code-injection": Family(
        "CWE-94", "critical", "Code injection across files",
        "Request data is evaluated as code or as an expression. Do not evaluate it.",
    ),
}  # fmt: skip


def calls(*names: str) -> list[str]:
    """Each call with any further arguments; the tainted one is ``$X``."""
    return [f"{name}($X, ...)" for name in names]
