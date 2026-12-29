"""The parts of Opengrep's JSON report this scanner reads."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, ValidationError

from scanners.problems import scan_problem


class Position(BaseModel):
    line: int


class Location(BaseModel):
    path: str
    start: Position


class Node(BaseModel):
    """One step of a trace; a step into a call holds the steps taken inside it."""

    kind: str
    location: Location
    content: str = ""
    children: list[Node] = Field(default_factory=list)


class Extra(BaseModel):
    message: str = ""
    lines: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    # Checked when it is flattened: a shape we don't know must not cost the finding.
    dataflow_trace: Any = None


class Result(BaseModel):
    check_id: str
    path: str
    start: Position
    end: Position
    extra: Extra


class EngineError(BaseModel):
    type: str | list[Any]  # "Timeout", or ["PartialParsing", [locations]]
    message: str = ""
    path: str | None = None
    rule_id: str | None = None

    @property
    def kind(self) -> str:
        return str(self.type[0] if isinstance(self.type, list) and self.type else self.type)


class Paths(BaseModel):
    scanned: list[str] = Field(default_factory=list)


class Report(BaseModel):
    results: list[Result]
    errors: list[EngineError]
    paths: Paths
    interfile_languages_used: list[str] = Field(default_factory=list)
    version: str = ""


def parse(text: str) -> Report | None:
    """None, after saying why, when the output is not a report."""
    try:
        return Report.model_validate_json(text)
    except ValidationError as exc:
        where = exc.errors()[0]["type"]
        scan_problem(f"Cross-file analysis wrote no readable report ({where}; {len(text)} bytes)")
        return None


def rule_name(check_id: str) -> str:
    """The engine puts the rule file's folder, dotted, before the id; our ids have no dots."""
    return check_id.rsplit(".", 1)[-1]
