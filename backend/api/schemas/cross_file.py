"""What a cross-file finding carries, and what the analysis says about itself."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

StepKind = Literal[
    "source", "source_in_call", "through", "through_call", "parameter", "return", "sink_in_call", "sink"
]


class TraceStep(BaseModel):
    kind: StepKind
    file_path: str  # relative to the repository
    line: int
    code: str  # capped, secrets masked


class CrossFileSummary(BaseModel):
    engine: str
    ruleset: str  # sha256 of the rule files
    languages: list[str] = Field(default_factory=list)  # analysed
    languages_not_covered: list[str] = Field(default_factory=list)
    depth: int
    findings: int = 0
    cross_file_findings: int = 0
    files_not_analysed: int = 0  # present, but the engine skipped them (size, minified, links)
    unparsed_files: int = 0
    gaps: list[str] = Field(default_factory=list)  # why the scan is partial
    limits: list[str] = Field(default_factory=list)  # what this kind of analysis never follows
    depth_capped_rules: list[str] = Field(default_factory=list)
    duration_ms: int = 0
