"""Switches of experimental scanners, apart from ``models.py``, which is at its size limit."""

from __future__ import annotations

from pydantic import BaseModel, Field


class ExperimentalScanners(BaseModel):
    enable_cross_file: bool = Field(
        default=False,
        description=(
            "Cross-file analysis (experimental): follows request data between files in Java, Python "
            "and JavaScript/TypeScript. Deep scans only; can add up to 15 minutes to a scan."
        ),
    )


class ExperimentalScannerUpdates(BaseModel):
    enable_cross_file: bool | None = None
