"""The corpus manifest, validated before anything is fetched or scanned.

The strictness is about safety as much as typos: ``repository`` is handed to
git and ``file`` is joined onto a checkout of an untrusted project.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, ValidationInfo, field_validator

DEFAULT_MANIFEST = Path(__file__).with_name("manifest.yaml")
LANGUAGES = ("python", "javascript", "java", "go")
_HTTPS_REPO = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_SHA = r"^[0-9a-f]{40}$"
_CWE = re.compile(r"CWE-[1-9]\d*")


class ManifestError(ValueError):
    """The manifest cannot be used; the message says which entry and why."""


class Entry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^(GHSA(-[0-9a-z]{4}){3}|CVE-\d{4}-\d{4,})$")
    cve: str | None = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,}$")
    language: Literal["python", "javascript", "java", "go"]
    repository: str
    vulnerable_commit: str = Field(pattern=_SHA)
    fix_commit: str = Field(pattern=_SHA)
    cwe: str
    accept_cwes: list[str] = []
    file: str
    lines: list[tuple[int, int]] = Field(min_length=1)
    licence: str = Field(min_length=1)
    verified: str = Field(min_length=1)

    @property
    def cwes(self) -> list[str]:
        return [self.cwe, *self.accept_cwes]

    @field_validator("repository")
    @classmethod
    def _public_https_only(cls, value: str, info: ValidationInfo) -> str:
        local = bool(info.context and info.context.get("allow_local"))
        if _HTTPS_REPO.fullmatch(value) or (local and value.startswith("file:///")):
            return value
        raise ValueError("must be https://github.com/<owner>/<repository>")

    @field_validator("cwe")
    @classmethod
    def _cwe_spelling(cls, value: str) -> str:
        if not _CWE.fullmatch(value):
            raise ValueError("must look like CWE-89")
        return value

    @field_validator("accept_cwes")
    @classmethod
    def _cwe_spellings(cls, values: list[str]) -> list[str]:
        return [cls._cwe_spelling(v) for v in values]

    @field_validator("file")
    @classmethod
    def _inside_the_repository(cls, value: str) -> str:
        path = PurePosixPath(value)
        if path.is_absolute() or ".." in path.parts or str(path) != value or value.startswith("-"):
            raise ValueError("must be a plain path inside the repository")
        return value

    @field_validator("lines")
    @classmethod
    def _ordered_ranges(cls, value: list[tuple[int, int]]) -> list[tuple[int, int]]:
        if any(start < 1 or end < start for start, end in value):
            raise ValueError("each range must be [first, last] with 1 <= first <= last")
        return value


@dataclass(frozen=True)
class Manifest:
    entries: list[Entry]
    revision: str


def load_manifest(path: Path = DEFAULT_MANIFEST, *, allow_local: bool = False) -> Manifest:
    """``allow_local`` permits ``file://`` repositories, for tests only."""
    raw = path.read_bytes()
    try:
        records = yaml.safe_load(raw)["entries"]
        entries = [Entry.model_validate(r, context={"allow_local": allow_local}) for r in records]
    except (yaml.YAMLError, ValidationError, KeyError, TypeError) as exc:
        raise ManifestError(f"{path}: {exc}") from exc
    ids = [e.id for e in entries]
    repeated = sorted({i for i in ids if ids.count(i) > 1})
    if repeated:
        raise ManifestError(f"{path}: listed more than once: {', '.join(repeated)}")
    return Manifest(entries=entries, revision=hashlib.sha256(raw).hexdigest()[:12])
