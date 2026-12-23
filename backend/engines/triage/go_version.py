"""Which Go version builds this repository? go.mod only gives the oldest one that would do."""

from __future__ import annotations

import re
from pathlib import Path

Version = tuple[int, ...]
_NUMBER = r"(\d+\.\d+(?:\.\d+)?)"
# (files, where the version is in them)
_PLACES = (
    (("Dockerfile*", "*.Dockerfile", ".gitlab-ci.yml"), re.compile(rf"\bgolang:{_NUMBER}")),
    ((".github/workflows/*.y*ml",), re.compile(rf"\bgo-version:\s*[\[\"']*{_NUMBER}")),
    (("go.mod",), re.compile(rf"^toolchain go{_NUMBER}", re.M)),
    ((".go-version",), re.compile(rf"^{_NUMBER}")),
)
_USES_GO_MOD = re.compile(r"\bgo-version-file:\s*[\"']?\S*go\.mod")


def _parse(version: str) -> Version:
    return tuple(int(part) for part in re.findall(r"\d+", version)[:3])


def _is_newer(build: str, minimum: str) -> bool:
    built, least = _parse(build), _parse(minimum)
    if len(built) == 2:  # "golang:1.25" is the latest 1.25.x
        return built >= least[:2]
    return built > least


def build_evidence(repo_path: str, minimum: str) -> tuple[bool, str] | None:
    """``(is it built with that old version, how we know)``, or None if nothing says so.

    With several versions the oldest one counts: something is built with it.
    """
    root = Path(repo_path)
    found: list[tuple[Version, str, str]] = []
    for patterns, regex in _PLACES:
        for path in {p for pattern in patterns for p in root.rglob(pattern) if p.is_file()}:
            text = path.read_text(encoding="utf-8", errors="replace")
            name = path.relative_to(root).as_posix()
            found += [(_parse(v), v, name) for v in regex.findall(text)]
            if (
                ".github/" in name
                and _USES_GO_MOD.search(text)
                and not re.search(r"^toolchain ", _go_mod(root), re.M)
            ):
                found.append((_parse(minimum), minimum, name))
    if not found:
        return None
    outdated = [(version, name) for _, version, name in sorted(found) if not _is_newer(version, minimum)]
    if outdated:
        return True, f"{outdated[0][1]} builds it with Go {outdated[0][0]}"
    return False, f"{min(found)[2]} builds it with Go {min(found)[1]}, which is newer"


def _go_mod(root: Path) -> str:
    path = root / "go.mod"
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
