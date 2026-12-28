"""What a project declares as its own dependencies, as opposed to what those pull in."""

from __future__ import annotations

import configparser
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .files import SKIP_DIRS
from .names import normalise

_PY_MANIFEST = re.compile(
    r"(^|/)(requirements[^/]*\.(txt|in)|[^/]*requirements[^/]*\.(txt|in)|requirements/[^/]+\.(txt|in)|constraints[^/]*\.txt"
    r"|poetry\.lock|Pipfile(\.lock)?|pyproject\.toml|setup\.(py|cfg)|(uv|pdm)\.lock)$"
)
_JS_MANIFEST = re.compile(
    r"(^|/)(package(-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?)$"
)
_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_JS_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def ecosystem(finding: dict[str, Any]) -> str | None:
    """``"python"`` or ``"javascript"`` for a dependency finding, else None."""
    info = finding.get("package_info") if isinstance(finding.get("package_info"), dict) else {}
    named = " ".join(
        str(v or "") for v in (finding.get("ecosystem"), info.get("type"), info.get("language"))
    ).lower()
    purl = str(info.get("purl") or "")
    paths = [str(p) for p in finding.get("manifests") or [finding.get("file_path")] if p]
    if (
        "pypi" in named
        or "python" in named
        or purl.startswith("pkg:pypi/")
        or any(_PY_MANIFEST.search(p) for p in paths)
    ):
        return "python"
    if (
        "npm" in named
        or "javascript" in named
        or purl.startswith("pkg:npm/")
        or any(_JS_MANIFEST.search(p) for p in paths)
    ):
        return "javascript"
    return None


def _files(root: str, names: tuple[str, ...]) -> list[Path]:
    base = Path(root)
    found = [
        p for name in names for p in base.rglob(name) if not SKIP_DIRS.intersection(p.relative_to(base).parts)
    ]
    return sorted(found)[:500]


@dataclass
class Declared:
    """Package names the project itself asks for. ``readable`` is False if a manifest could not be read."""

    direct: set[str] = field(default_factory=set)
    pulled_in: set[str] = field(
        default_factory=set
    )  # a compiled requirements file says another package needs it
    aliases: dict[str, str] = field(
        default_factory=dict
    )  # npm: the name the code imports -> the package installed
    tools: set[str] = field(default_factory=set)  # npm packages that ship a command
    readable: bool = True
    found: bool = False


def _needed_by(lines: list[str]) -> list[str]:
    """Words of the ``# via ...`` note pip-compile writes under a requirement."""
    note: list[str] = []
    for line in lines:
        if not re.match(r"\s+#", line):
            break
        note += line.replace("#", " ").split()
    return note[note.index("via") + 1 :] if "via" in note else []


def _requirements(path: Path, out: Declared) -> None:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for number, line in enumerate(lines):
        match = _REQUIREMENT.match(line)
        if not match or line.lstrip().startswith(("#", "-")):
            continue
        needed_by = _needed_by(lines[number + 1 :])
        asked_for = not needed_by or any(
            w in ("-r", "-c") or re.search(r"\.(in|txt|toml|py|cfg)\)?$", w) for w in needed_by
        )
        (out.direct if asked_for else out.pulled_in).add(normalise(match.group(1)))


def _pyproject(path: Path, out: Declared) -> None:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    project = data.get("project") or {}
    listed = list(project.get("dependencies") or [])
    for group in (project.get("optional-dependencies") or {}).values():
        listed += list(group)
    for group in (data.get("dependency-groups") or {}).values():
        listed += [g for g in group if isinstance(g, str)]
    poetry = (data.get("tool") or {}).get("poetry") or {}
    tables = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}]
    tables += [(g or {}).get("dependencies") or {} for g in (poetry.get("group") or {}).values()]
    names = [m.group(1) for item in listed if (m := _REQUIREMENT.match(str(item)))]
    names += [name for table in tables for name in table if name.lower() != "python"]
    out.direct |= {normalise(n) for n in names}


def _pipfile(path: Path, out: Declared) -> None:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    out.direct |= {normalise(n) for part in ("packages", "dev-packages") for n in data.get(part) or {}}


def _setup_cfg(path: Path, out: Declared) -> None:
    parser = configparser.ConfigParser()
    parser.read_string(path.read_text(encoding="utf-8", errors="replace"))
    listed = parser.get("options", "install_requires", fallback="")
    for section in ("options.extras_require",):
        listed += "\n".join(parser[section].values()) if parser.has_section(section) else ""
    out.direct |= {normalise(m.group(1)) for line in listed.splitlines() if (m := _REQUIREMENT.match(line))}


def _setup_py(path: Path, out: Declared) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    for block in re.findall(
        r"(?:install_requires|extras_require|tests_require)\s*=\s*[\[{](.*?)[\]}]\s*[,)]", text, re.S
    ):
        out.direct |= {
            normalise(m.group(1))
            for q in re.findall(r"""["']([^"']+)["']""", block)
            if (m := _REQUIREMENT.match(q))
        }


_PYTHON = (
    (("requirements*.txt", "*requirements*.txt", "requirements*.in", "constraints*.txt"), _requirements),
    (("pyproject.toml",), _pyproject), (("Pipfile",), _pipfile), (("setup.cfg",), _setup_cfg), (("setup.py",), _setup_py),
)  # fmt: skip


def python_declared(root: str) -> Declared:
    out = Declared()
    for names, reader in _PYTHON:
        for path in _files(root, names):
            out.found = True
            try:
                reader(path, out)
            except (OSError, ValueError, configparser.Error):
                out.readable = False
    out.pulled_in -= out.direct
    return out


def javascript_declared(root: str) -> Declared:
    out = Declared()
    for path in _files(root, ("package.json",)):
        out.found = True
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            out.readable = False
            continue
        for part in _JS_FIELDS:
            for name, wanted in ((manifest.get(part) if isinstance(manifest, dict) else None) or {}).items():
                out.direct.add(name.lower())
                alias = re.match(r"npm:(@?[^@]+)@?", str(wanted))
                if alias:
                    out.aliases[name.lower()] = alias.group(1).lower()
                    out.direct.add(alias.group(1).lower())
    for path in _files(root, ("package-lock.json", "npm-shrinkwrap.json")):
        try:
            packages = json.loads(path.read_text(encoding="utf-8")).get("packages") or {}
        except (OSError, ValueError, AttributeError):
            continue
        out.tools |= {
            k.rsplit("node_modules/", 1)[-1].lower()
            for k, v in packages.items()
            if isinstance(v, dict) and v.get("bin")
        }
    return out
