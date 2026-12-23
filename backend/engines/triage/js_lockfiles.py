"""Which locked npm packages does a project ship, and which only build and test it?

Each reader returns ``(shipped, all)`` as sets of ``(name, version)``. Everything
reachable from a ``dependencies`` entry is shipped; when a reference can't be
resolved exactly, every version of that package counts as shipped.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

Package = tuple[str, str]
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_SHIPPED_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies")


def _name_of(descriptor: str) -> str:
    """``@scope/a@npm:^1`` -> ``@scope/a``."""
    return descriptor[: descriptor.index("@", 1)] if "@" in descriptor[1:] else descriptor


def _package_of(descriptor: str) -> str:
    """The package a descriptor installs: ``a-cjs@npm:a@^4`` is a second name for ``a``."""
    alias = re.match(r"npm:(@?[^@]+)@", descriptor[len(_name_of(descriptor)) + 1 :])
    return alias.group(1) if alias else _name_of(descriptor)


def _roots(manifests: Iterable[Path]) -> set[Package]:
    """``(name, range)`` of everything the given package.json files ship."""
    wanted: set[Package] = set()
    for path in manifests:
        manifest = json.loads(path.read_text(encoding="utf-8"))
        for field in _SHIPPED_FIELDS:
            wanted |= {(n, str(r)) for n, r in (manifest.get(field) or {}).items()}
    return wanted


def _walk(
    roots: set[Package], entries: dict[str, dict[str, Any]], protocol: str
) -> tuple[set[Package], set[Package]]:
    """Follow ``name@range`` references through ``{descriptor: {version, dependencies}}``."""
    by_name: dict[str, list[dict[str, Any]]] = {}
    for descriptor, entry in entries.items():
        entries[descriptor] = entry = {**entry, "name": _package_of(descriptor)}
        by_name.setdefault(_name_of(descriptor), []).append(entry)
    shipped: set[Package] = set()
    queue, seen = list(roots), set(roots)
    while queue:
        name, wanted = queue.pop()
        exact = entries.get(f"{name}@{wanted}") or entries.get(f"{name}@{protocol}{wanted}")
        for entry in [exact] if exact else by_name.get(name, []):
            shipped.add((entry["name"], str(entry.get("version"))))
            for item in (entry.get("dependencies") or {}).items():
                child = (item[0], str(item[1]))
                if child not in seen:
                    seen.add(child)
                    queue.append(child)
    return shipped, {(e["name"], str(e.get("version"))) for e in entries.values()}


def _npm_v1(dependencies: dict[str, Any], shipped: set[Package], every: set[Package]) -> None:
    for name, entry in dependencies.items():
        package = (name, str(entry.get("version")))
        every.add(package)
        if not entry.get("dev"):
            shipped.add(package)
        _npm_v1(entry.get("dependencies") or {}, shipped, every)


def read_npm(lock: Path) -> tuple[set[Package], set[Package]]:
    data = json.loads(lock.read_text(encoding="utf-8"))
    shipped: set[Package] = set()
    every: set[Package] = set()
    if "packages" not in data:
        _npm_v1(data.get("dependencies") or {}, shipped, every)
        return shipped, every
    for path, entry in data["packages"].items():
        if "node_modules/" not in path or entry.get("link"):
            continue
        package = (entry.get("name") or path.rsplit("node_modules/", 1)[1], str(entry.get("version")))
        every.add(package)
        if not entry.get("dev"):
            shipped.add(package)
    return shipped, every


def _yarn_v1(text: str) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    current: dict[str, Any] = {}
    in_dependencies = False
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            current = {"dependencies": {}}
            entries |= {d.strip().strip('"'): current for d in line.rstrip(":").split(",")}
        elif indent == 2:
            key, _, value = line.strip().partition(" ")
            in_dependencies = key in ("dependencies:", "optionalDependencies:")
            if key == "version":
                current["version"] = value.strip('"')
        elif in_dependencies:
            match = re.match(r'"?([^"\s]+)"?\s+"?([^"]+)"?$', line.strip())
            if match:
                current["dependencies"][match.group(1)] = match.group(2)
    return entries


def _manifests(folder: Path) -> list[Path]:
    return [p for p in folder.rglob("package.json") if "node_modules" not in p.parts]


def read_yarn(lock: Path) -> tuple[set[Package], set[Package]]:
    text = lock.read_text(encoding="utf-8")
    roots = _roots(_manifests(lock.parent))
    if "yarn lockfile v1" in text[:500]:
        return _walk(roots, _yarn_v1(text), "")
    data = yaml.load(text, Loader=_LOADER)  # noqa: S506 - a safe loader
    entries: dict[str, dict[str, Any]] = {}
    for key, entry in data.items():
        if key != "__metadata" and "@workspace:" not in str(entry.get("resolution")):
            entries |= {descriptor.strip(): entry for descriptor in key.split(",")}
    return _walk(roots, entries, "npm:")


def _pnpm_keys(name: str, reference: str, snapshots: dict[str, Any]) -> list[str]:
    """The snapshots a reference can mean. ``a-cjs: a@4.2.3`` names another package."""
    if reference.startswith(("link:", "workspace:")):
        return []  # a project of this repository, read as an importer
    for key in (f"{name}@{reference}", reference):
        if key in snapshots:
            return [key]
    names = {name, _name_of(reference)}
    return [key for key in snapshots if _name_of(key) in names]


def read_pnpm(lock: Path) -> tuple[set[Package], set[Package]]:
    data = yaml.load(lock.read_text(encoding="utf-8"), Loader=_LOADER)  # noqa: S506 - a safe loader
    if float(str(data.get("lockfileVersion", "0")).split("-")[0]) < 9:
        raise ValueError("only pnpm lock files from version 9 are supported")
    # Peer versions in brackets are part of the reference, not of the version.
    plain = re.compile(r"\(.*$")
    snapshots = {str(k): v or {} for k, v in (data.get("snapshots") or {}).items()}
    queue = [
        key
        for project in (data.get("importers") or {}).values()
        for field in ("dependencies", "optionalDependencies")
        for name, dep in (project.get(field) or {}).items()
        for key in _pnpm_keys(name, str(dep["version"]), snapshots)
    ]
    seen: set[str] = set()
    while queue:
        key = queue.pop()
        if key in seen:
            continue
        seen.add(key)
        for field in ("dependencies", "optionalDependencies"):
            for name, reference in (snapshots[key].get(field) or {}).items():
                queue += _pnpm_keys(name, str(reference), snapshots)

    def packages(keys: Iterable[str]) -> set[Package]:
        return {(_name_of(k), plain.sub("", k)[len(_name_of(k)) + 1 :]) for k in keys}

    return packages(seen), packages(snapshots)


READERS = {"package-lock.json": read_npm, "yarn.lock": read_yarn, "pnpm-lock.yaml": read_pnpm}
