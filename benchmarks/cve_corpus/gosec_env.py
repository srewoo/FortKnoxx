"""gosec has to load packages with the Go toolchain, so it is kept on a short lead.

It type-checks the module (fetching dependencies) but runs none of its code:
no cgo, no version-control commands, no other toolchain, and modules come only
from the public proxy (never "direct" from a host a ``go.mod`` names).
"""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Iterator
from pathlib import Path


def overrides(cache: Path) -> dict[str, str]:
    """Added to the scanners' usual stripped-down environment."""
    cache = cache.resolve()
    return {
        "CGO_ENABLED": "0",
        "GOTOOLCHAIN": "local",
        "GOWORK": "off",
        "GOVCS": "*:off",
        "GOFLAGS": "-buildvcs=false -modcacherw",
        "GOPROXY": os.environ.get("CVE_CORPUS_GOPROXY", "https://proxy.golang.org"),
        "GOPRIVATE": "",
        "GONOPROXY": "",
        "GOPATH": str(cache / "path"),
        "GOMODCACHE": str(cache / "mod"),
        "GOCACHE": str(cache / "build"),
    }


def module_root(root: Path, flaw_file: str) -> Path:
    """The Go module holding the flawed file: ``./...`` from above it would check nothing."""
    for folder in (root / flaw_file).parents:
        if (folder / "go.mod").is_file() or folder == root:
            return folder
    return root


def unchecked(report: dict, root: Path, flaw_file: str) -> str | None:
    """Why gosec's report says nothing about the flawed file, if that is so."""
    if not (report.get("Stats") or {}).get("files"):
        return "no Go file was analysed"
    folder = (root / flaw_file).resolve().parent
    for path, errors in (report.get("Golang errors") or {}).items():
        where = Path(path)
        where = (where if where.is_absolute() else root / where).resolve()
        if folder in (where, where.parent):
            first = errors[0].get("error") if errors else "load error"
            return f"the package of {flaw_file} did not load: {str(first)[:200]}"
    return None


def _objects(text: str) -> Iterator[dict]:
    """``go list -json`` writes one object after another, not a list."""
    decoder, at = json.JSONDecoder(), 0
    while (at := text.find("{", at)) >= 0:
        found, at = decoder.raw_decode(text, at)
        yield found


def not_compiled(module: Path, root: Path, flaw_file: str, env: dict[str, str]) -> str | None:
    """gosec silently leaves out test files, other platforms' files, cgo files and ``vendor``."""
    if not flaw_file.endswith(".go"):
        return None
    flaw = (root / flaw_file).resolve()
    folder = flaw.parent.relative_to(module.resolve()).as_posix()
    done = subprocess.run(
        ["go", "list", "-e", "-json=Dir,GoFiles", f"./{folder}"],
        cwd=module, env=env, capture_output=True, text=True, timeout=600, check=False,
    )  # fmt: skip
    if done.returncode != 0:
        return f"go list could not say what gosec analysed: {done.stderr.strip()[-200:]}"
    # gosec's default exclusion matches any folder name containing "vendor"; ``go list`` still lists it.
    if "vendor" in folder:
        return f"gosec did not compile {flaw_file} (its default exclusion covers the folder)"
    for package in _objects(done.stdout):
        here = package.get("Dir") and Path(package["Dir"]).resolve() == flaw.parent
        if here and flaw.name in (package.get("GoFiles") or []):
            return None
    return f"gosec did not compile {flaw_file} (test file, build constraint, cgo or vendor)"
