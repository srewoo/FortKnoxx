"""What produced a number: tool versions, rule digests, dataset revision, source state."""

from __future__ import annotations

import hashlib
import os
import platform
import subprocess
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import scanners

# scanners puts backend/ on the path, so these resolve outside the backend venv too.
from engines.sast_config import SEMGREP_REGISTRY_PACKS, semgrep_configs, uses_registry  # noqa: E402
from scanners.cross_file import command as cross_file_command  # noqa: E402
from utils.scanner_env import scanner_env  # noqa: E402

_REGISTRY = "https://semgrep.dev"


def _output(cmd: list[str]) -> str:
    """One line of what a command printed, or why there is none. Never omitted."""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=60, check=False,
            env=scanner_env(SEMGREP_ENABLE_VERSION_CHECK="0"),
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError) as exc:
        return f"unavailable: {exc}"
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if proc.returncode != 0 or not lines:
        return f"unavailable: exit {proc.returncode}"
    return " ".join(lines)


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tool_versions(engines: set[str]) -> dict[str, str]:
    """Versions of the engines that ran."""
    found = {"python": platform.python_version()}
    if "semgrep" in engines and (binary := scanners._semgrep_bin()):
        found["semgrep"] = _output([binary, "--version"])
    if "bandit" in engines and (binary := scanners._find_bin(("bandit",), (scanners._BACKEND / "venv" / "bin",))):
        found["bandit"] = _output([binary, "--version"])
    if "gosec" in engines and (binary := scanners._find_bin(("gosec",), (scanners._BACKEND / ".tools" / "bin",))):
        # Locally built gosec calls itself "dev"; the digest is what identifies it.
        found["gosec"] = f"{_output([binary, '-version'])} sha256:{_file_sha256(Path(binary))}"
        found["go"] = _output(["go", "version"])
    if "cross_file" in engines:
        version = _output([cross_file_command.binary(), "--version"])
        found["opengrep"] = f"{version} rules-sha256:{cross_file_command.ruleset_digest()}"
    return found


def _pack_digest(base: str, pack: str) -> str:
    """Digest of the rules the registry serves for a pack at the time of the run."""
    request = urllib.request.Request(f"{base}/c/{pack}", headers={"User-Agent": "fortknoxx-benchmark"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - scheme checked by caller
            return hashlib.sha256(response.read()).hexdigest()
    except (urllib.error.URLError, OSError) as exc:
        return f"unavailable: {exc}"


def _registry_digests() -> dict[str, str]:
    if not uses_registry():
        return {}
    base = os.environ.get("SEMGREP_URL", _REGISTRY).rstrip("/")
    if not base.startswith(("https://", "http://")):
        return {pack: "unavailable: SEMGREP_URL is not an http address" for pack in SEMGREP_REGISTRY_PACKS}
    with ThreadPoolExecutor(max_workers=8) as pool:
        digests = pool.map(lambda pack: _pack_digest(base, pack), SEMGREP_REGISTRY_PACKS)
    return dict(zip(SEMGREP_REGISTRY_PACKS, digests, strict=True))


def rule_versions() -> dict[str, dict[str, str]]:
    local: dict[str, str] = {}
    for config in semgrep_configs():
        if config in SEMGREP_REGISTRY_PACKS:
            continue
        root = Path(config)
        files = [root] if root.is_file() else sorted([*root.rglob("*.yml"), *root.rglob("*.yaml")])
        for path in files:
            name = path.name if root.is_file() else f"{root.name}/{path.relative_to(root).as_posix()}"
            local[name] = _file_sha256(path)
    return {"registry": _registry_digests(), "local": local}


def _git(repo: Path, *args: str) -> str:
    # --no-optional-locks: reading the state must not rewrite a dataset's index.
    return _output(["git", "--no-optional-locks", "-C", str(repo), *args])


def source_state(repo: Path) -> dict:
    commit = _git(repo, "rev-parse", "HEAD")
    try:
        status = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(repo), "status", "--porcelain"],
            capture_output=True, text=True, timeout=120, check=True,
        ).stdout.splitlines()  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return {"commit": "unknown", "dirty": None, "changed_files": []}
    changed = [line[3:] for line in status]
    return {
        "commit": "unknown" if commit.startswith("unavailable") else commit,
        "dirty": bool(changed),
        "changed_files": changed[:50],
    }


def dataset_revision(root: Path, targets: list[Path]) -> dict:
    """A digest of exactly what was scanned and scored, plus the commit if it is a checkout."""
    files = {p for t in targets for p in t.rglob("*") if p.is_file() and ".git" not in p.parts}
    files |= {p for p in root.iterdir() if p.is_file() and p.suffix in {".csv", ".json", ".jsonl"}}
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(f"{path.relative_to(root).as_posix()}\0{_file_sha256(path)}\n".encode())
    revision = {"files": len(files), "content_sha256": digest.hexdigest()}
    if (root / ".git").exists():
        revision["git_commit"] = _git(root, "rev-parse", "HEAD")
    return revision
