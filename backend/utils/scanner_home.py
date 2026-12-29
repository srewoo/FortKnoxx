"""A private HOME for external tools, and where their caches go instead.

WHY: with the worker's HOME, a tool reads the worker account's dotfiles, plugins
and credentials. Its caches and vulnerability databases are expensive to build,
so each is named explicitly: the operator's setting, else the directory the
tool already filled for this account, else a worker-owned cache directory.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

_GO = ("GOPATH", "GOMODCACHE", "GOCACHE")

# Which cache variables a tool needs. Only these are reachable by it in the sandbox.
TOOL_CACHES: dict[str, tuple[str, ...]] = {
    "trivy": ("TRIVY_CACHE_DIR",),
    "grype": ("GRYPE_DB_CACHE_DIR",),
    "syft": _GO,
    "gosec": _GO,
    "govulncheck": _GO,
    "go": _GO,
    "snyk": (*_GO, "NPM_CONFIG_CACHE"),
    "npm": ("NPM_CONFIG_CACHE",),
    "yarn": ("YARN_CACHE_FOLDER",),
    "cargo": ("CARGO_HOME",),
    "cargo-audit": ("CARGO_HOME",),
    "nuclei": ("NUCLEI_TEMPLATES_DIR", "NUCLEI_CONFIG_DIR"),
    "garak": ("HF_HOME",),
}
# Settings files the operator names for a tool. Only that tool may read them: they can hold logins.
TOOL_SETTINGS: dict[str, tuple[str, ...]] = {
    "npm": ("NPM_CONFIG_GLOBALCONFIG", "NPM_CONFIG_USERCONFIG"),
    "snyk": ("NPM_CONFIG_GLOBALCONFIG", "NPM_CONFIG_USERCONFIG"),
}
# Tools with no variable for it: a link inside the private HOME.
HOME_LINKS: dict[str, str] = {"kubescape": ".kubescape", "codeql": ".codeql"}
# Tools that stop with an error when their settings folder is not there.
NEEDS_CONFIG_DIR = frozenset({"opengrep"})
# Where toolchain shims find the programs they stand for. Read only.
TOOLCHAINS = {"RUSTUP_HOME": ".rustup", "PYENV_ROOT": ".pyenv"}
# An empty HOME has no memory of the last update check, so tools would ask on every
# run: Semgrep's alone took over a minute when its server could not be reached.
QUIET = {
    "SEMGREP_ENABLE_VERSION_CHECK": "0",
    "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    "SYFT_CHECK_FOR_APP_UPDATE": "false",
    "TRIVY_SKIP_VERSION_CHECK": "true",
    "NPM_CONFIG_UPDATE_NOTIFIER": "false",
    "PROMPTFOO_DISABLE_UPDATE": "1",
}


def worker_home() -> Path:
    return Path.home()


def cache_root() -> Path:
    configured = os.environ.get("FORTKNOXX_SCANNER_CACHE_DIR")
    if configured:
        return Path(configured)
    state = os.environ.get("FORTKNOXX_STATE_DIR")
    if state:
        return Path(state) / "cache"
    return worker_home() / ".cache" / "fortknoxx" / "scanners"


def _platform_cache(name: str) -> Path:
    base = "Library/Caches" if sys.platform == "darwin" else ".cache"
    return worker_home() / base / name


def _existing_or_owned(existing: Path, name: str) -> str:
    return str(existing if existing.is_dir() else cache_root() / name)


def cache_env() -> dict[str, str]:
    """Every cache variable, with the operator's own value where there is one."""
    home = worker_home()
    gopath = os.environ.get("GOPATH") or _existing_or_owned(home / "go", "go")
    nuclei = os.environ.get("FORTKNOXX_NUCLEI_TEMPLATES")
    chosen = {
        "TRIVY_CACHE_DIR": _existing_or_owned(_platform_cache("trivy"), "trivy"),
        "GRYPE_DB_CACHE_DIR": _existing_or_owned(_platform_cache("grype") / "db", "grype"),
        "GOPATH": gopath,
        "GOMODCACHE": str(Path(gopath.split(os.pathsep)[0]) / "pkg" / "mod"),
        "GOCACHE": _existing_or_owned(_platform_cache("go-build"), "go-build"),
        "NPM_CONFIG_CACHE": _existing_or_owned(home / ".npm", "npm"),
        "YARN_CACHE_FOLDER": str(cache_root() / "yarn"),
        # Not ~/.cargo: it holds the registry login.
        "CARGO_HOME": str(cache_root() / "cargo"),
        "NUCLEI_TEMPLATES_DIR": nuclei or _existing_or_owned(home / "nuclei-templates", "nuclei-templates"),
        # Not the account's config: it can hold headers and API keys.
        "NUCLEI_CONFIG_DIR": str(cache_root() / "nuclei-config"),
        # Not ~/.cache/huggingface: it holds the account's token.
        "HF_HOME": str(cache_root() / "huggingface"),
    }
    chosen.update({name: os.environ[name] for name in chosen if os.environ.get(name)})
    for name, folder in TOOLCHAINS.items():
        if os.environ.get(name) or (home / folder).is_dir():
            chosen[name] = os.environ.get(name) or str(home / folder)
    return chosen


def _user_base(executable: str) -> str | None:
    """Set for tools installed with ``pip install --user``, which can't import without it."""
    path = Path(executable)
    base = path.parent.parent
    if path.parent.name != "bin" or (base / "pyvenv.cfg").exists() or not base.is_relative_to(worker_home()):
        return None
    return str(base) if any(base.glob("lib/python*/site-packages")) else None


def private_home(root: Path, tool: str) -> Path:
    home = root / tool
    home.mkdir(parents=True, exist_ok=True)
    if tool in NEEDS_CONFIG_DIR:
        (home / ".config").mkdir(exist_ok=True)
    if tool in HOME_LINKS and not (home / HOME_LINKS[tool]).exists():
        folder = HOME_LINKS[tool]
        # CodeQL keeps downloaded query packs there, Kubescape its frameworks and its account login.
        existing = worker_home() / folder
        target = existing if tool == "codeql" and existing.is_dir() else cache_root() / tool
        target.mkdir(parents=True, exist_ok=True)
        (home / folder).symlink_to(target)
    return home


def private_env(base: dict[str, str], home: Path, tool: str, executable: str) -> dict[str, str]:
    """``base`` with HOME and the XDG directories moved to ``home`` and caches named."""
    env = dict(QUIET)
    env.update((name, value) for name, value in base.items() if not name.startswith("XDG_"))
    env.update(cache_env())
    env.update(
        HOME=str(home),
        XDG_CONFIG_HOME=str(home / ".config"),
        XDG_CACHE_HOME=str(home / ".cache"),
        XDG_DATA_HOME=str(home / ".local" / "share"),
        XDG_STATE_HOME=str(home / ".local" / "state"),
    )
    if user_base := _user_base(executable):
        env["PYTHONUSERBASE"] = user_base
        if sys.platform == "darwin":
            # Apple's Python keeps compiled modules in HOME: a fresh one costs 20s a run.
            env.setdefault("PYTHONPYCACHEPREFIX", str(cache_root() / "pycache"))
    for name in TOOL_CACHES.get(tool, ()):
        Path(env[name].split(os.pathsep)[0]).mkdir(parents=True, exist_ok=True)
        if name == "NPM_CONFIG_CACHE":  # the only part the sandbox hands to the tool
            (Path(env[name]) / "_cacache").mkdir(exist_ok=True)
    return env
