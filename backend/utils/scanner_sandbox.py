"""The bubblewrap sandbox around a tool, when the machine can provide one.

Inside it a tool sees the system and tool directories read-only, the checkout
(read-only unless the tool has to write there), a private /tmp and HOME, its own
caches, and nothing else: no application state, token files or environment
files. Its own process namespace hides the worker's ``/proc``.

FORTKNOXX_SCANNER_SANDBOX
    auto   use it when installed and working, else run with the environment
           limits only ("env_only"). Default.
    bwrap  require it: without a working sandbox no tool is started.
    off    never use it.
"""

from __future__ import annotations

import functools
import logging
import os
import shutil
import subprocess
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from utils.scanner_env import scanner_env
from utils.scanner_home import HOME_LINKS, TOOL_CACHES, TOOL_SETTINGS, TOOLCHAINS, cache_root, worker_home

logger = logging.getLogger(__name__)

SANDBOX, ENV_ONLY = "sandbox", "env_only"
_BACKEND = Path(__file__).resolve().parents[1]
_SYSTEM = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/opt")
_ETC = (
    "alternatives",
    "ca-certificates",
    "group",
    "hosts",
    "ld.so.cache",
    "ld.so.conf",
    "ld.so.conf.d",
    "localtime",
    "nsswitch.conf",
    "passwd",
    "pki",
    "resolv.conf",
    "ssl",
)
_PATH_VARIABLES = (
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "GIT_CONFIG_GLOBAL",
    "NODE_PATH",
    "JAVA_HOME",
    "GOROOT",
)


class SandboxError(RuntimeError):
    """The sandbox was required, or started, and could not run the tool."""


@dataclass(frozen=True)
class Mounts:
    """What one launch may see besides the system and tool directories."""

    checkout: str | None = None
    repo_writable: bool = False
    writable: tuple[str, ...] = ()
    readable: tuple[str, ...] = ()


def mode() -> str:
    value = os.environ.get("FORTKNOXX_SCANNER_SANDBOX", "auto").strip().lower() or "auto"
    if value not in ("auto", "bwrap", "off"):
        raise SandboxError(f"FORTKNOXX_SCANNER_SANDBOX must be auto, bwrap or off, not {value!r}")
    return value


def _protected() -> list[Path]:
    """Nothing that is, or contains, one of these is ever mounted."""
    found = [Path("/"), worker_home(), _BACKEND, cache_root()]
    if state := os.environ.get("FORTKNOXX_STATE_DIR"):
        found.append(Path(state))
    return [path.resolve() for path in found]


def _exposes_secrets(path: str) -> bool:
    resolved = Path(path).resolve()
    return any(kept.is_relative_to(resolved) for kept in _protected())


def _installation(directory: Path) -> Iterable[str]:
    """A ``bin`` directory needs its libraries, which are next to it."""
    if _exposes_secrets(str(directory)):
        return
    yield str(directory)
    if directory.name == "bin":
        for name in ("lib", "lib64", "libexec"):
            yield str(directory.parent / name)


def _tool_directories(executable: str, env: Mapping[str, str]) -> Iterable[str]:
    yield from (sys.prefix, sys.base_prefix, str(_BACKEND / ".tools"), str(_BACKEND / "rules"))
    for path in (Path(executable), Path(executable).resolve()):
        yield from _installation(path.parent)
        if _exposes_secrets(str(path.parent)):
            yield str(path)  # a program lying directly in HOME: the file only
    for entry in env.get("PATH", "").split(os.pathsep):
        if os.path.isabs(entry):
            yield from _installation(Path(entry))
    for name in (*_PATH_VARIABLES, *TOOLCHAINS):
        yield from (p for p in env.get(name, "").split(os.pathsep) if os.path.isabs(p))


def _uncovered(paths: Iterable[str]) -> list[str]:
    """``paths`` without those a parent in the list already shows.

    bubblewrap refuses to mount onto a symbolic link, such as the ``lib64`` of a
    Python environment, that a mounted parent brings along. Where such a link
    leads out of every mounted directory, its target is mounted instead.
    """
    wanted = list(dict.fromkeys(paths))
    shown = set(wanted)

    def covered(path: str) -> bool:
        return any(str(parent) in shown for parent in Path(path).parents)

    kept: dict[str, None] = {}
    for path in wanted:
        if not covered(path):
            kept[path] = None
        elif os.path.islink(path):
            target = os.path.realpath(path)
            if target not in shown and not covered(target) and not _exposes_secrets(target):
                kept[target] = None
    return list(kept)


def _read_only(executable: str, env: Mapping[str, str]) -> list[str]:
    candidates = [*_SYSTEM, *(f"/etc/{name}" for name in _ETC), *_tool_directories(executable, env)]
    visible = [path for path in candidates if os.path.exists(path) and not _exposes_secrets(path)]
    return [part for path in _uncovered(visible) for part in ("--ro-bind-try", path, path)]


def _bind(flag: str, path: str) -> list[str]:
    full = os.path.abspath(path)
    if _exposes_secrets(full):
        raise SandboxError(f"A tool must not be given {full}: it holds the server's own files")
    return [flag, full, full]


def _refuse_programs(path: str, env: Mapping[str, str]) -> None:
    """What a tool can write, a later scan must not run."""
    root = Path(path).resolve()
    for entry in env.get("PATH", "").split(os.pathsep):
        if os.path.isabs(entry) and Path(entry).resolve().is_relative_to(root):
            raise SandboxError(f"A tool must not be able to write {root}: programs on PATH are in it")


def _cache(name: str, env: Mapping[str, str], home: Path) -> list[str]:
    if name == "GOPATH":  # its bin directory holds programs: only the module and build caches are shared
        return ["--setenv", name, str(home / "go")]
    path = env[name].split(os.pathsep)[0]
    if name == "NPM_CONFIG_CACHE":  # beside it, npx keeps programs it later runs
        path = os.path.join(path, "_cacache")
    # The account's own templates are only read; a worker-owned copy may be filled.
    if name == "NUCLEI_TEMPLATES_DIR" and not Path(path).resolve().is_relative_to(cache_root().resolve()):
        return _bind("--ro-bind", path)
    _refuse_programs(path, env)
    return _bind("--bind", path)


def _settings(tool: str, env: Mapping[str, str]) -> list[str]:
    """Without its settings npm falls back to the public registry and says nothing."""
    named = TOOL_SETTINGS.get(tool, ())
    paths = [value for name, value in env.items() if name.upper() in named and os.path.isfile(value)]
    return [part for path in paths for part in _bind("--ro-bind", path)]


def _declared(tool: str, mounts: Mounts, env: Mapping[str, str], home: Path) -> list[str]:
    """Mounted after the private /tmp, so that these show through it."""
    args: list[str] = []
    for name in TOOL_CACHES.get(tool, ()):
        args += _cache(name, env, home)
    args += _settings(tool, env)
    if tool in HOME_LINKS:
        linked = str((home / HOME_LINKS[tool]).resolve())
        _refuse_programs(linked, env)
        args += _bind("--bind", linked)
    for path in mounts.readable:
        args += _bind("--ro-bind", path)
    if mounts.checkout:
        args += _bind("--bind" if mounts.repo_writable else "--ro-bind", mounts.checkout)
    for path in mounts.writable:
        args += _bind("--bind", path)
    return [*args, "--bind", str(home), str(home)]


def command(
    bwrap: str,
    cmd: list[str],
    *,
    tool: str,
    env: Mapping[str, str],
    home: Path,
    mounts: Mounts,
    cwd: str | None,
    needs_network: bool,
) -> list[str]:
    """``cmd`` (its first item an absolute program path) wrapped in the sandbox."""
    args = [bwrap, "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc", "--unshare-uts"]
    args += ["--unshare-user-try", "--unshare-cgroup-try"]
    if not needs_network:
        args.append("--unshare-net")
    args += _read_only(cmd[0], env)
    args += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--setenv", "TMPDIR", "/tmp"]  # noqa: S108
    args += _declared(tool, mounts, env, home)
    args += ["--chdir", os.path.abspath(cwd or str(home))]
    return [*args, "--", *cmd]


@functools.lru_cache(maxsize=4)
def _works(bwrap: str) -> bool:
    """A start-up self-test: bubblewrap is often installed where user namespaces are not allowed."""
    probe = shutil.which("true") or "/usr/bin/true"
    args = [bwrap, "--die-with-parent", "--unshare-pid", "--unshare-user-try", "--unshare-net"]
    args += _read_only(probe, {}) + ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--", probe]  # noqa: S108
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=20, env=scanner_env())  # noqa: S603
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.debug("Sandbox self-test could not run: %s", exc)
        return False
    if result.returncode != 0:
        logger.debug("Sandbox self-test failed: %s", result.stderr[-300:])
    return result.returncode == 0


@functools.lru_cache(maxsize=1)
def _warn_unsandboxed(why: str) -> None:
    logger.warning(
        "Scanners run without a sandbox (%s). Only their environment is limited: they can read "
        "what the worker account can read.",
        why,
    )


def available() -> str | None:
    """The bubblewrap program to use, or None to run with environment limits only."""
    wanted = mode()
    if wanted == "off":
        return None
    bwrap = shutil.which("bwrap")
    why = "bubblewrap is not installed" if not bwrap else "its start-up self-test failed"
    if bwrap and _works(bwrap):
        return bwrap
    if wanted == "bwrap":
        raise SandboxError(f"FORTKNOXX_SCANNER_SANDBOX=bwrap, but {why}")
    _warn_unsandboxed(why)
    return None
