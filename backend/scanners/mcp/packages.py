"""Parse package references out of MCP server launch commands (npx / uvx / docker)."""

from __future__ import annotations

import re

_NPX = {"npx", "bunx", "pnpx"}
_DOCKER_VALUE_OPTS = {
    "-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "-w", "--workdir", "--network",
    "--mount", "-u", "--user", "--entrypoint", "--env-file", "--platform", "-l", "--label",
}


def _first_positional(args: list[str], skip_values: set[str] = frozenset()) -> str:
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in skip_values:
            skip = True
            continue
        if not a.startswith("-"):
            return a
    return ""


def _split_version(spec: str) -> tuple[str, str]:
    """``@scope/pkg@1.2`` -> (``@scope/pkg``, ``1.2``); ``pkg==1.0`` -> (``pkg``, ``1.0``)."""
    if "==" in spec:
        name, _, ver = spec.partition("==")
        return name, ver
    at = spec.rfind("@")
    if at > 0:
        return spec[:at], spec[at + 1:]
    return spec, ""


def _docker_image(args: list[str]) -> str:
    if "run" not in args:
        return ""
    return _first_positional(args[args.index("run") + 1:], _DOCKER_VALUE_OPTS)


def package_of(command: str, args: list[str]) -> str:
    cmd = command.lower().rsplit("/", 1)[-1]
    if cmd in _NPX:
        return _split_version(_first_positional(args))[0]
    if cmd in {"uvx", "pipx"} or (cmd == "uv" and "tool" in args):
        spec = _first_positional([a for a in args if a not in {"run", "tool"}])
        return _split_version(spec)[0].split("[")[0]
    return ""


def unpinned_reason(command: str, args: list[str]) -> tuple[str, str] | None:
    """Return ``(severity, why)`` when the launch command resolves its package at run time."""
    cmd = command.lower().rsplit("/", 1)[-1]
    if cmd in _NPX:
        name, ver = _split_version(_first_positional(args))
        if not name:
            return None
        auto = " (auto-install via -y)" if any(a in {"-y", "--yes"} for a in args) else ""
        if ver in {"latest", "next"}:
            return "medium", f"{name}@{ver} floats to the newest release{auto}"
        if not ver:
            return "medium", f"{name} has no version pin{auto}"
        return None
    if cmd in {"uvx", "pipx"} or (cmd == "uv" and "tool" in args):
        spec = _first_positional([a for a in args if a not in {"run", "tool"}])
        if spec and not re.search(r"==|@[\w.]+$", spec):
            return "medium", f"{spec} has no version pin"
        return None
    if cmd == "docker":
        image = _docker_image(args)
        if not image or "@sha256:" in image:
            return None
        tag = image.rpartition(":")[2] if ":" in image.rpartition("/")[2] else ""
        if tag in {"", "latest"}:
            return "medium", f"image {image} is not pinned (no tag or :latest)"
        return "low", f"image {image} pinned by tag, not by digest"
    return None
