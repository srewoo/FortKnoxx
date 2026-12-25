"""Refuse to start a tool that sends traffic unless every target is this machine.

Switched on by ``FORTKNOXX_LIVE_GUARD=<who is asking>``, which the test suite
sets: a test that stubbed the network but not the process launch once ran
Nuclei against a public host. Nothing sets it in production.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit

SWITCH = "FORTKNOXX_LIVE_GUARD"

_TOOLS = frozenset({
    "nuclei", "zap", "zap.sh", "zap.bat", "zap-baseline.py", "zap-full-scan.py", "zap-api-scan.py",
    "zap-x.sh", "schemathesis", "st", "garak", "promptfoo", "kube-hunter", "prowler", "nikto",
    "sqlmap", "nmap", "masscan", "ffuf", "dalfox", "gobuster", "feroxbuster", "wfuzz", "katana",
    "subfinder",
})  # fmt: skip
_HARMLESS = frozenset({"--version", "-version", "version", "--help", "-h", "-help"})
_TARGET_FLAGS = frozenset(
    {"-target", "-u", "-url", "--url", "-t", "--target", "-host", "--remote", "-l", "-list"}
)
_DIRECTORY_FLAGS = frozenset({"-target", "--target", "-u"})  # not -t: that names Nuclei's templates
_PROXY_FLAGS = frozenset({"-proxy", "--proxy", "-p", "--request-proxy"})
_FILE_FLAGS = frozenset({"-l", "-list", "-autorun", "-openapiurl"})
_URL = re.compile(r"""(?:https?|wss?)://[^\s"'<>,\\]+""", re.IGNORECASE)
_SHELLS = frozenset({"sh", "bash", "zsh", "dash"})
_CONTAINERS = frozenset({"docker", "docker-compose", "podman", "podman-compose", "kubectl"})
_PACKAGE_RUNNERS = frozenset({"npx", "bunx"})  # their -c takes a shell script
_ASSIGNMENT = re.compile(r"^[A-Za-z_]\w*=")
# Programs that start the program named later on their own command line.
_STARTERS = frozenset({
    "env", "exec", "timeout", "nice", "nohup", "stdbuf", "sudo", "setsid", "time", "xargs",
    "npx", "bunx", "uvx", "pipx",
})  # fmt: skip


class LiveTargetRefused(RuntimeError):
    """A test was about to send traffic to a machine that is not this one."""


def _name(word: str) -> str:
    """``registry/owner/nuclei:latest``, ``promptfoo@1.2`` and ``/usr/bin/nuclei`` by their tool name."""
    return os.path.basename(word).split("@")[0].split(":")[0]


def _is_tool(name: str) -> bool:
    return name in _TOOLS or name.startswith("zap-")


def _in_script(script: str) -> tuple[str, list[str]] | None:
    """The first live-testing tool among the commands of a ``sh -c`` script."""
    words = shlex.shlex(script.replace("\n", ";"), posix=True, punctuation_chars=True)
    words.whitespace_split = True
    segment: list[str] = []
    for word in [*words, ";"]:
        if set(word) <= set("();<>|&"):
            if found := _invocation(segment):
                return found
            segment = []
        else:
            segment.append(word)
    return None


def _in_container(args: list[str]) -> tuple[str, list[str]] | None:
    if not {"run", "exec", "create"}.intersection(args):
        return None
    for index, arg in enumerate(args):
        name = _name(arg.split("=", 1)[-1] if arg.startswith("-") else arg)  # --image=...
        if name in _TOOLS or "zap" in name.lower():
            return ("zap" if "zap" in name.lower() else name), args[index + 1 :]
    return None


def _invocation(args: list[str]) -> tuple[str, list[str]] | None:
    """The live-testing tool these arguments start and its own arguments, through any wrapper."""
    while args and _ASSIGNMENT.match(args[0]):  # a shell's NAME=value before the program
        args = args[1:]
    if not args:
        return None
    first, rest = os.path.basename(args[0]), args[1:]
    if first == "bwrap" and "--" in rest:
        return _invocation(rest[rest.index("--") + 1 :])
    if first in _CONTAINERS:
        return _in_container(rest)
    if first in _SHELLS | _PACKAGE_RUNNERS:
        for flag, script in zip(rest, rest[1:], strict=False):
            if flag == "--call" or (
                flag.startswith("-") and not flag.startswith("--") and flag.endswith("c")
            ):
                return _in_script(script)
    if first in _SHELLS | _STARTERS or first.startswith("python") or first == "java":
        for index, arg in enumerate(rest):
            if os.path.basename(arg) in _SHELLS:
                return _invocation(rest[index:])
            name = _name(arg)
            if index and rest[index - 1] == "-m":
                name = name.split(".")[0]  # python -m schemathesis.cli
            if _is_tool(name):
                return name, rest[index + 1 :]
        return None
    return (first, rest) if first in _TOOLS else None


def _is_local(target: str) -> bool:
    host = urlsplit(target if "://" in target else f"//{target}").hostname or ""
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _words(args: Sequence[str]) -> list[str]:
    """``--flag=value`` as two words, and without proxies that are on this machine.

    A local proxy says nothing about where the traffic ends up, so it must not
    count as the target; a remote one stays, and is refused.
    """
    words: list[str] = []
    for arg in args:
        words += arg.split("=", 1) if arg.startswith("-") and "=" in arg else [arg]
    for index in range(len(words) - 1, 0, -1):
        if words[index - 1] in _PROXY_FLAGS:
            proxy = words.pop(index)
            words.pop(index - 1)
            if not _is_local(proxy):
                words.append(proxy if "://" in proxy else f"http://{proxy}")
    return words


def _targets(args: Sequence[str]) -> list[str]:
    words = _words(args)
    found = [url for word in words for url in _URL.findall(word)]
    for flag, value in zip(words, words[1:], strict=False):
        if flag in _FILE_FLAGS and Path(value).is_file():
            text = Path(value).read_text(encoding="utf-8", errors="replace")
            if flag in ("-l", "-list"):  # a target on every line, with or without a scheme
                found += [line.strip() for line in text.splitlines() if line.strip()]
            else:
                found += _URL.findall(text)
        elif flag in _TARGET_FLAGS and "://" not in value:
            if not Path(value).exists():
                found.append(value)
            elif flag in _DIRECTORY_FLAGS and Path(value).is_dir():
                found.append("localhost")  # a scan of local files
    return found


def check(command: Sequence[str] | str) -> None:
    """Raise ``LiveTargetRefused`` when the guard is on and ``command`` could leave this machine.

    A tool whose target is not on its command line (a cloud account, a model
    API) is refused too: nothing shows that it stays here.
    """
    who = os.environ.get(SWITCH)
    if not who:
        return
    args = shlex.split(command) if isinstance(command, str) else [os.fsdecode(a) for a in command]
    if not (started := _invocation(args)):
        return
    tool, own = started
    asked = [arg for arg in own if arg != "-cmd"]  # ZAP's "no window" switch
    if len(asked) == 1 and asked[0] in _HARMLESS:
        return
    targets = _targets(own)
    if targets and all(_is_local(target) for target in targets):
        return
    raise LiveTargetRefused(
        f"{who} tried to start {tool} against {', '.join(targets) or 'a target not on its command line'}. "
        "Only loopback targets may be tested; mark the test @pytest.mark.live_target if it must."
    )
