"""The one way to start an external tool that reads scanned code (ADR-019).

``run`` stands in for ``subprocess.run`` and ``create_subprocess_exec`` for
asyncio's. Both give the tool an allow-listed environment and a private HOME,
a process group of its own that ends with its timeout or its scan, and the
bubblewrap sandbox where the machine has one.

Every caller says whether its tool needs the network, and names what the tool
must see: ``checkout`` (read-only unless ``repo_writable``), ``writable`` for
report files and ``readable`` for other inputs.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from utils import live_guard, scanner_sandbox
from utils.scanner_env import cloud_env, scanner_env
from utils.scanner_home import private_env, private_home
from utils.scanner_lifecycle import (
    GRACE_S,
    ProcessScope,
    ScanProcessesStopped,
    begin_terminate,
    current_scope,
    outside_scan,
    process_scope,
    terminate_groups,
    terminate_groups_async,
)
from utils.scanner_sandbox import ENV_ONLY, SANDBOX, Mounts, SandboxError

__all__ = [
    "ENV_ONLY",
    "SANDBOX",
    "SandboxError",
    "ScanProcessesStopped",
    "ScannerProcess",
    "ScannerResult",
    "create_subprocess_exec",
    "outside_scan",
    "process_scope",
    "run",
]

_ALIASES = {"pysemgrep": "semgrep", "st": "schemathesis"}


class ScannerResult(subprocess.CompletedProcess):
    """A ``CompletedProcess`` that also says how the tool was isolated."""

    def __init__(self, args: list[str], returncode: int, stdout: Any, stderr: Any, isolation: str) -> None:
        super().__init__(args, returncode, stdout, stderr)
        self.isolation = isolation


@dataclass(frozen=True)
class _Launch:
    args: list[str]
    env: dict[str, str]
    cwd: str | None
    isolation: str
    scope: ProcessScope


def _own_folder(home: Path, mounts: Mounts) -> str:
    """Where a tool starts unless its wrapper says otherwise.

    Never the scanned repository or the worker's own folder: several tools read
    configuration from wherever they are started.
    """
    named = (mounts.checkout, *mounts.writable, *mounts.readable)
    if relative := [path for path in named if path and not os.path.isabs(path)]:
        raise ValueError(f"A tool's paths must be absolute, not {relative[0]!r}")
    return str(home)


def _prepare(
    cmd: Sequence[str],
    *,
    needs_network: bool,
    mounts: Mounts,
    cwd: str | None,
    extra_env: Mapping[str, str] | None,
    cloud: bool,
    host_service: bool = False,
) -> _Launch:
    scope = current_scope()
    if scope.stopped:
        raise ScanProcessesStopped("The scan was stopped; no more tools are started")
    extra = dict(extra_env or {})
    args = [str(part) for part in cmd]
    live_guard.check(args)
    if cloud:  # reads a cloud account or cluster, never scanned code: needs the account's own logins
        return _Launch(args, cloud_env(**extra), cwd, ENV_ONLY, scope)
    if host_service:  # the client of a service on this machine (Docker): it finds it through the real HOME
        return _Launch(args, scanner_env(**extra), cwd, ENV_ONLY, scope)
    base = scanner_env(**extra)
    executable = shutil.which(args[0], path=base.get("PATH"))
    if executable is None:  # as subprocess would say, also when a sandbox stands in between
        raise FileNotFoundError(2, "No such file or directory", args[0])
    name = os.path.basename(args[0])
    tool = _ALIASES.get(name, name)
    home = private_home(scope.home_root(), tool)
    env = {**private_env(base, home, tool, executable), **extra}
    cwd = cwd or _own_folder(home, mounts)
    args[0] = os.path.abspath(executable)  # a relative program path would not be found from there
    bwrap = scanner_sandbox.available()
    if bwrap is None:
        return _Launch(args, env, cwd, ENV_ONLY, scope)
    wrapped = scanner_sandbox.command(
        bwrap,
        args,
        tool=tool,
        env=env,
        home=home,
        mounts=mounts,
        cwd=cwd,
        needs_network=needs_network,
    )
    return _Launch(wrapped, env, cwd, SANDBOX, scope)


def _checked(launch: _Launch, returncode: int, stderr: str | bytes | None) -> None:
    """A tool that was stopped, or never started, must not be read as a result."""
    if launch.scope.stopped:
        raise ScanProcessesStopped("The scan was stopped while a tool was running")
    text = stderr.decode("utf-8", "replace") if isinstance(stderr, bytes) else stderr or ""
    if launch.isolation == SANDBOX and returncode != 0 and text.startswith("bwrap:"):
        raise SandboxError(f"The sandbox could not start the tool: {text.strip()[-300:]}")


def _drain(process: subprocess.Popen) -> tuple[Any, Any]:
    try:
        return process.communicate(timeout=GRACE_S)
    except subprocess.TimeoutExpired:  # something left the group and holds the pipe
        for pipe in (process.stdout, process.stderr):
            if pipe:
                pipe.close()
        return None, None


def _communicate(process: subprocess.Popen, timeout: float | None) -> tuple[Any, Any]:
    try:
        return process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        terminate_groups({process.pid: process.poll})
        stdout, stderr = _drain(process)
        raise subprocess.TimeoutExpired(process.args, timeout or 0, stdout, stderr) from None


def run(
    cmd: Sequence[str],
    *,
    needs_network: bool,
    checkout: str | None = None,
    repo_writable: bool = False,
    writable: Sequence[str] = (),
    readable: Sequence[str] = (),
    cwd: str | None = None,
    extra_env: Mapping[str, str] | None = None,
    cloud: bool = False,
    timeout: float | None = None,
    capture_output: bool = False,
    text: bool = False,
    check: bool = False,
    stdout: int | None = None,
    stderr: int | None = None,
) -> ScannerResult:
    """``subprocess.run`` for an external tool."""
    mounts = Mounts(checkout, repo_writable, tuple(writable), tuple(readable))
    launch = _prepare(
        cmd, needs_network=needs_network, mounts=mounts, cwd=cwd, extra_env=extra_env, cloud=cloud
    )
    pipe = subprocess.PIPE if capture_output else None
    with subprocess.Popen(  # noqa: S603
        launch.args,
        env=launch.env,
        cwd=launch.cwd,
        text=text,
        stdin=subprocess.DEVNULL,
        stdout=pipe or stdout,
        stderr=pipe or stderr,
        start_new_session=True,
    ) as process:
        try:
            launch.scope.add(process.pid, process.poll)
            launch.scope.record(launch.isolation)
            out, err = _communicate(process, timeout)
        finally:
            terminate_groups({process.pid: process.poll})  # also what the tool left behind
            launch.scope.remove(process.pid)
    _checked(launch, process.returncode, err)
    if check and process.returncode:
        raise subprocess.CalledProcessError(process.returncode, list(cmd), out, err)
    return ScannerResult(list(cmd), process.returncode, out, err, launch.isolation)


class ScannerProcess:
    """The parts of ``asyncio.subprocess.Process`` the wrappers use; ``kill`` takes the whole group."""

    def __init__(self, process: asyncio.subprocess.Process, launch: _Launch) -> None:
        self._process, self._launch = process, launch
        self.isolation = launch.isolation

    @property
    def pid(self) -> int:
        return self._process.pid

    @property
    def returncode(self) -> int | None:
        return self._process.returncode

    async def _end(self) -> None:
        await self._launch.scope.aremove(self.pid)

    async def communicate(self) -> tuple[bytes, bytes]:
        try:
            out, err = await self._process.communicate()
        finally:  # also when the caller's timeout or the scan's cancel interrupts the wait
            await self._end()
        _checked(self._launch, self._process.returncode or 0, err)
        return out, err

    async def wait(self) -> int:
        try:
            return await self._process.wait()
        finally:
            await self._end()

    def kill(self) -> None:
        """Does not wait; the group stays with its scope, which does."""
        begin_terminate({self.pid: lambda: None})


async def create_subprocess_exec(
    *cmd: str,
    needs_network: bool,
    checkout: str | None = None,
    repo_writable: bool = False,
    writable: Sequence[str] = (),
    readable: Sequence[str] = (),
    cwd: str | None = None,
    extra_env: Mapping[str, str] | None = None,
    cloud: bool = False,
    host_service: bool = False,
    stdout: int | None = asyncio.subprocess.PIPE,
    stderr: int | None = asyncio.subprocess.PIPE,
) -> ScannerProcess:
    mounts = Mounts(checkout, repo_writable, tuple(writable), tuple(readable))
    launch = _prepare(
        cmd, needs_network=needs_network, mounts=mounts, cwd=cwd, extra_env=extra_env, cloud=cloud,
        host_service=host_service,
    )  # fmt: skip
    process = await asyncio.create_subprocess_exec(
        *launch.args,
        env=launch.env,
        cwd=launch.cwd,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=stdout,
        stderr=stderr,
        start_new_session=True,
    )
    try:
        launch.scope.add(process.pid, lambda: None)
    except ScanProcessesStopped:
        await terminate_groups_async({process.pid: lambda: None})
        raise
    launch.scope.record(launch.isolation)
    return ScannerProcess(process, launch)
