"""Starting and stopping the ZAP container: through the broker, or a developer's own Docker."""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from services.scanner_broker import BrokerError, ScannerBrokerClient
from utils import scanner_proc

logger = logging.getLogger(__name__)

_EXIT_GRACE_S = 30


@dataclass(frozen=True)
class ZapExit:
    """How the ZAP process ended."""

    returncode: int | None = None
    timed_out: bool = False
    output: str = ""
    stopped: bool = False
    stop_failed: bool = False


async def _stop(kill: Callable[[], Awaitable[bool]], work: asyncio.Task) -> bool:
    stopped = await kill()
    if stopped:
        await asyncio.wait({work}, timeout=_EXIT_GRACE_S)
    else:
        logger.error("the ZAP container could not be stopped; it runs until its time limit")
    work.cancel()
    return stopped


async def _until_stopped(
    work: asyncio.Task, stop: asyncio.Event, kill: Callable[[], Awaitable[bool]]
) -> bool | None:
    """Wait for ``work``. On a stop request or a cancelled task, kill the container, not just the waiting.

    ``None`` when the work ended by itself, else whether the container was stopped.
    """
    waiter = asyncio.create_task(stop.wait())
    try:
        await asyncio.wait({work, waiter}, return_when=asyncio.FIRST_COMPLETED)
    except asyncio.CancelledError:
        await _stop_to_the_end(kill, work)
        raise
    finally:
        waiter.cancel()
    return None if work.done() else await _stop_to_the_end(kill, work)


async def _stop_to_the_end(kill: Callable[[], Awaitable[bool]], work: asyncio.Task) -> bool:
    """A cancel arriving while the stop request is in flight must not abort it: the container would live on."""
    stopping = asyncio.ensure_future(_stop(kill, work))
    try:
        return await asyncio.shield(stopping)
    except asyncio.CancelledError:
        await stopping
        raise


async def run_in_broker(
    broker: ScannerBrokerClient, workdir: Path, args: list[str], timeout_s: int, stop: asyncio.Event
) -> ZapExit:
    async def kill() -> bool:
        try:
            await broker.stop("zap", workdir)
        except BrokerError as exc:
            logger.error("stopping ZAP: %s", exc)
            return False
        return True

    work = asyncio.create_task(broker.run("zap", workdir, args, timeout_s=timeout_s))
    if (stopped := await _until_stopped(work, stop, kill)) is not None:
        return ZapExit(stopped=True, stop_failed=not stopped)
    result = work.result()
    if result.returncode not in (0, 1, 2) and not result.timed_out:
        logger.error("ZAP exited %s: %s", result.returncode, result.stderr_tail[-2000:])
    output = f"{result.stdout_tail}\n{result.stderr_tail}"
    return ZapExit(result.returncode, result.timed_out, output, stopped=result.stopped)


async def run_locally(argv: list[str], name: str, timeout_s: int, stop: asyncio.Event) -> ZapExit:
    """Developer mode: a local Docker CLI. Raises ``OSError`` when it cannot be started."""
    proc = await _docker(*argv)

    async def kill() -> bool:
        if proc.returncode is None:
            proc.kill()
        return await _docker_kill(name)  # killing the CLI leaves the --rm container running

    work = asyncio.create_task(asyncio.wait_for(proc.communicate(), timeout=timeout_s))
    if (stopped := await _until_stopped(work, stop, kill)) is not None:
        return ZapExit(stopped=True, stop_failed=not stopped)
    try:
        stdout, stderr = work.result()
    except TimeoutError:
        await kill()
        return ZapExit(timed_out=True)
    except scanner_proc.ScanProcessesStopped:  # the scan ended and took the CLI with it, not the container
        return ZapExit(stopped=True, stop_failed=not await _docker_kill(name))
    output = f"{(stdout or b'').decode(errors='replace')}\n{(stderr or b'').decode(errors='replace')}"
    logger.info("ZAP exited %s, output (tail): %s", proc.returncode, output[-3000:])
    return ZapExit(proc.returncode, output=output)


async def _docker(*argv: str) -> scanner_proc.ScannerProcess:
    """The Docker CLI through the launcher: no server secrets, and a process group that ends with the scan.

    Not in the sandbox: the CLI only talks to the Docker service, and the container is ZAP's sandbox.
    """
    return await scanner_proc.create_subprocess_exec(*argv, needs_network=True, host_service=True)


async def _docker_kill(name: str) -> bool:
    try:
        with scanner_proc.outside_scan():  # a stopped scan starts no tools, but this one ends its container
            proc = await _docker("docker", "kill", name)
        await proc.communicate()
    except OSError as exc:
        logger.warning("docker kill %s failed: %s", name, exc)
        return False
    return proc.returncode == 0


def local_sandbox_argv(name: str, workdir: Path, image: str) -> list[str]:
    """Mirror of apps/scanner-broker's sandbox for runs on a developer's Docker."""
    return [
        "docker",
        "run",
        "--rm",
        "--name",
        name,
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user=1000:1000",
        "--pids-limit=512",
        "--memory=4g",
        "--tmpfs",
        "/tmp:rw,size=512m",  # noqa: S108 - container tmpfs
        "--tmpfs",
        "/home/zap:rw,size=1g,uid=1000,gid=1000",
        "-v",
        f"{workdir}:/zap/wrk:rw",
        image,
    ]


def work_root() -> str:
    """Directory the Docker VM can bind-mount.

    Docker Desktop and Colima share the user's home directory but not
    macOS's ``/var/folders`` temp dir, so a default ``TemporaryDirectory``
    mounted as an empty folder and ZAP never found its plan.
    """
    root = Path(os.environ.get("FORTKNOXX_ZAP_WORKDIR") or Path.home() / ".fortknoxx" / "zap-work")
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    return str(root)


async def docker_available() -> bool:
    try:
        proc = await _docker("docker", "info")
        await proc.communicate()
        return proc.returncode == 0
    except OSError as exc:
        logger.info("Docker CLI unavailable: %s", exc)
        return False


async def ensure_image(image: str) -> None:
    try:
        proc = await _docker("docker", "image", "inspect", image)
        await proc.communicate()
        if proc.returncode == 0:
            return
        logger.info("Pulling ZAP image %s", image)
        pull = await _docker("docker", "pull", image)
        await pull.communicate()
    except OSError as exc:
        logger.warning("Failed to ensure ZAP image: %s", exc)


async def looks_like_spa(target_url: str) -> bool:
    """Heuristic SPA detector — fetch the root and check for a single
    ``<script>`` bundle reference + minimal text content. Cheap enough
    to run on every scan; falls back to False when the page cannot be fetched."""
    try:
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=True) as c:
            resp = await c.get(target_url)
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        logger.info("SPA check could not fetch the target: %s", type(exc).__name__)
        return False
    body = resp.text or ""
    return resp.status_code == 200 and len(body) <= 200_000 and _is_spa_page(body)


def _is_spa_page(body: Any) -> bool:
    has_root_div = (
        'id="root"' in body
        or 'id="app"' in body
        or 'id="__next"' in body
        or "<app-root" in body
        or "ng-version" in body
    )
    bundle_ref = ".js" in body and (
        "/static/" in body or "/_next/" in body or "/assets/" in body or "main." in body or "runtime." in body
    )
    return has_root_div and bundle_ref
