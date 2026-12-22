"""Runs the argv the policy built. Kills the container, not just the CLI, on timeout."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass

logger = logging.getLogger("fortknoxx_broker.runner")

TAIL_BYTES = 4000


@dataclass(frozen=True)
class RunResult:
    returncode: int | None
    timed_out: bool
    stdout_tail: str
    stderr_tail: str
    duration_s: float


def _tail(data: bytes | None) -> str:
    return (data or b"")[-TAIL_BYTES:].decode(errors="replace")


class DockerRunner:
    def __init__(self, docker_bin: str = "docker") -> None:
        self.docker_bin = docker_bin

    async def _exec(self, *argv: str, timeout: float) -> tuple[int | None, bytes, bytes]:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            raise
        return proc.returncode, out, err

    async def run(self, argv: list[str], *, name: str, timeout_s: int) -> RunResult:
        loop = asyncio.get_running_loop()
        started = loop.time()
        argv = [self.docker_bin, *argv[1:]] if argv and argv[0] == "docker" else argv
        try:
            code, out, err = await self._exec(*argv, timeout=timeout_s)
            return RunResult(code, False, _tail(out), _tail(err), loop.time() - started)
        except TimeoutError:
            # Killing the docker CLI leaves a --rm container running; stop it by name.
            await self.kill(name)
            return RunResult(None, True, "", "", loop.time() - started)

    async def kill(self, name: str) -> None:
        try:
            await self._exec(self.docker_bin, "kill", name, timeout=30)
        except Exception as exc:  # the container may already be gone
            logger.warning("docker kill %s failed: %s", name, exc)

    async def available(self) -> bool:
        try:
            code, _, _ = await self._exec(self.docker_bin, "version", "--format", "{{.Server.Version}}", timeout=10)
            return code == 0
        except Exception:
            return False

    async def inspect_image(self, image: str) -> dict | None:
        """Image config only. Read-only, never pulls."""
        try:
            code, out, _ = await self._exec(self.docker_bin, "image", "inspect", "--", image, timeout=30)
        except Exception:
            return None
        if code != 0:
            return None
        try:
            data = json.loads(out.decode())[0]
        except (ValueError, IndexError):
            return None
        return {"Id": data.get("Id"), "RepoDigests": data.get("RepoDigests"), "Config": data.get("Config") or {}}
