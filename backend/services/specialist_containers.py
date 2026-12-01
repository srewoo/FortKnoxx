"""On-demand specialist container manager (inspired by Decepticon's ops_start)."""

from __future__ import annotations

import logging
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SpecialistProfile:
    name: str
    image: str
    memory_limit: str = "2g"
    cpu_limit: str = "2"
    timeout_seconds: int = 900


SPECIALIST_PROFILES: dict[str, SpecialistProfile] = {
    "zap": SpecialistProfile(name="zap", image="ghcr.io/zaproxy/zaproxy:stable"),
    "codeql": SpecialistProfile(name="codeql", image="ghcr.io/github/codeql-action/codeql-bundle:latest", memory_limit="4g"),
    "nuclei": SpecialistProfile(name="nuclei", image="projectdiscovery/nuclei:latest", memory_limit="1g"),
    "schemathesis": SpecialistProfile(name="schemathesis", image="schemathesis/schemathesis:stable", memory_limit="1g"),
}


class SpecialistContainerManager:
    """Builds hardened Docker invocations and spawns specialist scanners only on demand."""

    def __init__(self, *, runner=None) -> None:
        self._runner = runner or subprocess.run

    def is_docker_available(self) -> bool:
        return shutil.which("docker") is not None

    def build_run_command(
        self,
        profile_name: str,
        *,
        extra_args: list[str] | None = None,
        volume_mounts: list[tuple[str, str, bool]] | None = None,
    ) -> list[str]:
        profile = SPECIALIST_PROFILES.get(profile_name)
        if profile is None:
            raise ValueError(f"Unknown specialist profile: {profile_name!r}")

        cmd = [
            "docker",
            "run",
            "--rm",
            "--read-only",
            "--security-opt=no-new-privileges:true",
            "--cap-drop=ALL",
            f"--memory={profile.memory_limit}",
            f"--cpus={profile.cpu_limit}",
        ]
        for host_path, container_path, read_only in volume_mounts or []:
            mode = ":ro" if read_only else ""
            cmd.extend(["-v", f"{host_path}:{container_path}{mode}"])
        cmd.append(profile.image)
        if extra_args:
            cmd.extend(extra_args)
        return cmd

    def spawn(
        self,
        profile_name: str,
        *,
        extra_args: list[str] | None = None,
        volume_mounts: list[tuple[str, str, bool]] | None = None,
    ) -> dict[str, Any]:
        profile = SPECIALIST_PROFILES.get(profile_name)
        if profile is None:
            raise ValueError(f"Unknown specialist profile: {profile_name!r}")

        cmd = self.build_run_command(
            profile_name,
            extra_args=extra_args,
            volume_mounts=volume_mounts,
        )
        proc = self._runner(
            cmd,
            capture_output=True,
            text=True,
            timeout=profile.timeout_seconds,
        )
        return {
            "profile": profile_name,
            "image": profile.image,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        }
