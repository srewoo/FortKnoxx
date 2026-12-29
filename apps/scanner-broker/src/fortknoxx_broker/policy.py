"""What the broker will run, and the only shape of `docker run` it will build.

The backend never chooses Docker flags. It names a profile and a job
directory; everything else (image digest, capabilities, mounts, limits,
network) comes from here. Adding a profile is a code change with a test,
not a request parameter.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from pathlib import Path

JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{7,63}$")
# A registry digest, or the ID of an image built on this host (which has no registry digest).
DIGEST_RE = re.compile(r"(@|^)sha256:[0-9a-f]{64}$")
MAX_ARGS = 32
MAX_ARG_LEN = 512


class PolicyError(ValueError):
    """The request asked for something the policy does not allow."""


# A scanner container reaches the target over the Docker network it is attached
# to. ``host`` shares the host's stack (the host's loopback and every LAN route
# included) and is never allowed. ``bridge`` is Docker's shared default network:
# it routes anywhere, so a scanner that follows a redirect or a spec pointing off
# the target leaves the engagement unnoticed. A deployment is expected to attach
# scanners to a user-defined network whose only route out reaches the targets.
UNCONFINED_NETWORKS = frozenset({"bridge", "host", "default", ""})


@dataclass(frozen=True)
class Profile:
    name: str
    image: str
    workdir_mount: str  # container path the job directory is mounted at
    user: str = "1000:1000"
    memory: str = "2g"
    cpus: str = "2"
    pids_limit: int = 512
    max_timeout_s: int = 3600
    network: str = "bridge"
    tmpfs: tuple[str, ...] = ("/tmp:rw,size=512m",)  # noqa: S108 - container tmpfs, not host /tmp
    allowed_commands: tuple[str, ...] = field(default_factory=tuple)
    seccomp: str | None = None  # a profile file; None keeps Docker's default
    shm_size: str | None = None
    init: bool = False
    own_slots: int | None = None  # a queue of its own, apart from the scanners'

    @property
    def pinned(self) -> bool:
        return bool(DIGEST_RE.search(self.image))


# Digest resolved from ghcr.io/zaproxy/zaproxy:stable on 2026-12-21. Bump
# deliberately: `docker buildx imagetools inspect ghcr.io/zaproxy/zaproxy:stable`.
ZAP_DIGEST = "sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"


def _browser_profiles(env: dict[str, str]) -> dict[str, Profile]:
    """Chromium for test-user logins and crawls (ADR-025). No image or no seccomp file means no browser."""
    image = (env.get("BROKER_BROWSER_IMAGE") or "").strip()
    seccomp = env.get("BROKER_BROWSER_SECCOMP") or "/app/seccomp/chromium.json"
    if not image or not Path(seccomp).is_file():
        return {}
    login = Profile(
        name="browser",
        image=image,
        workdir_mount="/job",
        memory=env.get("BROKER_BROWSER_MEMORY", "2g"),
        network=env.get("BROKER_BROWSER_NETWORK", "bridge"),
        max_timeout_s=330,
        allowed_commands=("/job",),
        seccomp=seccomp,
        shm_size="1g",
        init=True,
        own_slots=1,
    )
    # A crawl runs far longer than a login, and must not make logins wait behind it.
    return {"browser": login, "browser-scan": replace(login, name="browser-scan", max_timeout_s=1830)}


def default_profiles(env: dict[str, str]) -> dict[str, Profile]:
    zap_image = env.get("BROKER_ZAP_IMAGE") or f"ghcr.io/zaproxy/zaproxy@{ZAP_DIGEST}"
    return _browser_profiles(env) | {
        "zap": Profile(
            name="zap",
            image=zap_image,
            workdir_mount="/zap/wrk",
            memory=env.get("BROKER_ZAP_MEMORY", "4g"),
            network=env.get("BROKER_ZAP_NETWORK", "bridge"),
            # ZAP keeps its home (add-ons, config) under /home/zap.
            tmpfs=("/tmp:rw,size=512m", "/home/zap:rw,size=1g,uid=1000,gid=1000"),  # noqa: S108
            allowed_commands=("zap.sh", "zap-baseline.py", "zap-full-scan.py", "zap-api-scan.py"),
        ),
    }


def validate_job_id(job_id: str) -> str:
    if not isinstance(job_id, str) or not JOB_ID_RE.match(job_id):
        raise PolicyError("job_id must be 8-64 characters of [A-Za-z0-9_-]")
    return job_id


def validate_args(profile: Profile, args: list[str]) -> list[str]:
    if not isinstance(args, list) or not args:
        raise PolicyError("args must be a non-empty list")
    if len(args) > MAX_ARGS:
        raise PolicyError(f"at most {MAX_ARGS} args")
    for arg in args:
        if not isinstance(arg, str) or len(arg) > MAX_ARG_LEN or "\x00" in arg:
            raise PolicyError("each arg must be a string under 512 characters")
    if profile.allowed_commands and args[0] not in profile.allowed_commands:
        raise PolicyError(f"command {args[0]!r} is not allowed for profile {profile.name!r}")
    return args


def resolve_job_dir(scan_work_root: Path, job_id: str) -> Path:
    """The job directory, guaranteed to be a real directory directly under the root."""
    root = scan_work_root.resolve()
    candidate = root / validate_job_id(job_id)
    if candidate.is_symlink() or not candidate.is_dir():
        raise PolicyError("job directory does not exist")
    if candidate.resolve().parent != root:
        raise PolicyError("job directory escapes the scan work root")
    return candidate


def container_name(profile: Profile, job_id: str) -> str:
    return f"fkx-{profile.name}-{job_id}"


def job_mount(profile: Profile, job_id: str, *, volume: str | None, host_root: str | None) -> list[str]:
    """Mount exactly one job directory: a named-volume subpath, or a host path."""
    validate_job_id(job_id)
    if volume:
        return ["--mount", f"type=volume,src={volume},dst={profile.workdir_mount},volume-subpath={job_id}"]
    if host_root:
        return ["-v", f"{host_root}/{job_id}:{profile.workdir_mount}:rw"]
    raise PolicyError("no scan work volume or host root configured")


def build_run_argv(
    profile: Profile,
    *,
    job_id: str,
    mount: list[str],
    args: list[str],
    require_digest: bool,
    require_confined_network: bool = True,
) -> list[str]:
    """Every container gets the same sandbox. There is no way to ask for less."""
    if require_digest and not profile.pinned:
        raise PolicyError(f"profile {profile.name!r} image is not pinned to a digest")
    network = (profile.network or "").strip().lower()
    if network == "host":
        raise PolicyError("--network=host is never allowed for a scanner container")
    if require_confined_network and network in UNCONFINED_NETWORKS:
        raise PolicyError(
            f"profile {profile.name!r} would run on the unconfined network {profile.network!r}: "
            "attach scanners to a user-defined network that only reaches the targets "
            "(BROKER_ZAP_NETWORK), or set BROKER_REQUIRE_CONFINED_NETWORK=0 to accept the risk"
        )
    argv = [
        "docker", "run", "--rm",
        "--name", container_name(profile, job_id),
        "--label", "fortknoxx.broker=1",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--user={profile.user}",
        f"--memory={profile.memory}",
        f"--cpus={profile.cpus}",
        f"--pids-limit={profile.pids_limit}",
        f"--network={profile.network}",
    ]
    if profile.seccomp:
        argv.append(f"--security-opt=seccomp={profile.seccomp}")
    if profile.shm_size:
        argv.append(f"--shm-size={profile.shm_size}")
    if profile.init:
        argv.append("--init")
    for spec in profile.tmpfs:
        argv += ["--tmpfs", spec]
    argv += mount
    argv.append(profile.image)
    argv += validate_args(profile, args)
    return argv
