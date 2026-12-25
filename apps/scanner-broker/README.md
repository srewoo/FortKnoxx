# FortKnoxx scanner broker

The only FortKnoxx component that holds the Docker socket. The backend is
internet-facing and runs parsers on untrusted code, so it gets no socket and
no Docker CLI. When it needs a container scanner (ZAP today) it writes the
inputs into a job directory on the shared `scan_work` volume and asks the
broker to run an allowlisted profile against it.

## What the broker enforces

- **Profiles, not flags.** A request names a profile (`zap`), a job id and
  the container command. Image, user, limits, network and mounts come from
  `policy.py`. No request field reaches a Docker flag; the command goes after
  the image, and its first word must be on the profile's allowlist.
- **Digest-pinned images.** With `BROKER_REQUIRE_DIGEST=1` (the default) a
  profile whose image is not `repo@sha256:…` is refused.
- **One fixed sandbox:** `--read-only`, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges:true`, a non-root `--user`, memory, CPU
  and pid limits, tmpfs for scratch space.
- **One mount:** the job's own directory, as a `volume-subpath` of the named
  volume (Docker Engine 26+) or a host path under `BROKER_SCAN_WORK_HOST_ROOT`.
  Job ids are validated; symlinks and paths outside the root are refused.
- **Timeouts kill the container**, not just the CLI (`docker kill <name>`).
- **Auth and audit.** Bearer token checked against sha256 hashes in constant
  time. Every allow, deny and result is a JSON log line without the request
  body or token.
- **Concurrency cap** (`BROKER_MAX_CONCURRENT`, default 2); excess requests get 503.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/healthz` | liveness, no auth |
| GET | `/v1/status` | Docker reachable, profiles and whether each is pinned |
| POST | `/v1/run` | `{profile, job_id, args, timeout_s}` → `{returncode, timed_out, stdout_tail, stderr_tail, stopped}` |
| POST | `/v1/stop` | `{profile, job_id}` → `{stopped, was_running}`; kills that job's container, and a job stopped before it starts is never started |
| POST | `/v1/inspect-image` | `{image}` → image config, never pulls |

## Configuration

| Variable | Default | |
|---|---|---|
| `BROKER_TOKEN_HASHES` | required | comma-separated sha256 of caller tokens (`make broker-token`) |
| `BROKER_SCAN_WORK_ROOT` | `/scan_work` | the volume as the broker sees it |
| `BROKER_SCAN_WORK_VOLUME` | | named volume to mount subpaths of (set this **or** the next) |
| `BROKER_SCAN_WORK_HOST_ROOT` | | absolute host path of the work root |
| `BROKER_REQUIRE_DIGEST` | `1` | refuse unpinned images |
| `BROKER_ZAP_IMAGE` | pinned `zaproxy@sha256:…` | override the ZAP image |
| `BROKER_ZAP_NETWORK` | `bridge` | network ZAP runs on (needs egress to targets) |
| `BROKER_MAX_CONCURRENT` | `2` | |

## Residual risk

The broker itself can still start containers, so the socket is still
root-equivalent for **it**. What changed is the attack surface: a few hundred
lines with no route out, a single authenticated caller and no parser of
untrusted input, instead of the whole backend. To close the remaining gap,
run the scanner host's Docker rootless (or under gVisor `runsc`), so even a
broker compromise is not host root.

Bump the ZAP digest deliberately:

    docker buildx imagetools inspect ghcr.io/zaproxy/zaproxy:stable
