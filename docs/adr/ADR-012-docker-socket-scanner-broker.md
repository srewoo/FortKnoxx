# ADR-012: Move the Docker socket out of the backend into a scanner broker

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** @sharaj
- **Tags:** security, deployment, containers

## Context

`docker-compose.yml` mounted `/var/run/docker.sock` into `backend`, the
internet-facing FastAPI process that also parses untrusted repositories.
Access to the socket is root on the host: any RCE in the backend or in a
parser it runs becomes `docker run --privileged -v /:/host`. A second mount
sat in `DockerSecurityScanner.run_docker_bench_security` (with `--pid=host`,
`--net=host` and host `/etc`, `/var/lib`), though nothing called it.

An inventory of `docker` use in `backend/` found one real runtime caller
(ZAP DAST, `docker run`), one read-only call (`docker image inspect` in the
container scanner) and one unused, hardened command builder
(`services/specialist_containers.py`). Trivy, Checkov, KICS and the others
run as local binaries, not containers.

## Constraints

- ZAP DAST must keep working in the compose deployment.
- The backend must not be able to choose Docker flags, images or mounts.
- Developer runs (`start_servers.sh`, no compose) still use a local Docker.

## Options considered

### Option A — Socket proxy (tecnativa/docker-socket-proxy) in front of the daemon
Filters API endpoints, not arguments. Allowing `POST /containers/create`
still allows a privileged container with host mounts, so it does not stop
the escape.

### Option B — A small broker that owns the socket and runs fixed profiles (selected)
The backend names a profile and a job directory; the broker builds the whole
`docker run` from code.

### Option C — Rootless Docker or gVisor on the host only
Shrinks the blast radius of whoever holds the socket but leaves the backend
holding it. Complementary, not a replacement.

### Option D — Do nothing
Leaves host root one backend RCE away.

## Trade-offs

| Option | Stops backend→host escape | Effort | Operability |
|---|---|---|---|
| A | No | Low | One more container |
| B | Yes | Medium | One more service and a token |
| C | Partly | Host-level change | Per-host setup |
| D | No | None | — |

## Reversibility

Two-way door. The ZAP scanner falls back to a local Docker CLI when
`FORTKNOXX_SCANNER_BROKER_URL` is unset, so reverting is a compose change.
`tests/test_compose_hardening.py` makes the revert visible: it fails.

## Decision

Option B, plus documenting Option C as the next step.

- `apps/scanner-broker` is the only service that mounts the socket. It sits
  only on an `internal: true` network shared with `backend`, publishes no
  port, and runs read-only with all capabilities dropped.
- It accepts `POST /v1/run {profile, job_id, args, timeout_s}` with a bearer
  token checked against sha256 hashes. Profiles live in code
  (`policy.py`); today only `zap`, pinned to an image digest. Unpinned images
  are refused (`BROKER_REQUIRE_DIGEST=1`).
- Every container gets `--read-only --cap-drop=ALL
  --security-opt=no-new-privileges:true --user=1000:1000`, memory, CPU and
  pid limits, and exactly one mount: the job's own directory, as a
  `volume-subpath` of the `fortknoxx_scan_work` volume. The command goes
  after the image and its first word must be on the profile allowlist.
- Timeouts kill the container by name (the old code killed only the CLI and
  left the `--rm` container running).
- `backend` loses the socket and the Docker CLI, runs as uid 1000 with a
  read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges` and a
  pid limit. Writable paths are explicit volumes: state, `/tmp`, scan work.
- `run_docker_bench_security` is deleted: a host-namespace CIS benchmark
  does not belong in a scanner of customer code.
- `tests/test_compose_hardening.py` fails CI if any service other than the
  broker mounts the socket, if any service is privileged or shares a host
  namespace, or if the hardening options are removed.

## Residual risk

The broker can still start containers, so the socket is root-equivalent for
it. Its attack surface is a few hundred lines, one authenticated caller, no
route out and no parser of untrusted input. Run the scanner host's Docker
rootless, or with gVisor `runsc`, to make even a broker compromise non-root.

## Consequences

- `make broker-token` generates the backend token and the hash the broker
  needs; compose refuses to start without both.
- Container scanners added later are new broker profiles with tests, not
  new `docker run` calls in the backend.
