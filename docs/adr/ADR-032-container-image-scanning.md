# ADR-032: Scan a container image by pulling it from its registry, never by running it

- **Status:** Proposed
- **Date:** 2026-12-26
- **Deciders:** FortKnoxx maintainers
- **Tags:** backend, frontend, security, supply-chain

## Context

FortKnoxx reads a repository's manifests and lock files. It does not look at
what is shipped: the base image's system packages and the libraries installed
while the image was built (audit, supply chain, W7). Trivy is already in the
tool set and reads images.

## Constraints

- The backend must not hold the Docker socket (ADR-012) and must not start a
  tool except through the scanner launcher (ADR-019).
- An image is untrusted content. Nothing in it may be executed.
- The image reference comes from a person and names a host to contact.
- A registry that cannot be reached, asks for a login or serves an image that
  is too large must end as a failed scan with its reason, never as "0 findings".
- No new dependency.

## Options

1. **Do nothing.** Image contents stay unseen.
2. **`trivy image --image-src remote` through the launcher** (chosen). Trivy
   talks to the registry itself, unpacks layers into its cache and reads
   package databases. No daemon, no socket, no container.
3. **Pull and scan through the scanner broker.** Needs the Docker daemon to
   pull and store every scanned image, and widens the broker's allow-list.
4. **Syft and Grype.** A second matcher beside the one already wrapped.

## Decision

- **Scan type `image`**, behind `FORTKNOXX_EXPERIMENTAL=image_scan`, default off.
- **Reference rules** (`services/image_ref.py`): a fixed grammar, no option-like
  or URL-like text, and a registry host that is on the allow-list. The default
  list is seven public registries; `FORTKNOXX_IMAGE_REGISTRIES` replaces it.
  An address such as `127.0.0.1:5000` is refused unless the operator lists it.
- **Only the remote source.** `--image-src remote` keeps Trivy away from the
  Docker, containerd and Podman sockets even where one is reachable.
- **The digest is what the registry served.** Trivy reports it as
  `Metadata.RepoDigests`; it is stored with the image id, and the screen shows
  it beside the tag a person typed. A tag is a name, the digest is the thing scanned.
- **Limits:** `--max-image-size` (default 2GB, `FORTKNOXX_IMAGE_MAX_SIZE`), a
  15-minute limit, one running scan per reference and repository.
- **Outcomes.** `completed` only when Trivy wrote a report. Otherwise `failed`
  with a code: `tool_missing`, `registry_unreachable`, `auth_needed`,
  `not_found`, `too_large`, `database_unavailable`, `timed_out`, `bad_report`,
  `tool_error`. No counts are written for a failed scan.
- **What a finding says:** package, installed and fixed version, where in the
  image, and the package class Trivy reported: `system` (operating-system
  packages) or `application` (language packages), else `unknown`.

## Consequences

- No login to a registry: private images end as `auth_needed`. Stored registry
  credentials are a follow-up with its own review.
- "Base image or your own layers" is not shown. Trivy does not know which
  layers came from the base image; `system` / `application` is the package
  class, and the screen says so.
- Trivy follows the registry's redirects to token and blob hosts. The
  allow-list bounds the host a person can name, not every host Trivy contacts;
  where the launcher has a sandbox it limits the process, not its network peers.
- Secrets and misconfiguration in images are not scanned (`--scanners vuln`).
- Image findings are ordinary findings: triage, the release gate and exports
  apply. A health score is not written.

## Reversibility

Two-way door. The flag switches it off; the scan documents and findings stay
readable as ordinary scans.

## Verification

`tests/image_scan/test_trivy_image_real.py` runs the real Trivy against a
registry stand-in on localhost that serves an image built in the test, and
checks the report shape, the digest, and the refusal texts for an unknown tag
and a registry that asks for a login. It is skipped where Trivy or its
vulnerability database is not installed.
