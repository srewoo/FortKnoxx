# Scanning container images

Experimental (ADR-032). Off unless `FORTKNOXX_EXPERIMENTAL` includes `image_scan`.

## What it does

`POST /api/repositories/{repo_id}/images/scans` with `{"reference": "ghcr.io/owner/app:1.4"}`
queues a scan of type `image`. Trivy downloads the image from its registry,
unpacks the layers into its cache and reads the package databases. Nothing in
the image is run, and no Docker, containerd or Podman socket is used.

`GET /api/repositories/{repo_id}/images/scans` lists the scans of a repository:
the reference asked for, the digest the registry served, the status and the counts.
The findings are ordinary findings of that scan (`/api/vulnerabilities/{scan_id}`),
each with `package`, `installed_version`, `fixed_version` and `package_origin`.

## What is refused

- A reference that is not a plain image name: no scheme, no option, no spaces.
- A registry that is not on the server's list. The built-in list is `docker.io`,
  `ghcr.io`, `quay.io`, `gcr.io`, `registry.k8s.io`, `public.ecr.aws` and
  `mcr.microsoft.com`; `FORTKNOXX_IMAGE_REGISTRIES` replaces it.
- A second scan of the same image while one is running, and a fourth running
  image scan in one tenant.

## How a scan ends

`completed` only when Trivy wrote a report. Otherwise `failed`, with
`image.failure` set to one of `tool_missing`, `registry_unreachable`,
`auth_needed`, `not_found`, `too_large`, `database_unavailable`, `timed_out`,
`bad_report`, `digest_mismatch`, `tool_error`. A failed scan has no counts.

## Limits to know

- Public images only: there is no place to store a registry login yet.
- `package_origin` is the package class Trivy reports: `system` for
  operating-system packages, `application` for language packages. Which layers
  came from a base image is not known and is not claimed.
- Only known flaws in packages are reported (`--scanners vuln`): no secrets or
  configuration checks, and nothing about software copied in without a package manager.
- A decision on a finding is not carried over to the next scan of the same image.
- Trivy follows the registry's redirects to its token and blob hosts; the
  registry list bounds what a person can name, not every host Trivy contacts.
- Largest image: `FORTKNOXX_IMAGE_MAX_SIZE`, default `2GB` uncompressed. Time limit: 15 minutes.
