"""Trivy on a container image, pulled from its registry and never run (ADR-032).

The report shape, the digest field and the refusal texts below were read from
the real binary (0.67) against a registry stand-in; ``tests/image_scan``
repeats that wherever Trivy is installed.
"""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any

from utils import scanner_proc

TIMEOUT_S = 900
DEFAULT_MAX_SIZE = "2GB"
# First match wins. The texts come from Trivy and the registry client it uses.
_REASONS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    ("too_large", ("exceeds maximum allowed size",), "The image is larger than this server allows"),
    ("auth_needed", ("UNAUTHORIZED", "DENIED", "authentication required"),
     "The registry asked for a login; FortKnoxx scans public images only"),
    ("not_found", ("MANIFEST_UNKNOWN", "NAME_UNKNOWN", "manifest unknown"),
     "The registry has no image with this name and tag"),
    ("database_unavailable", ("failed to download vulnerability DB", "DB error", "db error"),
     "Trivy could not load its vulnerability database"),
    ("registry_unreachable", ("no such host", "connection refused", "i/o timeout", "dial tcp", "TLS handshake",
                              "x509:", "context deadline exceeded"),
     "The registry could not be reached"),
)  # fmt: skip
_CLASSES = {"os-pkgs": "system", "lang-pkgs": "application"}


class ImageScanFailed(RuntimeError):
    """The image was not scanned. ``code`` is fixed; ``args[0]`` is a sentence safe to show."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def max_size() -> str:
    return os.environ.get("FORTKNOXX_IMAGE_MAX_SIZE", "").strip() or DEFAULT_MAX_SIZE


def command(target: list[str], *, offline: bool = False) -> list[str]:
    """``target`` is ``["--image-src", "remote", reference]`` in the product."""
    cmd = ["trivy", "image", "--format", "json", "--quiet", "--config", os.devnull,
           "--scanners", "vuln", "--max-image-size", max_size(), "--timeout", f"{TIMEOUT_S}s"]  # fmt: skip
    if offline:  # tests: the database already on the machine, nothing fetched
        cmd += ["--skip-db-update", "--skip-java-db-update", "--offline-scan"]
    return [*cmd, *target]


def classify(stderr: str) -> ImageScanFailed:
    for code, needles, sentence in _REASONS:
        if any(needle in stderr for needle in needles):
            return ImageScanFailed(code, sentence)
    return ImageScanFailed("tool_error", "Trivy stopped with an error it did not explain in known words")


def scan(target: list[str], *, offline: bool = False) -> dict[str, Any]:
    """Trivy's report for one image. Raises ImageScanFailed; never returns an empty stand-in."""
    try:
        result = scanner_proc.run(
            command(target, offline=offline), capture_output=True, text=True, timeout=TIMEOUT_S + 30,
            needs_network=True,
        )  # fmt: skip
    except FileNotFoundError as exc:
        raise ImageScanFailed("tool_missing", "Trivy is not installed on this server") from exc
    except subprocess.TimeoutExpired as exc:
        raise ImageScanFailed(
            "timed_out", f"The image was not read within {TIMEOUT_S // 60} minutes"
        ) from exc
    if result.returncode != 0:
        raise classify(result.stderr or "")
    try:
        report = json.loads(result.stdout)
    except (TypeError, ValueError) as exc:
        raise ImageScanFailed("bad_report", "Trivy ended without a readable report") from exc
    if not isinstance(report, dict) or not isinstance(report.get("Metadata"), dict):
        raise ImageScanFailed("bad_report", "Trivy's report does not describe an image")
    return report


def scan_reference(reference: str) -> dict[str, Any]:
    """Only the registry is asked: never a Docker, containerd or Podman socket."""
    return scan(["--image-src", "remote", reference])


def image_facts(report: dict[str, Any]) -> dict[str, Any]:
    meta = report.get("Metadata") or {}
    system = meta.get("OS") or {}
    digests = [d.rsplit("@", 1)[-1] for d in meta.get("RepoDigests") or [] if isinstance(d, str) and "@" in d]
    return {
        "digest": digests[0] if digests else None,  # what the registry served for this name
        "image_id": meta.get("ImageID"),
        "os": " ".join(str(system[k]) for k in ("Family", "Name") if system.get(k)) or None,
        "os_end_of_life": system.get("EOSL") if isinstance(system.get("EOSL"), bool) else None,
        "size_bytes": meta.get("Size") if isinstance(meta.get("Size"), int) else None,
    }


def packages(report: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per vulnerable package version, with where Trivy found it."""
    rows = []
    for result in report.get("Results") or []:
        if not isinstance(result, dict):
            continue
        for vuln in result.get("Vulnerabilities") or []:
            if isinstance(vuln, dict):
                rows.append({
                    **vuln,
                    "Target": result.get("Target"),
                    "Origin": _CLASSES.get(str(result.get("Class")), "unknown"),
                    "PackageType": result.get("Type"),
                })  # fmt: skip
    return rows
