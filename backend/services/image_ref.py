"""Which container image references FortKnoxx will ask a registry for (ADR-032).

A reference comes from a person and names a host to contact, and it ends up as
an argument of a tool. So it has a fixed grammar and its registry must be on
the operator's list.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

DEFAULT_REGISTRIES = (
    "docker.io",
    "ghcr.io",
    "quay.io",
    "gcr.io",
    "registry.k8s.io",
    "public.ecr.aws",
    "mcr.microsoft.com",
)
MAX_LENGTH = 300
_DOCKER_HUB = "docker.io"
_HUB_ALIASES = frozenset({"docker.io", "index.docker.io", "registry-1.docker.io"})

_CHARS = re.compile(r"[A-Za-z0-9._:/@-]+")
_HOST = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::\d{1,5})?"
)
_PART = re.compile(r"[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*")
_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


class RefRefused(ValueError):
    """The reference will not be scanned; the message is safe to show."""


@dataclass(frozen=True)
class ImageRef:
    registry: str
    repository: str
    tag: str | None
    digest: str | None

    @property
    def text(self) -> str:
        """The whole reference, as given to the tool: nothing is left to its defaults."""
        name = f"{self.registry}/{self.repository}"
        if self.tag:
            name += f":{self.tag}"
        return f"{name}@{self.digest}" if self.digest else name


def allowed_registries() -> frozenset[str]:
    """The operator's list replaces the default one, so it can also narrow it."""
    listed = os.environ.get("FORTKNOXX_IMAGE_REGISTRIES", "")
    hosts = [host.strip().lower() for host in listed.split(",") if host.strip()]
    return frozenset(hosts or DEFAULT_REGISTRIES)


def _split(text: str) -> tuple[str, str | None, str | None]:
    name, _, digest = text.partition("@")
    if "@" in text and not _DIGEST.fullmatch(digest):
        raise RefRefused("A digest is sha256: followed by 64 hexadecimal characters")
    tag = None
    last = name.rsplit("/", 1)[-1]
    if ":" in last:  # a colon before the last slash belongs to the registry's port
        name, _, tag = name.rpartition(":")
        if not _TAG.fullmatch(tag):
            raise RefRefused("A tag holds letters, digits, _ . and - only")
    return name, tag, digest or None


def parse(text: str) -> ImageRef:
    """The reference, normalised. Raises RefRefused with the reason."""
    text = (text or "").strip()
    if not text or len(text) > MAX_LENGTH:
        raise RefRefused(f"An image reference has 1 to {MAX_LENGTH} characters")
    if text.startswith("-") or "://" in text or not _CHARS.fullmatch(text):
        raise RefRefused(
            "Not an image reference: give a name such as ghcr.io/owner/image:tag, without a scheme"
        )
    name, tag, digest = _split(text)
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, repository = first.lower(), rest
    else:
        registry, repository = _DOCKER_HUB, name
    if registry in _HUB_ALIASES:
        registry = _DOCKER_HUB
        if "/" not in repository:
            repository = f"library/{repository}"
    if not _HOST.fullmatch(registry):
        raise RefRefused("The registry is not a host name")
    parts = repository.split("/")
    if len(parts) > 8 or not all(_PART.fullmatch(part) for part in parts):
        raise RefRefused("An image name holds lower-case letters, digits and . _ - between slashes")
    if registry not in allowed_registries():
        raise RefRefused(
            f"The registry {registry} is not on this server's list. "
            "An operator adds it with FORTKNOXX_IMAGE_REGISTRIES."
        )
    if tag is None and digest is None:
        tag = "latest"  # said out loud: it is stored and shown, never left to the tool
    return ImageRef(registry, repository, tag, digest)
