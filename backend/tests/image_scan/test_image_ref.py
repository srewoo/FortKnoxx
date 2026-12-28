"""Which image references are accepted (ADR-032): a fixed grammar and a registry allow-list."""

from __future__ import annotations

import pytest

from services import image_ref
from services.image_ref import RefRefused

DIGEST = "sha256:" + "a" * 64


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("nginx", "docker.io/library/nginx:latest"),
        ("bitnami/redis:7.2", "docker.io/bitnami/redis:7.2"),
        ("index.docker.io/library/nginx:1.27", "docker.io/library/nginx:1.27"),
        ("ghcr.io/Owner/app:v1".replace("Owner", "owner"), "ghcr.io/owner/app:v1"),
        ("GHCR.IO/owner/app:v1", "ghcr.io/owner/app:v1"),
        (f"quay.io/org/app@{DIGEST}", f"quay.io/org/app@{DIGEST}"),
        (f"quay.io/org/app:v2@{DIGEST}", f"quay.io/org/app:v2@{DIGEST}"),
    ],
)
def test_should_normalise_a_reference_and_say_its_tag_out_loud(given, expected):
    assert image_ref.parse(given).text == expected


@pytest.mark.parametrize(
    "given",
    [
        "", " ", "--input=/etc/passwd", "-v", "https://ghcr.io/owner/app", "ghcr.io/owner/app:tag with space",
        "ghcr.io/owner/app;id", "ghcr.io/owner/app$(id)", "ghcr.io/owner/../app", "ghcr.io/Owner/App",
        "ghcr.io/owner/app@sha256:short", "ghcr.io/owner/app@md5:" + "a" * 32, "ghcr.io/owner/app:",
        "ghcr.io//app", "a" * 301,
    ],
)  # fmt: skip
def test_should_refuse_what_is_not_a_plain_reference(given):
    with pytest.raises(RefRefused):
        image_ref.parse(given)


@pytest.mark.parametrize(
    "given",
    ["127.0.0.1:5000/app:1", "localhost/app:1", "localhost:5000/app", "169.254.169.254/latest/meta-data",
     "registry.internal.example/app:1", "10.0.0.5:5000/team/app:1", "evil.example.com/owner/app"],
)  # fmt: skip
def test_should_refuse_a_registry_that_is_not_on_the_list(given):
    with pytest.raises(RefRefused, match="not on this server's list"):
        image_ref.parse(given)


def test_should_let_the_operator_replace_the_list(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_IMAGE_REGISTRIES", "Registry.Internal.Example:5000, ghcr.io")
    assert (
        image_ref.parse("registry.internal.example:5000/team/app:1").registry
        == "registry.internal.example:5000"
    )
    with pytest.raises(RefRefused):  # the default list no longer applies
        image_ref.parse("quay.io/org/app:1")
    with pytest.raises(RefRefused):  # the port is part of what was listed
        image_ref.parse("registry.internal.example/team/app:1")
