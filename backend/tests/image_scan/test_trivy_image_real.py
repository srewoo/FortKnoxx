"""The real Trivy against a registry on this machine (ADR-032, scanner-wrappers rule).

Nothing leaves localhost and the vulnerability database already on the machine
is used. Skipped where Trivy or that database is missing.
"""

from __future__ import annotations

import shutil

import pytest

from scanners import trivy_image
from scanners.trivy_image import ImageScanFailed
from tests.image_scan.registry import Registry

pytestmark = pytest.mark.skipif(not shutil.which("trivy"), reason="Trivy is not installed")


def _scan(reference: str) -> dict:
    try:
        return trivy_image.scan(["--image-src", "remote", reference], offline=True)
    except ImageScanFailed as exc:
        if exc.code == "database_unavailable":
            pytest.skip("Trivy has no vulnerability database on this machine")
        raise


@pytest.fixture(scope="module")
def report():
    with Registry() as registry:
        yield registry, _scan(f"{registry.host}/fixture/tiny:1")


def test_should_report_the_digest_the_registry_served(report):
    registry, found = report
    facts = trivy_image.image_facts(found)
    assert facts["digest"] == registry.digest
    assert facts["image_id"].startswith("sha256:") and facts["image_id"] != registry.digest
    assert facts["os"] == "alpine 3.10.0" and facts["os_end_of_life"] is True


def test_should_name_package_versions_and_where_they_came_from(report):
    rows = {(row["PkgName"], row["Origin"]): row for row in trivy_image.packages(report[1])}
    system, library = rows[("musl", "system")], rows[("Flask", "application")]
    assert system["InstalledVersion"] == "1.1.22-r2" and system["FixedVersion"]
    assert system["VulnerabilityID"].startswith("CVE-") and system["Severity"] in (
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
    )
    assert library["InstalledVersion"] == "0.12" and library["PkgPath"].endswith("METADATA")
    assert library["PackageType"] == "python-pkg"


@pytest.mark.parametrize(
    ("deny", "name", "code"),
    [(False, "fixture/tiny:2", "not_found"), (True, "fixture/tiny:1", "auth_needed")],
)
def test_should_say_why_the_registry_gave_no_image(deny, name, code):
    with Registry(deny=deny) as registry, pytest.raises(ImageScanFailed) as refused:
        _scan(f"{registry.host}/{name}")
    assert refused.value.code == code


def test_should_refuse_an_image_over_the_size_limit(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_IMAGE_MAX_SIZE", "1kB")
    with Registry() as registry, pytest.raises(ImageScanFailed) as refused:
        _scan(f"{registry.host}/fixture/tiny:1")
    assert refused.value.code == "too_large"


def test_should_say_so_when_the_registry_cannot_be_reached():
    with pytest.raises(ImageScanFailed) as refused:
        _scan("127.0.0.1:9/fixture/tiny:1")
    assert refused.value.code == "registry_unreachable"
