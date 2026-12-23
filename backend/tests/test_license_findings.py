"""License grading from a Syft package list."""

from __future__ import annotations

import pytest

from scanners.compliance.license_findings import license_findings, license_risk
from services.scoring import calculate_compliance_score


def _sbom(**licenses):
    return {
        "artifacts": [
            {"name": n, "version": "1", "type": "npm", "licenses": [{"value": v} for v in values]}
            for n, values in licenses.items()
        ]
    }


@pytest.mark.parametrize(
    ("expression", "risk"),
    [
        ("MIT", "low"),
        ("GPL-3.0-only", "high"),
        ("AGPL-3.0", "high"),
        ("LGPL-2.1", "medium"),
        ("(MIT OR GPL-3.0)", "low"),
        ("MIT AND GPL-3.0", "high"),
        ("MPL-2.0 OR LGPL-2.1", "medium"),
        ("GPL-2.0 WITH Classpath-exception-2.0", "high"),
        ("sha256:0123", None),
        ("NOASSERTION", None),
        ("", None),
        ("GPLv3", "high"),
        ("agpl", "high"),
        ("GNU General Public License v3 (GPLv3)", "high"),
        ("GNU Lesser General Public License v2.1", "medium"),
        ("Apache Software License", "low"),
        ("3-Clause BSD License", "low"),
        ("The Unlicense", "low"),
        ("UNLICENSED", None),
        ("Proprietary", None),
        ("BUSL-1.1", None),
        ("CC-BY-NC-4.0", None),
        ("MIT AND Commercial", None),
        ("MIT OR Commercial", "low"),
        ("GPL-3.0 AND Commercial", "high"),
    ],
)
def test_risk_of_an_expression(expression, risk):
    assert license_risk(expression) == risk


def test_unreadable_licenses_are_one_finding():
    found = license_findings(_sbom(a=["MIT"], b=["GPL-3.0"], c=[], d=["sha256:1"]))
    assert [f["license_risk"] for f in found] == ["high", "unknown"]
    assert "2 of 4 packages" in found[1]["title"] and "c@1" in found[1]["description"]
    assert calculate_compliance_score(found) == 85


def test_all_licenses_of_a_package_apply():
    [found] = license_findings(_sbom(a=["MIT", "GPL-3.0"]))
    assert found["license"] == "GPL-3.0"


def test_no_readable_license_means_no_score():
    assert calculate_compliance_score(license_findings(_sbom(a=[], b=[]))) is None
    assert calculate_compliance_score(license_findings(_sbom(a=["MIT"], b=[]))) == 100
