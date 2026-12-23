"""License problems in a Syft package list."""

from __future__ import annotations

import re
from typing import Any

# Names as package authors write them: "GPL-3.0-only", "GPLv3", "GNU General Public License v3"
_WEAK = re.compile(
    r"\b(LGPL|MPL|EPL|CDDL|CPL|EUPL)|(lesser|library) general public|(mozilla|eclipse) public", re.I
)
_STRONG = re.compile(
    r"\b(A?GPL|SSPL|OSL)|general public licen[sc]e|affero|server side public", re.I
)  # may bind your source
_PERMISSIVE = re.compile(
    r"^(the )?(MIT|ISC|0?BSD|Apache|Unlicense$|CC0|CC-BY-\d|Zlib|Python|PSF|CNRI|BlueOak|WTFPL|X11|NCSA|PostgreSQL|BSL-1"
    r"|Boost|Artistic|Ruby|HPND|OFL|SIL|AFL|curl|OpenSSL|Public.?Domain|Go$|UPL|MS-PL|Unicode|libpng|libtiff|FTL|IJG|JSON"
    r"|bzip2|ZPL|Beerware|TCL|Vim|W3C|New BSD|Modified BSD|Simplified BSD|\d.Clause BSD|EDL|FSFAP|FSFUL)",
    re.I,
)
_ORDER = ("low", "medium", "high")
_LISTED = 50


def _risk_of_id(license_id: str) -> str | None:
    """None for anything we don't know, such as UNLICENSED, BUSL or a company's own terms."""
    if _WEAK.search(license_id):
        return "medium"
    if _STRONG.search(license_id):
        return "high"
    return "low" if _PERMISSIVE.match(license_id) else None


def license_risk(expression: str) -> str | None:
    """Risk of an SPDX expression: ``OR`` lets you pick the mildest, ``AND`` binds you to all."""
    options = []
    for option in re.split(r"\s+OR\s+", expression.replace("(", " ").replace(")", " ").strip()):
        parts = [_risk_of_id(p.split(" WITH ")[0].strip()) for p in re.split(r"\s+AND\s+", option)]
        known = [p for p in parts if p]
        # "MIT AND Commercial" isn't low risk just because we know the first half.
        if known and (len(known) == len(parts) or set(known) != {"low"}):
            options.append(max(known, key=_ORDER.index))
    return min(options, key=_ORDER.index) if options else None


def _values(artifact: dict[str, Any]) -> list[str]:
    found = artifact.get("licenses") or []
    return [
        v
        for x in found
        if (v := x if isinstance(x, str) else x.get("value") or x.get("spdxExpression") or "")
    ]


def _finding(title: str, description: str, risk: str, **extra: Any) -> dict[str, Any]:
    severity = {"high": "medium"}.get(risk, "low")
    base = {"line_start": 0, "line_end": 0, "category": "license-compliance", "owasp_category": "A06"}
    return {**base, "title": title, "description": description, "severity": severity, "license_risk": risk,
            "detected_by": "Syft", **extra}  # fmt: skip


def license_findings(sbom: dict[str, Any]) -> list[dict[str, Any]]:
    """One finding per copyleft package, and one for all packages without a readable license."""
    results, unreadable = [], []
    packages = {
        (a.get("name", "unknown"), a.get("version", ""), a.get("type", "unknown")): a
        for a in sbom.get("artifacts", [])
    }
    for (name, version, kind), artifact in packages.items():
        rated = [(risk, value) for value in _values(artifact) if (risk := license_risk(value))]
        if not rated:
            unreadable.append(f"{name}@{version}")
            continue
        # Several entries are the licenses of its parts: all apply.
        risk, value = max(rated, key=lambda r: _ORDER.index(r[0]))
        if risk != "low":
            strength = "strong" if risk == "high" else "weak"
            text = f"{name}@{version} uses {value}, a {strength} copyleft license that may oblige you to publish source code."
            results.append(
                _finding(f"Copyleft License: {name}@{version}", text, risk, file_path=f"{kind}/{name}", license=value,
                         package_name=name, package_version=version, package_type=kind, code_snippet=f"{name}=={version}")
            )  # fmt: skip
    if unreadable:
        shown = ", ".join(sorted(unreadable)[:_LISTED]) + (" ..." if len(unreadable) > _LISTED else "")
        title = f"The license of {len(unreadable)} of {len(packages)} packages is missing or not a known one"
        results.append(
            _finding(title, f"Check them by hand if you need to be sure: {shown}", "unknown",
                     file_path="dependencies", unreadable=len(unreadable), packages=len(packages))
        )  # fmt: skip
    return results
