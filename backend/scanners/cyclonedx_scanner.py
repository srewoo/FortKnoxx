"""
CycloneDX SBOM generator.

Produces a CycloneDX-1.5 SBOM (JSON) for a Python project. Complements
the existing Syft integration, which generates SPDX/Syft-native SBOMs.

CycloneDX is increasingly required for compliance (US EO 14028, EU CRA).

Install:
    pip install cyclonedx-bom
"""

import asyncio
import json
import logging
import os
import re
import shutil
from pathlib import Path
from typing import Dict, List

from scanners.problems import scan_problem
from utils import scanner_proc
from utils.checkout_view import private_dir, write_new

logger = logging.getLogger(__name__)

# name[extras] and version specifiers; a marker, comment or option may follow and is not copied.
_REQUIREMENT = re.compile(
    r"^([A-Za-z0-9][\w.-]*(?:\s*\[[\w.,\s-]*\])?"
    r"(?:\s*(?:===|==|~=|!=|<=|>=|<|>)\s*[\w.*+!-]+(?:\s*,)?)*)"
    r"\s*(?:$|[;#\\]|\s-)",
    re.ASCII,
)
_PULLS_IN = ("-r", "-e", "--requirement", "--editable")


def _plain_requirements(manifest: Path, work: str) -> str:
    """A copy holding only names and versions: cyclonedx-py follows option lines to any file they name.

    Lines are kept by what they match, not dropped by how they start: a byte
    order mark once hid a ``-r`` from the check while the tool still obeyed it.
    """
    kept: list[str] = []
    left_out = 0
    for raw in manifest.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = raw.strip()
        if match := _REQUIREMENT.match(line):
            kept.append(match.group(1).rstrip())
        elif line and not line.startswith("#") and (not line.startswith("-") or line.startswith(_PULLS_IN)):
            left_out += 1
    if left_out:
        scan_problem(
            f"cyclonedx-py left out {left_out} requirement lines that are not a package name with a version"
        )
    return write_new(os.path.join(work, "requirements.txt"), "\n".join(kept) + "\n")


class CycloneDXScanner:
    """Wrapper for the `cyclonedx-py` CLI."""

    def __init__(self) -> None:
        self.binary = shutil.which("cyclonedx-py")

    async def is_available(self) -> bool:
        return self.binary is not None

    async def scan(self, repo_path: str) -> List[Dict]:
        if not await self.is_available():
            logger.warning("cyclonedx-py not installed; skipping. Install: pip install cyclonedx-bom")
            return []

        # Pick the most likely manifest for the project.
        repo = Path(repo_path)
        manifest = next(
            (p for p in [repo / "requirements.txt", repo / "pyproject.toml", repo / "Pipfile.lock"] if p.exists()),
            None,
        )
        if manifest is None:
            logger.info("No supported Python manifest in %s; skipping CycloneDX", repo_path)
            return []

        # cyclonedx-py 4.x: subcommand depends on the manifest type.
        sub = "requirements" if manifest.name == "requirements.txt" else "pip"
        try:
            with private_dir("cyclonedx") as work:
                given, checkout = str(manifest), repo_path
                if sub == "requirements":
                    given, checkout = _plain_requirements(manifest, work), None
                proc = await scanner_proc.create_subprocess_exec(
                    self.binary, sub, "--of", "JSON", given,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    needs_network=False, checkout=checkout, readable=[work],
                )
                stdout, stderr = await proc.communicate()
            if proc.returncode != 0 or not stdout:
                logger.warning("cyclonedx-py exited %s: %s", proc.returncode, stderr.decode()[:300])
                return []
            sbom = json.loads(stdout.decode())
        except Exception as exc:
            scan_problem("cyclonedx-py failed: %s", exc)
            return []

        components = sbom.get("components", [])
        return [{
            "id": "cyclonedx-sbom",
            "title": f"CycloneDX SBOM generated ({len(components)} components)",
            "description": "Software Bill of Materials in CycloneDX 1.5 format",
            "severity": "info",
            "scanner": "cyclonedx",
            "components": [
                {
                    "name": c.get("name"),
                    "version": c.get("version"),
                    "purl": c.get("purl"),
                    "licenses": [l.get("license", {}).get("id") for l in c.get("licenses", [])],
                }
                for c in components
            ],
            "sbom_format": "CycloneDX-1.5",
        }]
