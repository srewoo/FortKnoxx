"""
Syft Scanner - Software Bill of Materials (SBOM) Generation
License: Apache-2.0 (Free, Open Source)
Installation: brew install syft (macOS) or curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh

Features:
- Generate SBOM in multiple formats (SPDX, CycloneDX, JSON)
- Support for containers, filesystems, archives
- Package detection for 15+ package managers
- License detection
- Multi-language support
"""

import asyncio
import logging
import os
import shutil
import subprocess
from typing import Dict, List

from scanners.compliance.license_findings import license_findings
from scanners.problems import json_of, scan_problem

logger = logging.getLogger(__name__)


class SyftScanner:
    """
    Syft scanner for SBOM generation.

    Supported ecosystems:
    - Python (pip, poetry, pipenv)
    - JavaScript (npm, yarn)
    - Go (modules)
    - Java (Maven, Gradle)
    - Ruby (Bundler)
    - Rust (Cargo)
    - .NET (NuGet)
    - PHP (Composer)
    - And more...
    """

    def __init__(self):
        self.tool_path = shutil.which("syft")

    async def is_available(self) -> bool:
        """Check if syft is installed"""
        return self.tool_path is not None

    async def generate_sbom(self, repo_path: str, output_format: str = "json") -> Dict:
        """
        Generate SBOM for the repository.

        Args:
            repo_path: Path to the repository
            output_format: Output format (json, spdx-json, cyclonedx-json)

        Returns:
            SBOM data dictionary
        """
        if not await self.is_available():
            logger.warning("Syft not available, skipping SBOM generation")
            return {}

        try:
            format_map = {
                "json": "json",
                "spdx": "spdx-json",
                "cyclonedx": "cyclonedx-json"
            }

            output_fmt = format_map.get(output_format, "json")

            cmd = [
                self.tool_path,
                f"dir:{repo_path}",
                "-o", output_fmt,
                "--quiet"
            ]

            result = await asyncio.to_thread(
                subprocess.run,
                cmd,
                capture_output=True,
                text=True,
                timeout=600,
                # go.mod has no licenses. Gosec and govulncheck have already downloaded the
                # modules, so look there; asking the registries takes many minutes.
                env={**os.environ, "SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES": "true"},
            )

            return json_of(result, "Syft") or {}

        except subprocess.TimeoutExpired:
            scan_problem("Syft SBOM generation timed out")
            return {}
        except Exception as e:
            scan_problem(f"Syft scan error: {str(e)}")
            return {}

    async def scan(self, repo_path: str) -> List[Dict]:
        """
        Scan repository and return license compliance issues.

        Args:
            repo_path: Path to the repository

        Returns:
            List of license compliance issues found
        """
        sbom = await self.generate_sbom(repo_path)
        if not sbom:
            return []

        return license_findings(sbom)
