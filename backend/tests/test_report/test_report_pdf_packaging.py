"""What the image and CI need for the report's PDF. The container itself is checked in CI, not here."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
LIBRARIES = ("libpango-1.0-0", "libpangoft2-1.0-0", "libharfbuzz-subset0", "fonts-dejavu-core")


@pytest.mark.parametrize("path", ["backend/Dockerfile", ".github/workflows/ci.yml"])
def test_should_install_what_the_renderer_needs_and_never_ghostscript(path):
    text = (ROOT / path).read_text()
    assert all(library in text for library in LIBRARIES)
    commands = [line for line in text.lower().splitlines() if not line.lstrip().startswith("#")]
    assert not any("ghostscript" in line for line in commands)


def test_should_keep_weasyprint_at_a_version_with_the_fetching_fixes():
    requirements = (ROOT / "backend/requirements-base.txt").read_text()
    assert "weasyprint>=70,<71" in requirements
    assert "weasyprint==70.0" in (ROOT / "backend/constraints.txt").read_text()
