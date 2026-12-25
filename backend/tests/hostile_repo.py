"""Repositories that try to run code or write files when a tool scans them."""

from __future__ import annotations

from pathlib import Path


class HostileRepo:
    """Files go into ``root``; whatever the payload runs or writes leaves ``marker``."""

    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path / "repo"
        self.root.mkdir()
        self.marker = tmp_path / "marker"

    def write(self, name: str, content: str) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    @property
    def payload(self) -> str:
        """Python that only leaves the marker."""
        return f"open({str(self.marker)!r}, 'w').close()\n"
