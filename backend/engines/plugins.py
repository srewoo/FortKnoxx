"""Lightweight custom vulnerability-check plugin loader."""

from __future__ import annotations

import importlib.util
import logging
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

logger = logging.getLogger(__name__)


@runtime_checkable
class SecurityPlugin(Protocol):
    name: str
    version: str
    capabilities: list[str]

    async def run(self, target: dict[str, Any], config: dict[str, Any]) -> list[dict[str, Any]]:
        ...


class PluginRegistry:
    """Discovers and executes custom security check plugins with fault isolation."""

    def __init__(self) -> None:
        self._plugins: dict[str, SecurityPlugin] = {}

    def register(self, plugin: SecurityPlugin) -> None:
        if not isinstance(plugin, SecurityPlugin):
            raise TypeError(f"{plugin!r} does not implement SecurityPlugin protocol")
        self._plugins[plugin.name] = plugin

    def list_plugins(self) -> list[dict[str, Any]]:
        return [
            {"name": p.name, "version": p.version, "capabilities": list(p.capabilities)}
            for p in self._plugins.values()
        ]

    def load_from_directory(self, directory: str | Path) -> int:
        root = Path(directory)
        if not root.is_dir():
            return 0
        loaded = 0
        for py_file in sorted(root.glob("*.py")):
            if py_file.name.startswith("_"):
                continue
            spec = importlib.util.spec_from_file_location(f"fortknoxx_plugin_{py_file.stem}", py_file)
            if spec is None or spec.loader is None:
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            plugin = getattr(mod, "PLUGIN", None)
            if plugin is not None and isinstance(plugin, SecurityPlugin):
                self.register(plugin)
                loaded += 1
        return loaded

    async def run_all(
        self,
        target: dict[str, Any],
        config: dict[str, Any] | None = None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        findings: list[dict[str, Any]] = []
        runs: list[dict[str, Any]] = []
        cfg = config or {}
        for name, plugin in self._plugins.items():
            try:
                res = await plugin.run(target, cfg)
                findings.extend(res)
                runs.append({"name": name, "status": "completed", "findings_count": len(res)})
            except Exception as exc:  # noqa: BLE001
                logger.warning("Plugin %s failed: %s", name, exc)
                runs.append({"name": name, "status": "failed", "error": str(exc), "findings_count": 0})
        return findings, runs
