"""Validity tests for the FortKnoxx custom Semgrep pack (rules/fortknoxx/).

Structural checks always run (no Semgrep needed). A full ``semgrep --validate``
runs only when a working Semgrep binary is present, so CI on minimal images
stays green while a full environment still gets the deep check.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "fortknoxx"
_VALID_SEVERITIES = {"ERROR", "WARNING", "INFO"}


def _rule_files():
    return sorted(RULES_DIR.glob("*.yaml"))


def test_rules_dir_exists_and_nonempty():
    assert RULES_DIR.is_dir(), f"missing {RULES_DIR}"
    assert _rule_files(), "no rule files in pack"


@pytest.mark.parametrize("rule_file", _rule_files(), ids=lambda p: p.name)
def test_rule_file_is_structurally_valid(rule_file):
    doc = yaml.safe_load(rule_file.read_text())
    assert isinstance(doc, dict) and "rules" in doc, "no top-level rules key"
    assert doc["rules"], "empty rules list"

    seen_ids = set()
    for rule in doc["rules"]:
        rid = rule.get("id")
        assert rid, f"{rule_file.name}: rule without id"
        assert rid not in seen_ids, f"duplicate rule id {rid}"
        seen_ids.add(rid)

        for key in ("languages", "severity", "message", "metadata"):
            assert key in rule, f"{rid}: missing {key}"
        assert rule["severity"] in _VALID_SEVERITIES, f"{rid}: bad severity"
        assert "cwe" in rule["metadata"], f"{rid}: metadata missing cwe"
        assert rule["metadata"].get("source") == "fortknoxx", f"{rid}: missing source tag"

        if rule.get("mode") == "taint":
            assert "pattern-sources" in rule and "pattern-sinks" in rule, \
                f"{rid}: taint rule needs sources and sinks"
        else:
            assert any(k in rule for k in ("patterns", "pattern", "pattern-either", "pattern-regex")), \
                f"{rid}: no match construct"


def _semgrep_bin():
    """Resolve a RUNNABLE semgrep, preferring the backend's own (server's
    resolver skips a broken global install shadowing the venv copy)."""
    try:
        from services.scan_pipeline.core_runners import resolve_semgrep
        resolved = resolve_semgrep()
        if resolved:
            return resolved
    except Exception:
        pass
    if shutil.which("semgrep"):
        try:
            if subprocess.run(["semgrep", "--version"], capture_output=True,
                              text=True, timeout=30).returncode == 0:
                return "semgrep"
        except Exception:
            pass
    return None


@pytest.mark.skipif(_semgrep_bin() is None, reason="no runnable semgrep binary available")
def test_semgrep_validate_passes():
    result = subprocess.run(
        [_semgrep_bin(), "--validate", "--config", str(RULES_DIR)],
        capture_output=True, text=True, timeout=120,
    )
    assert result.returncode == 0, f"semgrep --validate failed:\n{result.stdout}\n{result.stderr}"


@pytest.mark.skipif(_semgrep_bin() is None, reason="no runnable semgrep binary available")
def test_semgrep_rule_fixtures_pass():
    """Every rule with a fixture (rules/fortknoxx/<name>.py|.java) must hit
    its ``# ruleid:`` lines and stay silent on its ``# ok:`` lines."""
    import os

    env = {**os.environ, "PATH": os.path.dirname(_semgrep_bin()) + os.pathsep + os.environ.get("PATH", "")}
    result = subprocess.run(
        [_semgrep_bin(), "--test", "--metrics=off", str(RULES_DIR)],
        capture_output=True, text=True, timeout=300, env=env,
    )
    assert result.returncode == 0, f"semgrep --test failed:\n{result.stdout}\n{result.stderr}"


def test_generated_java_pack_is_in_sync_with_generator(tmp_path, monkeypatch):
    """java-taint.yaml is generated; hand edits would be lost on regeneration."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("gen", RULES_DIR.parent / "gen_java_taint.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    committed = yaml.safe_load((RULES_DIR / "java-taint.yaml").read_text())
    assert committed == {"rules": gen.RULES}


def test_generated_js_pack_is_in_sync_with_generator():
    import importlib.util

    spec = importlib.util.spec_from_file_location("genjs", RULES_DIR.parent / "gen_js_taint.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    assert yaml.safe_load((RULES_DIR / "js-web.yaml").read_text()) == {"rules": gen.RULES}
