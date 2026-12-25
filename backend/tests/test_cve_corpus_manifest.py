"""The corpus manifest: what may be in it, and what the shipped one holds."""

from __future__ import annotations

from collections import Counter

import pytest
import yaml

# The fixtures module puts the repository root on sys.path, so it is imported first.
# isort: off
from tests.cve_corpus_fixtures import ROOT, entry
from benchmarks.cve_corpus.manifest import ManifestError, load_manifest
# isort: on


SHIPPED = ROOT / "benchmarks" / "cve_corpus" / "manifest.yaml"
SHA = "a" * 40


def _write(tmp_path, *entries):
    path = tmp_path / "manifest.yaml"
    path.write_text(yaml.safe_dump({"entries": list(entries)}))
    return path


def _entry(tmp_path, **changes):
    changes.setdefault("repository", "https://github.com/o/r")
    return entry(tmp_path, SHA, "b" * 40, **changes)


def test_should_load_a_valid_entry_and_carry_a_revision(tmp_path):
    manifest = load_manifest(_write(tmp_path, _entry(tmp_path)))
    assert manifest.entries[0].cwes == ["CWE-502"]
    assert len(manifest.revision) == 12


@pytest.mark.parametrize(
    "changes",
    [
        {"repository": "file:///etc"},
        {"repository": "ssh://git@github.com/o/r"},
        {"repository": "ext::sh -c id"},
        {"repository": "https://github.com/o/r --upload-pack=x"},
        {"file": "../outside.py"},
        {"file": "/etc/passwd"},
        {"vulnerable_commit": "main"},
        {"fix_commit": "abc123"},
        {"lines": [[9, 3]]},
        {"lines": []},
        {"cwe": "89"},
        {"language": "ruby"},
        {"id": "../../x"},
        {"surprise": 1},
    ],
)
def test_should_refuse_an_unsafe_or_incomplete_entry(tmp_path, changes):
    with pytest.raises(ManifestError):
        load_manifest(_write(tmp_path, _entry(tmp_path, **changes)))


def test_should_refuse_duplicate_ids(tmp_path):
    with pytest.raises(ManifestError, match="more than once"):
        load_manifest(_write(tmp_path, _entry(tmp_path), _entry(tmp_path)))


def test_shipped_corpus_has_ten_or_more_real_flaws_per_language():
    manifest = load_manifest(SHIPPED)
    counts = Counter(e.language for e in manifest.entries)
    assert all(counts[lang] >= 10 for lang in ("python", "javascript", "java", "go")), counts
    assert len({e.repository.lower() for e in manifest.entries}) == len(manifest.entries)
    assert all(e.vulnerable_commit != e.fix_commit for e in manifest.entries)
