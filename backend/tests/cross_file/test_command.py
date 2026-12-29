"""The command line: every flag that stops a repository from hiding code or a run from never ending."""

from __future__ import annotations

from scanners.cross_file.command import EXCLUDED, build, rules_file, ruleset_digest
from scanners.cross_file.languages import present, uncovered


def _command() -> list[str]:
    return build("opengrep", rules_file("java"))


def test_every_safety_flag_is_there():
    cmd = _command()
    for flag in (
        "--json",
        "--dataflow-traces",
        "--enable-interfile",
        "--no-git-ignore",
        "--x-ignore-semgrepignore-files",
        # A muted finding is marked and decided on later, like every other scanner's.
        "--disable-nosem",
    ):
        assert flag in cmd
    for flag in ("--interfile-depth", "--interfile-timeout", "--max-memory", "--timeout", "--jobs"):
        assert int(cmd[cmd.index(flag) + 1]) > 0, f"{flag} must be bounded"
    assert cmd[-1] == "."
    assert cmd[cmd.index("--config") + 1] == str(rules_file("java"))


def test_the_checkout_is_the_project_root():
    """Left to itself the engine takes an enclosing git repository as the project and finds nothing."""
    cmd = _command()
    assert cmd[cmd.index("--project-root") + 1] == "."


def test_the_excluded_folders_are_fixed_by_the_server():
    cmd = _command()
    assert [cmd[i + 1] for i, part in enumerate(cmd) if part == "--exclude"] == list(EXCLUDED)


def test_every_language_has_a_rule_file_and_the_digest_covers_them():
    assert all(rules_file(name).is_file() for name in ("java", "python", "javascript"))
    assert len(ruleset_digest()) == 64


def test_supported_files_are_listed_and_excluded_and_linked_ones_are_not(tmp_path):
    for name in ("a.java", "b.py", "c.ts", "d.jsx", "node_modules/e.js", "build/F.java", "g.go"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x")
    (tmp_path / "link.py").symlink_to(tmp_path / "b.py")
    assert present(tmp_path) == {"java": ["a.java"], "python": ["b.py"], "javascript": ["c.ts", "d.jsx"]}
    assert uncovered(tmp_path) == ["Go"]


def test_a_repository_without_a_supported_language_has_none(tmp_path):
    (tmp_path / "main.rs").write_text("fn main() {}")
    assert present(tmp_path) == {}
    assert uncovered(tmp_path) == ["Rust"]
