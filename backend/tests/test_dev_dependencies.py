"""Packages that only build or test the code are told apart from shipped ones, per lock file format."""

from __future__ import annotations

import json

import pytest

from engines.triage.dev_dependencies import DEV_ONLY, dev_only_packages, mark_dev_only

MANIFEST = {"dependencies": {"web": "^1.0.0"}, "devDependencies": {"linter": "^2.0.0"}}

YARN_V1 = """# yarn lockfile v1


linter@^2.0.0:
  version "2.1.0"
  dependencies:
    glob "^3.0.0"
    shared "^1.0.0"

glob@^3.0.0:
  version "3.0.0"

shared@^1.0.0, shared@^1.1.0:
  version "1.1.0"

web@^1.0.0:
  version "1.5.0"
  dependencies:
    shared "^1.1.0"
"""

YARN_BERRY = """__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."

"linter@npm:^2.0.0":
  version: 2.1.0
  resolution: "linter@npm:2.1.0"
  dependencies:
    glob: "npm:^3.0.0"
    shared: "npm:^1.0.0"

"glob@npm:^3.0.0":
  version: 3.0.0
  resolution: "glob@npm:3.0.0"

"shared@npm:^1.0.0, shared@npm:^1.1.0":
  version: 1.1.0
  resolution: "shared@npm:1.1.0"

"web@npm:^1.0.0":
  version: 1.5.0
  resolution: "web@npm:1.5.0"
  dependencies:
    shared: "npm:^1.1.0"
"""

NPM_V3 = json.dumps(
    {
        "lockfileVersion": 3,
        "packages": {
            "": MANIFEST,
            "node_modules/web": {"version": "1.5.0"},
            "node_modules/shared": {"version": "1.1.0"},
            "node_modules/linter": {"version": "2.1.0", "dev": True},
            "node_modules/linter/node_modules/glob": {"version": "3.0.0", "dev": True},
        },
    }
)

NPM_V1 = json.dumps(
    {
        "lockfileVersion": 1,
        "dependencies": {
            "web": {"version": "1.5.0"},
            "shared": {"version": "1.1.0"},
            "linter": {
                "version": "2.1.0",
                "dev": True,
                "dependencies": {"glob": {"version": "3.0.0", "dev": True}},
            },
        },
    }
)

PNPM = """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      web: {specifier: ^1.0.0, version: 1.5.0(peer@1.0.0)}
    devDependencies:
      linter: {specifier: ^2.0.0, version: 2.1.0}
snapshots:
  web@1.5.0(peer@1.0.0):
    dependencies: {shared: 1.1.0}
  shared@1.1.0: {}
  linter@2.1.0:
    dependencies: {glob: 3.0.0, shared: 1.1.0}
  glob@3.0.0: {}
"""

LOCKS = {
    "yarn-1": ("yarn.lock", YARN_V1),
    "yarn-berry": ("yarn.lock", YARN_BERRY),
    "npm-3": ("package-lock.json", NPM_V3),
    "npm-1": ("package-lock.json", NPM_V1),
    "pnpm-9": ("pnpm-lock.yaml", PNPM),
}


def _repo(root, name, text):
    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(json.dumps(MANIFEST))
    (root / name).write_text(text)


def _finding(package="linter", version="2.1.0", **extra):
    base = {"category": "vulnerable-dependency", "package": package, "installed_version": version}
    return {**base, "file_path": "yarn.lock", "title": f"flaw in {package}", "severity": "high", **extra}


@pytest.mark.parametrize("lock", LOCKS.values(), ids=LOCKS)
def test_only_what_nothing_shipped_needs_is_development_only(tmp_path, lock):
    _repo(tmp_path, *lock)
    assert dev_only_packages(str(tmp_path)) == {("linter", "2.1.0"), ("glob", "3.0.0")}


def test_a_package_another_project_ships_is_shipped(tmp_path):
    _repo(tmp_path / "a", "yarn.lock", YARN_V1)
    shipped = {"lockfileVersion": 3, "packages": {"node_modules/linter": {"version": "2.1.0"}}}
    _repo(tmp_path / "b", "package-lock.json", json.dumps(shipped))
    assert dev_only_packages(str(tmp_path)) == {("glob", "3.0.0")}


def test_an_unresolved_range_counts_every_version_as_shipped(tmp_path):
    _repo(tmp_path, "yarn.lock", YARN_V1.replace('shared "^1.1.0"', 'glob "^9.9.9"'))
    assert ("glob", "3.0.0") not in dev_only_packages(str(tmp_path))


ALIASES = {
    "yarn-1": ("yarn.lock", YARN_V1.replace('shared "^1.1.0"', 'glob-cjs "npm:glob@^3.0.0"')
               + '\n"glob-cjs@npm:glob@^3.0.0":\n  version "3.0.0"\n'),
    "yarn-berry": ("yarn.lock", YARN_BERRY.replace('shared: "npm:^1.1.0"', 'glob-cjs: "npm:glob@^3.0.0"')
                   + '\n"glob-cjs@npm:glob@^3.0.0":\n  version: 3.0.0\n  resolution: "glob@npm:3.0.0"\n'),
    "pnpm": ("pnpm-lock.yaml", PNPM.replace("dependencies: {shared: 1.1.0}", "dependencies: {glob-cjs: glob@3.0.0}")),
    "pnpm-unresolved": ("pnpm-lock.yaml", PNPM.replace("dependencies: {shared: 1.1.0}", "dependencies: {glob: 9.9.9}")),
}  # fmt: skip


@pytest.mark.parametrize("lock", ALIASES.values(), ids=ALIASES)
def test_a_package_shipped_under_another_name_is_shipped(tmp_path, lock):
    _repo(tmp_path, *lock)
    dev = dev_only_packages(str(tmp_path))
    assert ("glob", "3.0.0") not in dev and ("linter", "2.1.0") in dev


@pytest.mark.parametrize(
    "name,text", [("package-lock.json", "{broken"), ("pnpm-lock.yaml", "lockfileVersion: 5.4")]
)
def test_an_unreadable_lock_file_hides_nothing(tmp_path, name, text):
    _repo(tmp_path / "a", "yarn.lock", YARN_V1)
    _repo(tmp_path / "b", name, text)
    assert dev_only_packages(str(tmp_path)) == set()


def test_marking_sends_development_packages_to_review(tmp_path):
    _repo(tmp_path, "yarn.lock", YARN_V1)
    dev, shipped = _finding(), _finding("web", "1.5.0")
    assert mark_dev_only([dev, shipped], str(tmp_path)) == 1
    assert dev["review_hint"] == DEV_ONLY and dev["dev_only"]
    assert "review_hint" not in shipped


@pytest.mark.parametrize(
    "extra", [{"title": "Malicious code in linter"}, {"advisory_ids": ["MAL-2025-12345"]}]
)
def test_a_malicious_package_harms_developers_too(tmp_path, extra):
    _repo(tmp_path, "yarn.lock", YARN_V1)
    assert mark_dev_only([_finding(**extra)], str(tmp_path)) == 0


def test_a_malicious_user_is_not_a_malicious_package(tmp_path):
    _repo(tmp_path, "yarn.lock", YARN_V1)
    assert mark_dev_only([_finding(description="A malicious user can crash it")], str(tmp_path)) == 1


@pytest.mark.parametrize(
    ("manifests", "marked"),
    [
        (["requirements-dev.txt"], 1),
        (["requirements/test.txt"], 1),
        (["requirements.txt"], 0),
        (["requirements.txt", "requirements-dev.txt"], 0),
        (["contest.txt"], 0),
        (["go.mod"], 0),
    ],
)
def test_python_development_requirements(tmp_path, manifests, marked):
    found = _finding(file_path=manifests[0], manifests=manifests)
    assert mark_dev_only([found], str(tmp_path)) == marked
