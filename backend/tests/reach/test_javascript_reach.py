"""JavaScript and TypeScript: imports are found by pattern, so a miss is only ever "not found"."""

from __future__ import annotations

import json

import pytest

from engines.triage.reach.model import NOT_PROOF

from .support import ask, dep

PKG = {
    "package.json": json.dumps(
        {"dependencies": {"lodash": "^4", "@scope/pkg": "^1", "zod": "^3", "left-pad": "1"}}
    )
}


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("lodash", 'import _ from "lodash";\n'),
        ("lodash", "import { merge } from 'lodash';\n"),
        ("lodash", 'import merge from "lodash/merge";\n'),
        ("lodash", "const _ = require('lodash');\n"),
        ("lodash", "const m = require('lodash/fp/merge');\n"),
        ("lodash", "const _ = await import('lodash');\n"),
        ("lodash", 'export * from "lodash";\n'),
        ("lodash", 'export { merge } from "lodash";\n'),
        ("lodash", 'import "lodash";\n'),
        ("lodash", 'import {\n  merge,\n  pick,\n} from "lodash";\n'),
        ("lodash", "import _ = require('lodash');\n"),
        ("lodash", 'import { type A, merge } from "lodash";\n'),
        ("@scope/pkg", 'import x from "@scope/pkg";\n'),
        ("@scope/pkg", 'import x from "@scope/pkg/deep/file.js";\n'),
    ],
)
def test_should_say_reachable_for_each_way_of_importing_a_package(tmp_path, name, source):
    got = ask(tmp_path, {**PKG, "src/index.ts": source}, dep(name, "package-lock.json"))

    assert (got["status"], got["basis"]) == ("reachable", "import")
    assert got["evidence"]["file"] == "src/index.ts" and got["evidence"]["line"] == 1


def test_should_say_not_found_and_that_it_is_not_proof_when_nothing_imports_it(tmp_path):
    finding = dep("left-pad", "package-lock.json")

    got = ask(tmp_path, {**PKG, "src/index.js": 'import _ from "lodash";\n'}, finding)

    assert got["status"] == "not_found" and NOT_PROOF in got["reason"]
    assert finding["severity"] == "high" and "reachable" not in finding and "review_hint" not in finding


@pytest.mark.parametrize(
    "source",
    [
        'import type { Z } from "zod";\n',
        'import { type Z, type Y } from "zod";\n',
        'export type { Z } from "zod";\n',
    ],
)
def test_should_say_not_found_when_only_types_are_imported(tmp_path, source):
    got = ask(tmp_path, {**PKG, "src/index.ts": source}, dep("zod", "package-lock.json"))

    assert got["status"] == "not_found" and "Only the types" in got["reason"]
    assert got["evidence"]["file"] == "src/index.ts"


def test_should_say_not_found_with_the_test_file_when_only_tests_import_it(tmp_path):
    files = {
        **PKG,
        "src/index.js": "export const a = 1;\n",
        "src/__tests__/a.test.js": 'import _ from "lodash";\n',
    }

    got = ask(tmp_path, files, dep("lodash", "package-lock.json"))

    assert got["status"] == "not_found" and "only in test code" in got["reason"]


@pytest.mark.parametrize(
    ("source", "why"),
    [
        ("const m = require(name);\n", "worked out at run time"),
        ("const m = await import(path);\n", "worked out at run time"),
        ("const m = require(`./plugins/${name}`);\n", "worked out at run time"),
        ('module.exports = { plugins: ["left-pad"] };\n', "named in a string"),
    ],
)
def test_should_say_unknown_when_a_missing_import_cannot_be_trusted(tmp_path, source, why):
    got = ask(tmp_path, {**PKG, "src/index.js": source}, dep("left-pad", "package-lock.json"))

    assert got["status"] == "unknown" and why in got["reason"]


def test_should_not_count_an_import_in_a_comment(tmp_path):
    files = {**PKG, "src/index.js": '// import _ from "left-pad";\n/*\n * import x from "left-pad";\n */\n'}

    got = ask(tmp_path, files, dep("left-pad", "package-lock.json"))

    assert got["status"] == "not_found"


def test_should_say_unknown_for_a_package_another_package_pulled_in(tmp_path):
    got = ask(tmp_path, {**PKG, "src/index.js": "export {};\n"}, dep("minimist", "package-lock.json"))

    assert got["status"] == "unknown" and "another package needs it" in got["reason"]


def test_should_say_reachable_when_a_pulled_in_package_is_imported_directly(tmp_path):
    got = ask(
        tmp_path, {**PKG, "src/index.js": "require('minimist');\n"}, dep("minimist", "package-lock.json")
    )

    assert got["status"] == "reachable"


def test_should_find_an_import_under_the_alias_package_json_gives_the_package(tmp_path):
    files = {
        "package.json": json.dumps({"dependencies": {"pad": "npm:left-pad@1"}}),
        "src/index.js": 'import pad from "pad";\n',
    }

    got = ask(tmp_path, files, dep("left-pad", "package-lock.json"))

    assert got["status"] == "reachable" and "pad" in got["looked_for"]


def test_should_read_every_workspace_of_a_monorepo(tmp_path):
    files = {
        "package.json": json.dumps({"private": True, "workspaces": ["packages/*"]}),
        "packages/api/package.json": json.dumps({"dependencies": {"left-pad": "1"}}),
        "packages/web/package.json": json.dumps({"dependencies": {"lodash": "4"}}),
        "packages/web/src/a.js": 'import _ from "lodash";\n',
        "packages/api/src/a.js": "export {};\n",
    }

    assert (
        ask(tmp_path, files, dep("lodash", "package-lock.json"))["evidence"]["file"]
        == "packages/web/src/a.js"
    )
    assert ask(tmp_path, files, dep("left-pad", "package-lock.json"))["status"] == "not_found"


def test_should_say_unknown_for_a_package_that_ships_a_command(tmp_path):
    lock = {"packages": {"node_modules/left-pad": {"version": "1.0.0", "bin": {"left-pad": "cli.js"}}}}
    files = {**PKG, "package-lock.json": json.dumps(lock), "src/index.js": "export {};\n"}

    got = ask(tmp_path, files, dep("left-pad", "package-lock.json"))

    assert got["status"] == "unknown" and "ships a command" in got["reason"]


def test_should_not_read_installed_packages_bundles_or_declaration_files(tmp_path):
    files = {
        **PKG,
        "src/index.js": "export {};\n",
        "node_modules/x/index.js": 'require("left-pad");\n',
        "dist/bundle.js": 'require("left-pad");\n',
        "src/vendor.min.js": 'require("left-pad");\n',
        "src/types.d.ts": 'import x from "left-pad";\n',
    }

    assert ask(tmp_path, files, dep("left-pad", "package-lock.json"))["status"] == "not_found"


def test_should_ignore_relative_paths_built_ins_and_path_aliases(tmp_path):
    source = 'import a from "./left-pad";\nimport b from "node:fs";\nimport c from "#left-pad";\nimport d from "~/left-pad";\n'

    assert (
        ask(tmp_path, {**PKG, "src/index.js": source}, dep("left-pad", "package-lock.json"))["status"]
        == "not_found"
    )


def test_should_say_unknown_when_a_package_json_cannot_be_read(tmp_path):
    files = {"package.json": "{not json", "src/index.js": "export {};\n"}

    got = ask(tmp_path, files, dep("left-pad", "package-lock.json"))

    assert got["status"] == "unknown" and "could not be read" in got["reason"]


def test_should_say_unknown_when_an_advisory_names_functions(tmp_path):
    finding = dep("lodash", "package-lock.json", vulnerable_symbols=["lodash.template"])

    got = ask(tmp_path, {**PKG, "src/index.js": 'import _ from "lodash";\n'}, finding)

    assert got["status"] == "unknown" and "reachable" not in finding and got["evidence"]["line"] == 1


def test_should_say_unknown_when_a_file_is_too_large_to_read(tmp_path):
    files = {**PKG, "src/index.js": "export {};\n", "src/huge.js": "x" * 2_000_001}

    got = ask(tmp_path, files, dep("left-pad", "package-lock.json"))

    assert got["status"] == "unknown" and "could not be read" in got["reason"]
