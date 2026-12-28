"""Python: an import is evidence of use; a missing import is said to be exactly that."""

from __future__ import annotations

import pytest

from engines.triage.reach.model import NOT_PROOF

from .support import ask, dep

REQ = {
    "requirements.txt": "PyYAML==5.3\nrequests==2.0\norjson==3.9\nobscure-thing==1.0\ngoogle-cloud-storage==2.0\n"
}


@pytest.mark.parametrize(
    ("source", "line"),
    [
        ("import yaml\n", 1),
        ("import os\nimport yaml as y\n", 2),
        ("from yaml import safe_load as load\n", 1),
        ("from yaml.constructor import Constructor\n", 1),
        ("def f():\n    import yaml\n    return yaml\n", 2),
        ("import importlib\nm = importlib.import_module('yaml')\n", 2),
        ("m = __import__('yaml')\n", 1),
    ],
)
def test_should_say_reachable_with_the_line_when_the_package_is_imported(tmp_path, source, line):
    got = ask(tmp_path, {**REQ, "app/main.py": source}, dep("PyYAML", "requirements.txt"))

    assert (got["status"], got["basis"]) == ("reachable", "import")
    assert got["evidence"]["file"] == "app/main.py" and got["evidence"]["line"] == line
    assert "Which of its functions are used was not analysed" in got["reason"]


def test_should_say_not_found_and_that_it_is_not_proof_when_nothing_imports_it(tmp_path):
    finding = dep("PyYAML", "requirements.txt")

    got = ask(tmp_path, {**REQ, "app/main.py": "import requests\n"}, finding)

    assert got["status"] == "not_found" and got["evidence"] is None
    assert "No import of yaml" in got["reason"] and NOT_PROOF in got["reason"]
    assert finding["severity"] == "high" and "reachable" not in finding and "review_hint" not in finding


def test_should_say_not_found_with_the_test_file_when_only_tests_import_it(tmp_path):
    files = {**REQ, "app/main.py": "import requests\n", "tests/test_x.py": "import yaml\n"}

    got = ask(tmp_path, files, dep("PyYAML", "requirements.txt"))

    assert got["status"] == "not_found" and "only in test code" in got["reason"]
    assert got["evidence"]["file"] == "tests/test_x.py"


@pytest.mark.parametrize(
    ("files", "why"),
    [
        ({"app/main.py": "import importlib\nm = importlib.import_module(name)\n"}, "worked out at run time"),
        ({"app/main.py": "m = __import__(name)\n"}, "worked out at run time"),
        ({"app/settings.py": "INSTALLED = ['yaml']\n"}, "named in a string"),
        ({"app/main.py": "def broken(:\n"}, "could not be read"),
        ({"app/py2.py": "print 'old'\n"}, "could not be read"),
    ],
)
def test_should_say_unknown_when_a_missing_import_cannot_be_trusted(tmp_path, files, why):
    got = ask(tmp_path, {**REQ, **files}, dep("PyYAML", "requirements.txt"))

    assert got["status"] == "unknown" and why in got["reason"]


def test_should_still_say_reachable_when_another_file_cannot_be_read(tmp_path):
    files = {**REQ, "app/main.py": "import yaml\n", "app/bad.py": "def broken(:\n"}

    assert ask(tmp_path, files, dep("PyYAML", "requirements.txt"))["status"] == "reachable"


def test_should_say_unknown_when_the_module_name_of_the_package_is_a_guess(tmp_path):
    got = ask(tmp_path, {**REQ, "app/main.py": "import requests\n"}, dep("obscure-thing", "requirements.txt"))

    assert got["status"] == "unknown" and "is not known" in got["reason"]


def test_should_say_reachable_when_a_guessed_module_name_is_imported(tmp_path):
    got = ask(
        tmp_path, {**REQ, "app/main.py": "import obscure_thing\n"}, dep("obscure-thing", "requirements.txt")
    )

    assert got["status"] == "reachable"


def test_should_use_the_module_names_of_an_installed_copy_in_the_checkout(tmp_path):
    files = {
        **REQ,
        "app/main.py": "import requests\n",
        "third_party/obscure_thing-1.0.dist-info/top_level.txt": "obscurely\n",
    }

    got = ask(tmp_path, files, dep("obscure-thing", "requirements.txt"))

    assert got["status"] == "not_found" and got["looked_for"] == ["obscurely"]


@pytest.mark.parametrize(
    ("source", "status"),
    [
        ("from google.cloud import storage\n", "reachable"),
        ("import google.cloud.storage\n", "reachable"),
        ("from google.cloud.storage import Client\n", "reachable"),
        ("from google import cloud\n", "unknown"),
        ("import google.cloud\n", "unknown"),
        ("from google.cloud import bigquery\n", "unknown"),  # a parent package is imported
        ("import requests\n", "not_found"),
    ],
)
def test_should_tell_a_namespace_package_from_its_siblings(tmp_path, source, status):
    got = ask(tmp_path, {**REQ, "app/main.py": source}, dep("google-cloud-storage", "requirements.txt"))

    assert got["status"] == status


def test_should_ignore_a_relative_import_of_the_same_name(tmp_path):
    files = {**REQ, "app/__init__.py": "", "app/main.py": "from . import yaml\nfrom .yaml import x\n"}

    assert ask(tmp_path, files, dep("PyYAML", "requirements.txt"))["status"] == "not_found"


def test_should_not_read_a_virtual_environment_or_installed_packages(tmp_path):
    files = {
        **REQ,
        "app/main.py": "import requests\n",
        "venv/pyvenv.cfg": "home = /usr\n",
        "venv/lib/site.py": "import yaml\n",
        "lib/site-packages/thing.py": "import yaml\n",
    }

    assert ask(tmp_path, files, dep("PyYAML", "requirements.txt"))["status"] == "not_found"


SYMBOLS = {"vulnerable_symbols": ["orjson.loads"], "vulnerable_modules": ["orjson"]}


@pytest.mark.parametrize(
    "source",
    [
        "import orjson\nx = orjson.loads(b'1')\n",
        "import orjson as oj\nx = oj.loads(b'1')\n",
        "from orjson import loads\nx = loads(b'1')\n",
        "from orjson import loads as parse\nx = parse(b'1')\n",
        "def late():\n    return orjson.loads(b'1')\nimport orjson\n",
    ],
)
def test_should_set_reachable_true_only_when_a_named_function_is_used(tmp_path, source):
    finding = dep("orjson", "requirements.txt", **SYMBOLS)

    got = ask(tmp_path, {**REQ, "app/main.py": source}, finding)

    assert (got["status"], got["basis"]) == ("reachable", "symbol") and finding["reachable"] is True
    assert "(b'1')" in got["evidence"]["text"]  # the line of the call, not of the import


def test_should_say_unknown_when_the_package_is_imported_but_the_named_function_is_not_seen(tmp_path):
    finding = dep("orjson", "requirements.txt", **SYMBOLS)

    got = ask(tmp_path, {**REQ, "app/main.py": "import orjson\nx = orjson.dumps(1)\n"}, finding)

    assert got["status"] == "unknown" and "no use of orjson.loads" in got["reason"]
    assert got["evidence"]["line"] == 1 and "reachable" not in finding


def test_should_not_count_a_use_in_test_code_as_a_use(tmp_path):
    files = {
        **REQ,
        "app/main.py": "import requests\n",
        "tests/test_a.py": "import orjson\norjson.loads(b'1')\n",
    }
    finding = dep("orjson", "requirements.txt", **SYMBOLS)

    assert ask(tmp_path, files, finding)["status"] == "not_found" and "reachable" not in finding


def test_should_never_set_reachable_from_an_import_alone(tmp_path):
    finding = dep("PyYAML", "requirements.txt")

    ask(tmp_path, {**REQ, "app/main.py": "import yaml\n"}, finding)

    assert "reachable" not in finding  # "your code calls the vulnerable function" would be a claim too far


COMPILED = """\
flask==2.0
    # via -r requirements.in
jinja2==3.0
    # via flask
markupsafe==2.0
    # via
    #   jinja2
    #   werkzeug
"""


@pytest.mark.parametrize(
    ("package", "status"), [("flask", "not_found"), ("jinja2", "unknown"), ("markupsafe", "unknown")]
)
def test_should_say_unknown_for_a_package_another_package_pulled_in(tmp_path, package, status):
    got = ask(
        tmp_path,
        {"requirements.txt": COMPILED, "app/main.py": "import os\n"},
        dep(package, "requirements.txt"),
    )

    assert got["status"] == status
    if status == "unknown":
        assert "another package needs it" in got["reason"]


def test_should_say_reachable_when_a_pulled_in_package_is_imported_directly(tmp_path):
    files = {"requirements.txt": COMPILED, "app/main.py": "import jinja2\n"}

    assert ask(tmp_path, files, dep("jinja2", "requirements.txt"))["status"] == "reachable"


def test_should_say_unknown_for_a_locked_package_the_project_does_not_declare(tmp_path):
    files = {
        "pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "^2"\n',
        "poetry.lock": "",
        "app/main.py": "import os\n",
    }

    assert ask(tmp_path, files, dep("urllib3", "poetry.lock"))["status"] == "unknown"
    assert ask(tmp_path, files, dep("requests", "poetry.lock"))["status"] == "not_found"


def test_should_say_unknown_when_no_dependency_file_could_be_read(tmp_path):
    files = {"pyproject.toml": "this is [not toml\n", "app/main.py": "import os\n"}

    got = ask(tmp_path, files, dep("requests", "poetry.lock"))

    assert got["status"] == "unknown" and "could not be read" in got["reason"]


def test_should_mask_a_secret_on_the_evidence_line(tmp_path):
    line = 'import yaml; password = "hunter2-very-secret-value"  # x@example.com\n'

    got = ask(tmp_path, {**REQ, "app/main.py": line}, dep("PyYAML", "requirements.txt"))

    assert "x@example.com" not in got["evidence"]["text"]
