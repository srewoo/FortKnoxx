"""API descriptions are found wherever a repository keeps them."""

from __future__ import annotations

import json

import pytest

from services.api_specs import repository_operations, spec_operations

SPEC = "openapi: 3.0.1\nservers:\n  - url: https://x.io/api/v1/\npaths:\n  /users/{id}:\n    get: {}\n    x-note: a\n"


@pytest.mark.parametrize("place", ["openapi.yml", "specs/openapi3.yml", "docs/api/users.yaml"])
def test_found_in_any_folder(tmp_path, place):
    target = tmp_path / place
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(SPEC)
    assert repository_operations(str(tmp_path)) == [("GET", "/api/v1/users/{id}")]


def test_json_and_swagger_2(tmp_path):
    doc = {"swagger": "2.0", "basePath": "/v2", "paths": {"/pets": {"post": {}}}}
    (tmp_path / "pets.json").write_text(json.dumps(doc))
    assert repository_operations(str(tmp_path)) == [("POST", "/v2/pets")]


@pytest.mark.parametrize(
    ("place", "text"),
    [
        ("node_modules/x/openapi.yml", SPEC),
        ("tests/openapi.yml", SPEC),
        ("compose.yml", "services:\n  openapi:\n    image: x\n"),
        ("broken.yml", "openapi: 3.0.0\npaths: [\n"),
        ("list.yml", "openapi: 3.0.0\npaths:\n  - a\n"),
    ],
)
def test_everything_else_is_ignored(tmp_path, place, text):
    target = tmp_path / place
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    assert repository_operations(str(tmp_path)) == []


@pytest.mark.parametrize(
    "servers", [[], [{"url": "https://{tenant}.x.io/{v}"}], [{"url": "/"}], ["bad"], None]
)
def test_unusable_server_addresses(servers):
    assert spec_operations({"servers": servers, "paths": {"/a": {"get": {}}}}) == [("GET", "/a")]
