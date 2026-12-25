"""Stored shapes, user overrides and attempt records."""

from __future__ import annotations

import asyncio
import json

import pytest
from cryptography.fernet import Fernet

from auth.principal import Principal, UserRole
from db_client.tenant_scope import TenantDatabase
from engines.api_testing.builder.model import (
    AttemptRecord,
    BodyShape,
    NotRunReason,
    OperationShape,
    Override,
    Source,
)
from engines.api_testing.credential_store import CredentialStoreUnavailable, FernetCipher
from engines.api_testing.ingest import import_routes, parse_har
from services import request_shapes as store
from tests.api.memdb import MemDB

HOSTS = {"shop.example.com"}


def shape(template="/api/a", source=Source.SPEC, **body):
    schema = {"type": "object", "properties": {"$ref.weird": {"type": "string"}}} | body
    return OperationShape(method="POST", template=template, source=source,
                          body=BodyShape(content_type="application/json", schema_=schema))  # fmt: skip


@pytest.fixture
def cipher(monkeypatch):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", Fernet.generate_key().decode())
    return FernetCipher()


def run(coro):
    return asyncio.run(coro)


def test_should_store_a_schema_as_a_string_and_read_it_back():
    db = MemDB()
    run(store.save_shapes(db, "r1", Source.SPEC, [shape()]))
    (doc,) = db.api_request_shapes.docs
    assert isinstance(doc["shape_json"], str) and doc["repo_id"] == "r1"
    assert run(store.load_shapes(db, "r1")) == [shape()]
    assert run(store.load_shapes(db, "r2")) == []


def test_should_replace_only_the_same_source_of_the_same_repository():
    db = MemDB()
    run(store.save_shapes(db, "r1", Source.SPEC, [shape("/old")]))
    run(store.save_shapes(db, "r1", Source.SEED, [shape("/seed", Source.SEED)]))
    run(store.save_shapes(db, "r2", Source.SPEC, [shape("/other")]))
    run(store.save_shapes(db, "r1", Source.SPEC, [shape("/new")]))
    assert {s.template for s in run(store.load_shapes(db, "r1"))} == {"/new", "/seed"}
    assert [s.template for s in run(store.load_shapes(db, "r2"))] == ["/other"]


def test_should_skip_a_stored_shape_that_no_longer_parses(caplog):
    db = MemDB()
    run(db.api_request_shapes.insert_one({"repo_id": "r1", "shape_json": '{"nope": 1}'}))
    assert run(store.load_shapes(db, "r1")) == [] and "stored request shape" in caplog.text


def test_should_store_spec_and_seed_shapes_of_a_checkout(tmp_path):
    spec = {"openapi": "3.0.0", "paths": {"/api/a": {"post": {"requestBody": {"content": {
        "application/json": {"schema": {"type": "object"}}}}}}}}  # fmt: skip
    (tmp_path / "openapi.json").write_text(json.dumps(spec))
    (tmp_path / "app.py").write_text(
        "from flask import Flask, request\napp = Flask(__name__)\n"
        '@app.route("/api/b", methods=["POST"])\ndef b():\n    return request.json["x"]\n'
    )
    db = MemDB()
    assert run(store.refresh_code_shapes(db, "r1", str(tmp_path))) == {"spec_shapes": 1, "seed_shapes": 1}
    assert {(s.source, s.template) for s in run(store.load_shapes(db, "r1"))} == {
        (Source.SPEC, "/api/a"), (Source.SEED, "/api/b")}  # fmt: skip


def _har(body):
    request = {"method": "POST", "url": "https://shop.example.com/api/a", "headers": [],
               "postData": {"mimeType": "application/json", "text": json.dumps(body)}}  # fmt: skip
    return parse_har({"log": {"entries": [{"request": request, "response": {"status": 201}}]}}, HOSTS)


def test_should_store_traffic_shapes_at_import_and_merge_them():
    db = MemDB()
    first = run(import_routes(db, "r1", _har({"name": "Secret-Name", "note": "n"}), "har"))
    run(import_routes(db, "r1", _har({"name": "Other-Name"}), "har"))
    (stored,) = run(store.load_shapes(db, "r1"))
    assert first["request_shapes"] == 1 and stored.source is Source.TRAFFIC
    assert stored.body.schema_["required"] == ["name"]
    assert "Secret-Name" not in json.dumps(db.api_request_shapes.docs)


def test_should_keep_the_route_import_and_say_so_when_shapes_cannot_be_stored(monkeypatch):
    async def broken(*_):
        raise RuntimeError("database gone")

    monkeypatch.setattr(store, "merge_traffic", broken)
    db = MemDB()
    result = run(import_routes(db, "r1", _har({"a": 1}), "har"))
    assert result["routes"] == 1 and db.api_imported_routes.docs
    assert result["request_shapes"] is None and "not stored" in result["request_shapes_error"]


def override(**changes):
    fields = {"method": "post", "template": "/api/a/{project_id}", "body": {"email": "real@corp.example"},
              "params": {"tenant": "acme-77"}, "allow_side_effect": True} | changes  # fmt: skip
    return Override(**fields)


def test_should_encrypt_override_values(cipher):
    db = MemDB()
    run(store.save_override(db, "r1", override(), "u1", cipher))
    stored = json.dumps(db.api_request_overrides.docs, default=str)
    assert "real@corp.example" not in stored and "acme-77" not in stored
    loaded = run(store.load_overrides(db, "r1", cipher))["POST", "/api/a/{id}"]
    assert loaded.body == {"email": "real@corp.example"} and loaded.allow_side_effect
    (view,) = run(store.override_views(db, "r1"))
    assert view["body_fields"] == ["email"] and view["param_fields"] == ["tenant"]
    assert "body" not in view and "blob" not in view
    assert run(store.load_overrides(db, "r2", cipher)) == {}


def test_should_replace_an_override_for_the_same_route_under_another_parameter_name(cipher):
    db = MemDB()
    run(store.save_override(db, "r1", override(), "u1", cipher))
    run(store.save_override(db, "r1", override(template="/api/a/{id}", body={"x": 1}), "u2", cipher))
    assert len(db.api_request_overrides.docs) == 1
    assert run(store.load_overrides(db, "r1", cipher))["POST", "/api/a/{id}"].body == {"x": 1}


def test_should_refuse_to_store_values_without_a_key():
    db = MemDB()
    with pytest.raises(CredentialStoreUnavailable):
        run(store.save_override(db, "r1", override(), "u1", None))
    assert db.api_request_overrides.docs == []
    flags = override(body=None, params={}, allow_side_effect=False, excluded=True)
    run(store.save_override(db, "r1", flags, "u1", None))
    assert run(store.load_overrides(db, "r1", None))["POST", "/api/a/{id}"].excluded


def test_should_keep_exclusions_and_drop_permissions_when_values_cannot_be_read(cipher, caplog):
    db = MemDB()
    run(store.save_override(db, "r1", override(excluded=True, allow_unremovable=True), "u1", cipher))
    loaded = run(store.load_overrides(db, "r1", None))["POST", "/api/a/{id}"]
    assert loaded.excluded and loaded.body is None
    assert not loaded.allow_side_effect and not loaded.allow_unremovable
    assert "could not be read" in caplog.text


@pytest.mark.parametrize("changes", [
    {"surprise": 1}, {"body": {"a": "x" * 70_000}}, {"method": "GET"}, {"template": "api/a"},
])  # fmt: skip
def test_should_refuse_a_bad_override(changes):
    with pytest.raises(ValueError):
        override(**changes)


def record(template="/api/a", kind="not_run", **changes):
    fields = {"method": "POST", "template": template, "status_kind": kind, "source": Source.SPEC} | changes
    if kind == "not_run":
        fields.setdefault("reason", NotRunReason.REJECTED_BY_VALIDATION)
    return AttemptRecord(**fields)


def test_should_keep_one_row_per_operation_and_prefer_built():
    db = MemDB()
    run(store.record_attempts(db, "r1", "s1", [record(), record(kind="built"), record()]))
    run(store.record_attempts(db, "r1", "s1", [record()]))
    rows, cursor, totals = run(store.list_attempts(db, "r1", "s1"))
    assert [r["status"] for r in rows] == ["built"] and cursor is None
    assert totals == {"built": 1, "not_run": 0}
    assert db.api_request_attempts.docs[0]["at"].tzinfo is not None  # a date, for the TTL index


def test_should_page_attempts_and_keep_scans_and_repositories_apart():
    db = MemDB()
    run(store.record_attempts(db, "r1", "s1", [record(f"/api/{n}") for n in "cab"]))
    run(store.record_attempts(db, "r2", "s1", [record("/api/other")]))
    first, cursor, totals = run(store.list_attempts(db, "r1", "s1", limit=2))
    second, last, _ = run(store.list_attempts(db, "r1", "s1", cursor=cursor, limit=2))
    assert [r["template"] for r in first + second] == ["/api/a", "/api/b", "/api/c"]
    assert last is None and totals == {"built": 0, "not_run": 3}


def test_should_scope_the_new_collections_to_the_callers_repositories():
    raw = MemDB()
    run(store.save_shapes(raw, "r1", Source.SPEC, [shape()]))
    raw.api_request_shapes.docs[0]["tenant_id"] = "t1"
    outsider = Principal(token_id="t", tenant_id="t1", role=UserRole.DEVELOPER, repo_ids=frozenset({"r2"}))
    assert run(store.load_shapes(TenantDatabase(raw, outsider), "r1")) == []


def test_should_remove_everything_stored_about_one_repository_only():
    db = MemDB()
    for repo in ("r1", "r2"):
        run(store.save_shapes(db, repo, Source.SPEC, [shape()]))
        run(store.save_override(db, repo, Override(method="POST", template="/api/a"), "u", None))
        run(store.record_attempts(db, repo, "s1", [record("/api/a")]))
    run(store.delete_request_data(db, "r1"))
    for collection in (store.SHAPES, store.OVERRIDES, store.ATTEMPTS):
        assert [d["repo_id"] for d in db[collection].docs] == ["r2"]


def test_should_index_every_new_collection_and_expire_attempts():
    from engines.api_testing.indexes import INDEXES

    for collection in (store.SHAPES, store.OVERRIDES, store.ATTEMPTS):
        assert INDEXES[collection][0][0][0] == ("repo_id", 1)
    assert ([("at", 1)], {"expireAfterSeconds": 7_776_000}) in INDEXES[store.ATTEMPTS]
