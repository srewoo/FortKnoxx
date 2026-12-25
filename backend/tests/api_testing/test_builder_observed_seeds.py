"""Shapes from an object read back, and from the names a handler's source reads."""

from __future__ import annotations

from engines.api_testing.builder.generate import Inputs, generate
from engines.api_testing.builder.model import NotRun, Source
from engines.api_testing.builder.observed import observed_shape
from engines.api_testing.builder.seeds import seed_shapes

OBJECT = {"id": "9", "_id": "9", "uuid": "u", "createdAt": "t", "updated_at": "t", "version": 3, "etag": "e",
          "ownerId": "1", "role": "admin", "_method": "DELETE", "name": "N", "count": 2, "open": True,
          "note": None, "settings": {"id": 4, "colour": "red"}}  # fmt: skip


def test_should_drop_server_owned_and_privileged_fields():
    shape = observed_shape("PUT", "/api/a/{id}", OBJECT)
    schema = shape.body.schema_
    assert shape.source is Source.OBSERVED and [p.name for p in shape.params] == ["id"]
    assert set(schema["properties"]) == {"name", "count", "open", "note", "settings"}
    assert set(schema["properties"]["settings"]["properties"]) == {"colour"}
    assert schema["required"] == ["name", "count", "open", "settings"]


def test_should_require_nothing_of_a_patch_and_send_no_body_on_delete():
    assert observed_shape("PATCH", "/api/a/{id}", OBJECT).body.schema_["required"] == []
    assert observed_shape("DELETE", "/api/a/{id}", OBJECT).body is None


def test_should_not_carry_values_into_the_shape():
    stored = observed_shape("POST", "/api/a", {"name": "Zebra-Holdings"}).model_dump_json()
    assert "Zebra-Holdings" not in stored


def test_should_not_make_up_a_reference_seen_in_an_object():
    shape = observed_shape("POST", "/api/a", {"productId": 5, "qty": 1})
    result = generate(shape, Inputs())
    assert isinstance(result, NotRun) and result.fields == ["productId"]


APP = """
from flask import Flask, request
app = Flask(__name__)


@app.route("/api/notes", methods=["POST"])
def add():
    title = request.json.get("title")
    role = request.json.get("role")
    return {"title": title, "r": role}


@app.route("/api/notes/<note_id>", methods=["DELETE"])
def remove(note_id):
    return request.args.get("reason")


@app.route("/api/notes/<note_id>", methods=["PATCH"])
def patch(note_id):
    return request.json["title"]


@app.route("/api/notes", methods=["GET"])
def search():
    return request.args.get("q")
"""


def test_should_build_shapes_from_what_handlers_read(tmp_path):
    (tmp_path / "app.py").write_text(APP)
    shapes = {(s.method, s.template): s for s in seed_shapes(str(tmp_path))}
    assert set(shapes) == {("POST", "/api/notes"), ("DELETE", "/api/notes/{note_id}"),
                           ("PATCH", "/api/notes/{note_id}")}  # fmt: skip
    post = shapes["POST", "/api/notes"]
    assert post.source is Source.SEED
    assert post.body.schema_["properties"] == {"title": {"type": "string"}, "role": {"type": "string"}}
    assert post.body.schema_["required"] == ["title"]  # a right is never made up, so never demanded
    assert post.other_bodies[0].content_type == "application/x-www-form-urlencoded"
    assert shapes["PATCH", "/api/notes/{note_id}"].body.schema_["required"] == []
    delete = shapes["DELETE", "/api/notes/{note_id}"]
    assert delete.body is None and [(p.name, p.location) for p in delete.params] == [
        ("note_id", "path"), ("reason", "query")]  # fmt: skip


def test_should_give_no_shapes_for_a_repository_that_cannot_be_read(tmp_path):
    assert seed_shapes(str(tmp_path / "missing")) == []
