"""The shared models, and the generic factory that keeps today's requests."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from engines.api_testing.builder import (
    GENERIC,
    Change,
    NotRun,
    NotRunReason,
    OperationShape,
    PreparedRequest,
    Source,
    ValueSource,
)
from engines.specialized.write_access_probe import _BENIGN
from tests.api_testing.fake_strict_app import BASE, StrictApp

A = {"Authorization": "Bearer tA"}


def test_reasons_are_the_ones_the_design_names():
    assert {r.value for r in NotRunReason} == {
        "no_shape", "no_check_for_route", "production_target", "side_effect_name", "excluded_by_user",
        "unsupported_content_type", "unsupported_parameter", "unsatisfiable_constraint",
        "unresolved_dependency", "parent_not_deletable", "rejected_by_validation", "not_authorised",
        "server_error", "no_response", "not_persisted", "no_mutable_field", "budget", "redirected",
    }  # fmt: skip
    assert [s.value for s in Source] == ["override", "spec", "traffic", "seed", "observed", "generic"]


def test_shape_survives_storage_as_a_string():
    shape = OperationShape(
        method="POST",
        template="/a",
        source=Source.SPEC,
        body={"content_type": "application/json", "schema_": {"properties": {"a.b": {"type": "string"}}}},
    )
    assert OperationShape.model_validate_json(shape.model_dump_json()) == shape


def test_unknown_fields_are_refused():
    with pytest.raises(ValidationError):
        OperationShape(method="POST", template="/a", source=Source.SPEC, headers={"X": "1"})
    with pytest.raises(ValidationError):
        NotRun(method="POST", template="/a", reason="safe")


@pytest.mark.asyncio
async def test_generic_create_is_todays_body():
    made = await GENERIC.create("http://h/api/Notes/", None, extra={"UserId": "7"})
    assert isinstance(made, PreparedRequest)
    assert (made.method, made.url) == ("POST", "http://h/api/Notes")
    assert made.json_body == {**_BENIGN, "UserId": "7"}
    assert made.shape_source is Source.GENERIC
    assert made.value_sources["comment"] is ValueSource.GENERIC
    assert made.value_sources["UserId"] is ValueSource.CHECK


@pytest.mark.asyncio
async def test_generic_update_marks_every_text_field_and_keeps_numbers():
    change = GENERIC.change_for("PUT", "http://h/api/Notes/1", None)
    assert isinstance(change, Change) and change.marker and change.marker.startswith("fkx-")
    made = await GENERIC.update("PUT", "http://h/api/Notes/1", None, None, change)
    assert made.json_body == {k: change.marker if isinstance(v, str) else v for k, v in _BENIGN.items()}
    assert (made.method, made.url) == ("PUT", "http://h/api/Notes/1")
    assert change.shows({}, f'{{"comment": "{change.marker}"}}') and not change.shows({}, "{}")


@pytest.mark.parametrize(
    ("value", "stored", "seen"),
    [(2, 2, True), (2, "2", False), (True, 1, False), (False, False, True), ("b", None, False)],
)
def test_a_change_without_a_marker_is_read_back_by_equality(value, stored, seen):
    assert Change(values={"f": value}).shows({"f": stored}, "") is seen


def test_a_change_must_change_something():
    with pytest.raises(ValidationError):
        Change(values={})
    assert Change(values={"a": 1}).shows({}, "") is False


@pytest.mark.asyncio
async def test_strict_app_refuses_todays_generic_body():
    app = StrictApp()
    made = await GENERIC.create(f"{BASE}/api/projects", None)
    async with app.client() as client:
        refused = await client.post(made.url, json=made.json_body, headers=A)
    assert refused.status_code == 422 and app.rows["projects"] == {}


@pytest.mark.asyncio
@pytest.mark.parametrize(("flaws", "status"), [((), 403), (("bola_put",), 200)])
async def test_strict_app_flaws_are_switches(flaws, status):
    body = {"name": "abc", "visibility": "team", "settings": {"colour": "red"}, "contact": "a@example.com"}
    async with StrictApp(*flaws).client() as client:
        rid = (await client.post("/api/projects", json=body, headers=A)).json()["data"]["id"]
        other = await client.put(f"/api/projects/{rid}", json=body, headers={"Authorization": "Bearer tB"})
    assert other.status_code == status
