"""The legitimate request: sent, repaired within a budget, and reported honestly."""

from __future__ import annotations

import json
import re

import httpx
import pytest

from engines.api_testing.builder.factory import GENERIC
from engines.api_testing.builder.generate import Inputs
from engines.api_testing.builder.model import (
    BodyShape,
    NotRun,
    NotRunReason,
    OperationShape,
    ParamShape,
    Source,
)
from engines.api_testing.builder.openapi import parse_spec
from engines.api_testing.builder.send import Accepted, Budget, Sender
from engines.api_testing.identities import Identity, IdentitySession
from engines.api_testing.recipes import AuthMaterial
from tests.api_testing.fake_strict_app import BASE, StrictApp


def session(client, token="tA", name="a"):
    material = AuthMaterial(headers={"Authorization": f"Bearer {token}"})
    return IdentitySession(Identity(name=name, static_material=material), client)


def shape(template="/api/a", method="POST", source=Source.SPEC, body="application/json", **schema):
    built = BodyShape(content_type=body, schema_={"type": "object"} | schema) if body else None
    params = [ParamShape(name=n, location="path", required=True, style="simple") for n in
              re.findall(r"\{([^}]+)\}", template)]  # fmt: skip
    return OperationShape(method=method, template=template, source=source, body=built, params=params)


class Scripted:
    """Answers each request with the next entry: a status, ``(status, json)`` or an exception."""

    def __init__(self, *answers):
        self.answers, self.requests = list(answers), []

    def __call__(self, request):
        self.requests.append(request)
        answer = self.answers[min(len(self.requests), len(self.answers)) - 1]
        if isinstance(answer, Exception):
            raise answer
        status, body = answer if isinstance(answer, tuple) else (answer, {"id": 1})
        return httpx.Response(status, json=body)

    def body(self, at):
        return json.loads(self.requests[at].content)


async def establish(answers, *args, sender=None, **kwargs):
    script = Scripted(*answers)
    sender = sender or Sender("http://app.test")
    async with httpx.AsyncClient(transport=httpx.MockTransport(script)) as client:
        result = await sender.establish(args[0] if args else shape(), session(client), **kwargs)
    return result, script, sender


NAMES_TITLE = (422, {"detail": [{"loc": ["body", "title"], "msg": "Field required"}]})
OPTIONAL = {"properties": {"title": {"type": "string"}, "note": {"type": "string"}}}


@pytest.mark.asyncio
async def test_should_accept_a_first_attempt_and_record_it():
    result, script, sender = await establish([201])
    assert isinstance(result, Accepted) and result.created_id == "1" and result.attempts == 1
    assert result.request.shape_source is Source.SPEC and result.step.status == 201
    assert [r.status_kind for r in sender.records] == ["built"]


@pytest.mark.asyncio
async def test_should_add_the_field_a_rejection_names():
    result, script, _ = await establish([NAMES_TITLE, 201], shape(**OPTIONAL))
    assert isinstance(result, Accepted) and result.attempts == 2
    assert script.body(0) == {} and set(script.body(1)) == {"title"}


@pytest.mark.asyncio
async def test_should_add_a_field_the_shape_did_not_know():
    result, script, _ = await establish([NAMES_TITLE, 201], shape(source=Source.TRAFFIC))
    assert isinstance(result, Accepted) and set(script.body(1)) == {"title"}


@pytest.mark.asyncio
async def test_should_send_every_writable_field_after_a_rejection_that_names_nothing():
    result, script, _ = await establish([400, 201], shape(**OPTIONAL))
    assert isinstance(result, Accepted) and set(script.body(1)) == {"title", "note"}


@pytest.mark.asyncio
async def test_should_never_add_a_right_the_target_asks_for():
    asks = (422, {"detail": [{"loc": ["body", "role"], "msg": "Field required"}]})
    result, script, _ = await establish([asks], shape(**OPTIONAL))
    assert isinstance(result, NotRun) and all("role" not in r.content.decode() for r in script.requests)


@pytest.mark.asyncio
async def test_should_stop_after_three_attempts_and_report_what_was_said():
    answers = [(422, {"detail": [{"loc": ["body", f"f{n}"], "msg": "Field required"}]}) for n in range(6)]
    result, script, sender = await establish(answers)
    assert isinstance(result, NotRun) and result.reason is NotRunReason.REJECTED_BY_VALIDATION
    assert len(script.requests) == 3 and result.attempts == 3 and result.status == 422
    assert result.fields == ["f2"] and result.message == "f2: Field required"
    assert sender.records[0].status_kind == "not_run"


@pytest.mark.asyncio
async def test_should_try_the_generic_body_last():
    generic = await GENERIC.create("http://app.test/api/a", None)
    result, script, _ = await establish([400, 400, 201], shape(**OPTIONAL), generic=generic)
    assert isinstance(result, Accepted) and result.request.shape_source is Source.GENERIC
    assert script.body(2)["comment"] == "fortknoxx-probe" and result.attempts == 3


@pytest.mark.asyncio
async def test_should_move_to_the_next_source_when_a_shape_is_exhausted():
    seeded = shape(source=Source.SEED, properties={"q": {"type": "string"}}, required=["q"])
    result, script, _ = await establish([400, 201], fallbacks=[seeded])
    assert isinstance(result, Accepted) and result.request.shape_source is Source.SEED


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "reason"),
    [(401, "not_authorised"), (403, "not_authorised"), (429, "budget")],
)
async def test_should_stop_at_once_without_even_the_generic_body(status, reason):
    generic = await GENERIC.create("http://app.test/api/a", None)
    result, script, _ = await establish([status], generic=generic)
    assert result.reason == reason and len(script.requests) == 1


@pytest.mark.asyncio
async def test_should_report_no_response_and_that_something_may_be_left():
    result, script, sender = await establish([httpx.ConnectTimeout("slow")])
    assert result.reason is NotRunReason.NO_RESPONSE and result.status is None
    assert sender.possibly_left == ["http://app.test/api/a"] and len(script.requests) == 1


@pytest.mark.asyncio
async def test_should_list_a_create_that_returned_no_id_as_possibly_left():
    result, _, sender = await establish([(201, {"message": "ok"})])
    assert isinstance(result, Accepted) and result.created_id is None
    assert sender.possibly_left == ["http://app.test/api/a"]


@pytest.mark.asyncio
async def test_should_retry_a_server_error_once_without_optional_fields():
    result, script, sender = await establish([400, 500, 201], shape(**OPTIONAL))
    assert isinstance(result, Accepted) and script.body(2) == {}
    assert sender.possibly_left == ["http://app.test/api/a"]
    failed, script, _ = await establish([500], shape(**OPTIONAL))
    assert failed.reason is NotRunReason.SERVER_ERROR and len(script.requests) == 1


@pytest.mark.asyncio
async def test_should_retry_a_conflict_once_with_fresh_values():
    wanted = {"properties": {"title": {"type": "string"}}, "required": ["title"]}
    result, script, _ = await establish([409, 201], shape(**wanted))
    assert isinstance(result, Accepted) and script.body(0) != script.body(1)


@pytest.mark.asyncio
async def test_should_try_the_next_content_type_after_a_415():
    both = shape()
    form = BodyShape(
        content_type="application/x-www-form-urlencoded",
        schema_={"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]},
    )
    both = both.model_copy(update={"other_bodies": [form]})
    result, script, _ = await establish([415, 201], both)
    assert isinstance(result, Accepted)
    assert script.requests[1].headers["content-type"] == "application/x-www-form-urlencoded"


@pytest.mark.asyncio
async def test_should_call_a_missing_parent_a_dependency():
    nested = shape("/api/a/{id}/b")
    result, script, _ = await establish([404], nested, inputs=Inputs(param_references={"id": "9"}))
    assert result.reason is NotRunReason.UNRESOLVED_DEPENDENCY and len(script.requests) == 1


@pytest.mark.asyncio
async def test_should_not_send_what_cannot_be_built():
    result, script, _ = await establish([201], shape("/api/a/{id}/b"))
    assert result.reason is NotRunReason.UNRESOLVED_DEPENDENCY and script.requests == []


@pytest.mark.asyncio
async def test_should_go_straight_to_what_worked_before_for_the_same_role():
    _, _, sender = await establish([NAMES_TITLE, 201], shape(**OPTIONAL))
    result, script, _ = await establish([201], shape(**OPTIONAL), sender=sender)
    assert result.attempts == 1 and set(script.body(0)) == {"title"}


@pytest.mark.asyncio
async def test_should_stop_building_when_the_scan_budget_is_spent_but_keep_the_generic_attempt():
    generic = await GENERIC.create("http://app.test/api/a", None)
    result, script, _ = await establish([201], sender=Sender("http://app.test", Budget(0)), generic=generic)
    assert isinstance(result, Accepted) and result.request.shape_source is Source.GENERIC
    refused, script, _ = await establish([201], sender=Sender("http://app.test", Budget(0)))
    assert refused.reason is NotRunReason.BUDGET and script.requests == []


@pytest.mark.asyncio
async def test_should_report_a_write_that_did_not_persist():
    async def unchanged(request, response):
        return False

    result, _, sender = await establish([200], shape(method="PATCH"), confirm=unchanged)
    assert result.reason is NotRunReason.NOT_PERSISTED and sender.records[0].status_kind == "not_run"


@pytest.mark.asyncio
async def test_should_keep_sent_values_out_of_the_message():
    echo = (400, {"error": "Zebra-Holdings is taken"})
    result, _, _ = await establish([echo], inputs=Inputs(override={"title": "Zebra-Holdings"}))
    assert "Zebra" not in result.message and "is taken" in result.message


@pytest.mark.asyncio
async def test_should_be_accepted_by_a_real_validator_after_reading_its_422():
    app = StrictApp()
    (spec,) = (
        s for s in parse_spec(app.app.openapi()) if (s.method, s.template) == ("POST", "/api/projects")
    )
    bare = shape(
        "/api/projects", source=Source.SEED, properties={"name": {"type": "string"}}, required=["name"]
    )
    async with app.client() as client:
        first = await Sender(BASE).establish(bare, session(client))
        second = await Sender(BASE).establish(spec, session(client))
    # The seed shape learns the missing names, but not their types: it stays refused and says so.
    assert isinstance(first, NotRun) and first.status == 422 and first.attempts >= 2
    assert isinstance(second, Accepted) and second.created_id


@pytest.mark.asyncio
async def test_should_not_spend_an_attempt_on_the_same_body_again():
    result, script, _ = await establish([400, 201], shape(**OPTIONAL | {"required": ["title", "note"]}))
    assert isinstance(result, NotRun) and len(script.requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["sendEmail", "notify_all", "amount", "email", "delivery_address"])
async def test_should_not_add_a_field_that_would_do_something_because_the_target_asks(name):
    asks = (422, {"detail": [{"loc": ["body", name], "msg": "Field required"}]})
    result, script, _ = await establish([asks, 201], shape(**OPTIONAL))
    assert all(name not in r.content.decode() for r in script.requests)
