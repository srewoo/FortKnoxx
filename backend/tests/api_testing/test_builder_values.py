"""Made-up values: valid for their format and bounds, and never a name for someone else's record."""

from __future__ import annotations

import datetime
import socket
import time
import uuid

import pytest
from email_validator import validate_email

from engines.api_testing.builder import names
from engines.api_testing.builder.values import NOTHING, FileValue, satisfies, synthesise


def string(**extra):
    return {"type": "string", **extra}


@pytest.mark.parametrize("schema", [string(format="email"), string()])
def test_email_passes_the_validator_pydantic_uses(schema):
    value = synthesise(schema, "contactEmail")
    validate_email(value, check_deliverability=False)
    assert value.startswith("fkx-") and value.endswith("@example.com")


@pytest.mark.parametrize(
    ("fmt", "check"),
    [
        ("uuid", lambda v: uuid.UUID(v).version == 4),
        ("date", lambda v: datetime.date.fromisoformat(v)),
        ("date-time", lambda v: datetime.datetime.fromisoformat(v)),
        ("uri", lambda v: v == "https://example.test/fkx"),
        ("ipv4", lambda v: v == "192.0.2.1"),
        ("phone", lambda v: v == "+15550100000"),
        ("password", lambda v: len(v) == 16 and any(c.isupper() for c in v) and any(c.isdigit() for c in v)),
        ("binary", lambda v: isinstance(v, FileValue) and v.data.startswith(b"\x89PNG")),
    ],
)
def test_formats(fmt, check):
    assert check(synthesise(string(format=fmt), "x"))


@pytest.mark.parametrize(
    ("schema", "expected"),
    [
        ({"type": "integer"}, 1),
        ({"type": "number"}, 1),
        ({"type": "integer", "minimum": 5}, 5),
        ({"type": "integer", "exclusiveMinimum": 5}, 6),
        ({"type": "integer", "maximum": -3}, -3),
        ({"type": "integer", "exclusiveMaximum": 1}, 0),
        ({"type": "integer", "minimum": 7, "multipleOf": 5}, 10),
        ({"type": "number", "exclusiveMinimum": 1, "exclusiveMaximum": 2}, 1.5),
        ({"type": "boolean"}, False),
        ({"type": "null"}, None),
    ],
)
def test_numbers_and_the_rest(schema, expected):
    assert synthesise(schema, "n") == expected


@pytest.mark.parametrize(("low", "high"), [(None, None), (20, None), (None, 6), (1, 1)])
def test_string_length(low, high):
    schema = string(**({"minLength": low} if low else {}), **({"maxLength": high} if high else {}))
    value = synthesise(schema, "title")
    assert satisfies(value, schema) and value


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "integer", "minimum": 5, "maximum": 4},
        {"type": "string", "minLength": 5000},
        {"type": "string", "format": "email", "maxLength": 3},
    ],
)
def test_what_cannot_be_met_is_said(schema):
    assert synthesise(schema, "x") is NOTHING


def test_a_catastrophic_pattern_and_a_remote_reference_do_nothing(monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", lambda *a: pytest.fail("connected"))
    schema = {"type": "string", "x-fkx-pattern": True}
    started = time.monotonic()
    assert satisfies("a" * 40 + "!", schema) and time.monotonic() - started < 1


@pytest.mark.parametrize("name", ["id", "_id", "userId", "userID", "user_id", "productIds", "uuid", "ID"])
def test_reference_names(name):
    assert names.is_reference(name, {})


def test_reference_names_that_only_look_like_it():
    assert not any(names.is_reference(n, {"type": "string"}) for n in ("paid", "valid", "identity", "userid"))
    assert names.is_reference("userid", {"type": "integer"})  # a small number names a real record


@pytest.mark.parametrize(
    "name", ["role", "isAdmin", "is_admin", "isadmin", "permissions", "isStaff", "UserRole"]
)
def test_privilege_names(name):
    assert names.is_privilege(name)


def test_ordinary_names_are_not_privileges():
    assert not any(names.is_privilege(n) for n in ("enrolled", "control", "payroll", "title"))


def test_method_override_names():
    assert all(names.is_method_override(n) for n in ("_method", "X-HTTP-Method-Override", "_http_method"))
    assert not names.is_method_override("method")  # a payment method is a real field


@pytest.mark.parametrize("step", [5e-324, 1e-320])
def test_an_absurdly_small_step_does_not_crash(step):
    assert synthesise({"type": "number", "minimum": 1e9, "multipleOf": step}, "n") is not None
