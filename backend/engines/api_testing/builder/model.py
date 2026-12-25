"""What every source of request shapes turns into, and what comes out of the builder."""

from __future__ import annotations

import json
from collections.abc import Mapping
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator


class Source(StrEnum):
    """Where a shape came from, most trusted first."""

    OVERRIDE = "override"
    SPEC = "spec"
    TRAFFIC = "traffic"
    SEED = "seed"
    OBSERVED = "observed"
    GENERIC = "generic"


class ValueSource(StrEnum):
    """Where one value in a request came from."""

    CURRENT = "current"  # the object already held it
    OVERRIDE = "override"
    REFERENCE = "reference"  # an id of an object this scan may name
    CONST = "const"
    EXAMPLE = "example"
    DEFAULT = "default"
    ENUM = "enum"
    SYNTHESISED = "synthesised"
    CHECK = "check"  # set on purpose by the access check
    GENERIC = "generic"


class NotRunReason(StrEnum):
    NO_SHAPE = "no_shape"
    NO_CHECK_FOR_ROUTE = "no_check_for_route"
    PRODUCTION_TARGET = "production_target"
    SIDE_EFFECT_NAME = "side_effect_name"
    EXCLUDED_BY_USER = "excluded_by_user"
    UNSUPPORTED_CONTENT_TYPE = "unsupported_content_type"
    UNSUPPORTED_PARAMETER = "unsupported_parameter"
    UNSATISFIABLE_CONSTRAINT = "unsatisfiable_constraint"
    UNRESOLVED_DEPENDENCY = "unresolved_dependency"
    PARENT_NOT_DELETABLE = "parent_not_deletable"
    REJECTED_BY_VALIDATION = "rejected_by_validation"
    NOT_AUTHORISED = "not_authorised"
    SERVER_ERROR = "server_error"
    NO_RESPONSE = "no_response"
    NOT_PERSISTED = "not_persisted"
    NO_MUTABLE_FIELD = "no_mutable_field"
    BUDGET = "budget"
    REDIRECTED = "redirected"  # a 3xx: it may or may not have happened


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ParamShape(_Model):
    name: str
    location: Literal["path", "query"]
    required: bool = False
    schema_: dict[str, Any] = Field(default_factory=dict)
    style: str = "form"
    explode: bool = True
    example: Any = None


class BodyShape(_Model):
    content_type: str
    schema_: dict[str, Any] = Field(default_factory=dict)
    encoding: dict[str, str] = Field(default_factory=dict)  # part name to its content type
    examples: list[Any] = Field(default_factory=list)


class OperationShape(_Model):
    method: str
    template: str
    params: list[ParamShape] = Field(default_factory=list)
    body: BodyShape | None = None
    other_bodies: list[BodyShape] = Field(default_factory=list)  # to try after a 415
    source: Source
    notes: list[str] = Field(default_factory=list)
    # Set when the description itself says no request can be built from it.
    blocker: NotRunReason | None = None
    blocker_fields: list[str] = Field(default_factory=list)


class PreparedRequest(_Model):
    method: str
    url: str
    content_type: str | None = None
    json_body: Any = None
    content: bytes | None = None
    value_sources: dict[str, ValueSource] = Field(default_factory=dict)
    shape_source: Source
    created_parents: list[str] = Field(default_factory=list)


class NotRun(_Model):
    """A request that was not built or not accepted. Never to be reported as passed."""

    method: str
    template: str
    reason: NotRunReason
    status: int | None = None  # HTTP status, when the application answered
    message: str = Field(default="", max_length=300)  # already scrubbed of values
    fields: list[str] = Field(default_factory=list)
    source: Source | None = None
    attempts: int = 0


class Change(_Model):
    """What an update writes, and how the owner can tell that it was written."""

    values: dict[str, Any] = Field(min_length=1)
    marker: str | None = None  # text to look for; without one the fields are compared

    def shows(self, obj: Mapping[str, Any], text: str) -> bool:
        """``obj``: the object read back; ``text``: the whole response it came in."""
        if self.marker is not None:
            return self.marker in text
        return all(name in obj and _same(obj[name], value) for name, value in self.values.items())


def _same(stored: Any, sent: Any) -> bool:
    # Python says True == 1; a server that stored 1 for true has not been shown to store what was sent.
    if isinstance(stored, bool) or isinstance(sent, bool):
        return type(stored) is type(sent) and stored == sent
    return bool(stored == sent)


MAX_OVERRIDE_BYTES = 64 * 1024


class Override(_Model):
    """What a user says about one route. ``body`` and ``params`` are stored encrypted."""

    method: Literal["POST", "PUT", "PATCH", "DELETE"]
    template: str = Field(min_length=1, max_length=2000, pattern=r"^/")
    body: dict[str, Any] | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    excluded: bool = False
    allow_side_effect: bool = False
    allow_unremovable: bool = False

    @field_validator("method", mode="before")
    @classmethod
    def _upper(cls, value: Any) -> Any:
        return value.upper() if isinstance(value, str) else value

    @field_validator("params")
    @classmethod
    def _bounded(cls, value: dict[str, Any], info: ValidationInfo) -> dict[str, Any]:
        if len(json.dumps([info.data.get("body"), value])) > MAX_OVERRIDE_BYTES:
            raise ValueError("an override is limited to 64 KiB")
        return value

    @field_validator("body")
    @classmethod
    def _body_bounded(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is not None and len(json.dumps(value)) > MAX_OVERRIDE_BYTES:
            raise ValueError("an override is limited to 64 KiB")
        return value


class AttemptRecord(_Model):
    """Whether a valid request was built for one operation of one scan."""

    method: str
    template: str
    status_kind: Literal["built", "not_run"]
    reason: NotRunReason | None = None
    http_status: int | None = None
    message: str = Field(default="", max_length=300)  # already scrubbed of values
    fields: list[str] = Field(default_factory=list)
    source: Source | None = None
    attempts: int = 0
