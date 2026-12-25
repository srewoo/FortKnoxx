"""Provider-neutral shapes for a tool-calling conversation.

WHY: ``LLMOrchestrator.generate_completion`` returns a string, which cannot
drive a loop where the model asks for work and reads the result. These types
are the one vocabulary the loop, the provider adapters and the tools share, so
a conversation can move between providers (failover) without being rewritten.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict


class ToolArgs(BaseModel):
    """Base for tool arguments: unknown fields are rejected, not ignored."""

    model_config = ConfigDict(extra="forbid")


class ToolError(Exception):
    """A tool refused or could not do the work; the message is shown to the model.

    Raise this for operational outcomes (out of scope, unknown id, limit
    reached). Any other exception is a bug: it is logged with its stack and the
    model sees only a generic failure.
    """


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    args_model: type[ToolArgs]
    handler: Callable[[Any], Awaitable[Any]]

    def input_schema(self) -> dict[str, Any]:
        schema = self.args_model.model_json_schema()
        schema.pop("title", None)
        return schema


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    # Set when the provider returned arguments that were not a JSON object.
    parse_error: str = ""


@dataclass(frozen=True)
class ToolResult:
    call_id: str
    name: str
    content: str
    is_error: bool = False


@dataclass(frozen=True)
class Message:
    """One conversation entry. ``tool`` entries carry results, not text."""

    role: Literal["user", "assistant", "tool"]
    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    results: tuple[ToolResult, ...] = ()


@dataclass(frozen=True)
class ModelTurn:
    """One reply from a model, with what it cost."""

    text: str
    tool_calls: tuple[ToolCall, ...]
    input_tokens: int
    output_tokens: int
    model: str
    provider: str
    # The reply hit the output limit: tool calls in it may be incomplete.
    truncated: bool = False


class ModelCaller(Protocol):
    async def __call__(
        self,
        *,
        system: str,
        messages: list[Message],
        tools: list[ToolSpec],
        max_output_tokens: int,
        allow_tools: bool = True,
    ) -> ModelTurn: ...


@dataclass
class LoopResult:
    final_text: str
    stop_reason: Literal["completed", "budget", "fail_loop"]
    ledger: dict[str, Any]
    transcript: list[Message] = field(default_factory=list)
    tool_calls: int = 0
