"""Provider adapters: one neutral conversation in, one ``ModelTurn`` out.

Anthropic and OpenAI are supported with their native tool calling. Gemini and
the custom endpoint are not: asking for them raises ``ToolCallingUnsupported``
rather than degrading to a text-only loop that could never call a tool.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from typing import Any

from ..model_registry import resolve_model_id, supports_temperature, uses_max_completion_tokens
from .types import Message, ModelCaller, ModelTurn, ToolCall, ToolSpec

logger = logging.getLogger(__name__)

SUPPORTED_PROVIDERS = ("anthropic", "openai")
_TEMPERATURE = 0.1  # a tool loop should plan the same way twice


class ToolCallingUnsupported(ValueError):
    """The provider has no tool-calling adapter here."""


def anthropic_messages(messages: Sequence[Message]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in messages:
        if m.role == "tool":
            blocks = [
                {
                    "type": "tool_result",
                    "tool_use_id": r.call_id,
                    "content": r.content,
                    "is_error": r.is_error,
                }
                for r in m.results
            ]
            out.append({"role": "user", "content": blocks})
        elif m.role == "assistant":
            content: list[dict[str, Any]] = [{"type": "text", "text": m.content}] if m.content else []
            content += [
                {"type": "tool_use", "id": c.id, "name": c.name, "input": c.arguments} for c in m.tool_calls
            ]
            out.append({"role": "assistant", "content": content or [{"type": "text", "text": "(no reply)"}]})
        else:
            out.append({"role": "user", "content": m.content})
    return out


def openai_messages(system: str, messages: Sequence[Message]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [{"role": "system", "content": system}] if system else []
    for m in messages:
        if m.role == "tool":
            out += [{"role": "tool", "tool_call_id": r.call_id, "content": r.content} for r in m.results]
        elif m.role == "assistant":
            entry: dict[str, Any] = {"role": "assistant", "content": m.content or None}
            if m.tool_calls:
                entry["tool_calls"] = [
                    {
                        "id": c.id,
                        "type": "function",
                        "function": {"name": c.name, "arguments": json.dumps(c.arguments)},
                    }
                    for c in m.tool_calls
                ]
            out.append(entry)
        else:
            out.append({"role": "user", "content": m.content})
    return out


async def _anthropic_turn(
    client: Any,
    model: str,
    system: str,
    messages: list[Message],
    tools: list[ToolSpec],
    max_output_tokens: int,
    allow_tools: bool,
) -> ModelTurn:
    kwargs: dict[str, Any] = {
        "model": model,
        "max_tokens": max_output_tokens,
        "system": system,
        "messages": anthropic_messages(messages),
    }
    if tools:
        kwargs["tools"] = [
            {"name": t.name, "description": t.description, "input_schema": t.input_schema()} for t in tools
        ]
        # The definitions stay (a conversation with tool calls needs them); only calling is switched off.
        if not allow_tools:
            kwargs["tool_choice"] = {"type": "none"}
    if supports_temperature(model):
        kwargs["temperature"] = _TEMPERATURE
    resp = await client.messages.create(**kwargs)
    text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
    calls = tuple(
        ToolCall(id=b.id, name=b.name, arguments=dict(b.input or {}))
        for b in resp.content
        if getattr(b, "type", "") == "tool_use"
    )
    return ModelTurn(
        text=text,
        tool_calls=calls,
        input_tokens=int(resp.usage.input_tokens or 0),
        output_tokens=int(resp.usage.output_tokens or 0),
        model=model,
        provider="anthropic",
        truncated=resp.stop_reason == "max_tokens",
    )


def _openai_tool_call(raw: Any) -> ToolCall:
    try:
        args = json.loads(raw.function.arguments or "{}")
    except ValueError as exc:
        return ToolCall(
            id=raw.id, name=raw.function.name, arguments={}, parse_error=f"arguments were not JSON: {exc}"
        )
    if not isinstance(args, dict):
        return ToolCall(
            id=raw.id, name=raw.function.name, arguments={}, parse_error="arguments were not an object"
        )
    return ToolCall(id=raw.id, name=raw.function.name, arguments=args)


async def _openai_turn(
    client: Any,
    model: str,
    system: str,
    messages: list[Message],
    tools: list[ToolSpec],
    max_output_tokens: int,
    allow_tools: bool,
) -> ModelTurn:
    kwargs: dict[str, Any] = {"model": model, "messages": openai_messages(system, messages)}
    if tools:
        kwargs["tools"] = [
            {
                "type": "function",
                "function": {"name": t.name, "description": t.description, "parameters": t.input_schema()},
            }
            for t in tools
        ]
        if not allow_tools:
            kwargs["tool_choice"] = "none"
    if supports_temperature(model):
        kwargs["temperature"] = _TEMPERATURE
    kwargs["max_completion_tokens" if uses_max_completion_tokens(model) else "max_tokens"] = max_output_tokens
    resp = await client.chat.completions.create(**kwargs)
    choice = resp.choices[0]
    usage = resp.usage
    return ModelTurn(
        text=choice.message.content or "",
        tool_calls=tuple(_openai_tool_call(c) for c in (choice.message.tool_calls or [])),
        input_tokens=int(getattr(usage, "prompt_tokens", 0) or 0),
        output_tokens=int(getattr(usage, "completion_tokens", 0) or 0),
        model=model,
        provider="openai",
        truncated=choice.finish_reason == "length",
    )


def model_caller(orchestrator: Any, candidates: Sequence[tuple[str, str | None]]) -> ModelCaller:
    """A caller over ``LLMOrchestrator`` that tries each (provider, model) in order.

    The conversation is provider-neutral, so a turn that fails on the first
    provider is retried whole on the next. The last error is raised when every
    candidate fails: a loop with no model must stop, not continue silently.
    """
    resolved = []
    for provider, model in candidates:
        name = provider.lower()
        if name not in SUPPORTED_PROVIDERS:
            raise ToolCallingUnsupported(
                f"tool calling is not available for provider {provider!r}; use one of {', '.join(SUPPORTED_PROVIDERS)}"
            )
        resolved.append((name, resolve_model_id(model, name)))
    if not resolved:
        raise ToolCallingUnsupported("no provider was given for the tool loop")

    async def call(
        *,
        system: str,
        messages: list[Message],
        tools: list[ToolSpec],
        max_output_tokens: int,
        allow_tools: bool = True,
    ) -> ModelTurn:
        await orchestrator._load_keys()  # noqa: SLF001 — same package; keys load once
        last: Exception | None = None
        for provider, model in resolved:
            try:
                if provider == "anthropic":
                    client = orchestrator._get_anthropic_client()  # noqa: SLF001
                    turn = _anthropic_turn
                else:
                    client = orchestrator._get_openai_client()  # noqa: SLF001
                    turn = _openai_turn
                return await turn(client, model, system, messages, tools, max_output_tokens, allow_tools)
            except Exception as exc:  # noqa: BLE001 — any provider failure moves to the next candidate
                logger.warning("tool-loop turn failed on %s/%s: %s", provider, model, type(exc).__name__)
                last = exc
        assert last is not None
        raise last

    return call
