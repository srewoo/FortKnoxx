"""Provider adapters for the tool loop: request shapes, replies, failover (Stage 1)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from llm.tool_loop import Message, ToolArgs, ToolCall, ToolSpec
from llm.tool_loop.providers import ToolCallingUnsupported, anthropic_messages, model_caller, openai_messages


class EchoArgs(ToolArgs):
    text: str


def _echo_tool():
    async def echo(args):
        return {"echo": args.text}

    return ToolSpec("echo", "Repeat the text.", EchoArgs, echo)


_CONVERSATION = [
    Message("user", "Go."),
    Message("assistant", "Looking.", tool_calls=(ToolCall("c1", "echo", {"text": "a"}),)),
    Message("tool", results=(SimpleNamespace(call_id="c1", name="echo", content="out", is_error=False),)),
]


def test_should_convert_a_conversation_to_each_provider_shape():
    a = anthropic_messages(_CONVERSATION)
    assert a[1]["content"][1] == {"type": "tool_use", "id": "c1", "name": "echo", "input": {"text": "a"}}
    assert a[2] == {
        "role": "user",
        "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "out", "is_error": False}],
    }

    o = openai_messages("sys", _CONVERSATION)
    assert o[0] == {"role": "system", "content": "sys"}
    assert o[2]["tool_calls"][0]["function"] == {"name": "echo", "arguments": '{"text": "a"}'}
    assert o[3] == {"role": "tool", "tool_call_id": "c1", "content": "out"}


class _Orchestrator:
    def __init__(self, anthropic=None, openai=None):
        self._a, self._o = anthropic, openai

    async def _load_keys(self):
        return None

    def _get_anthropic_client(self):
        if self._a is None:
            raise ValueError("ANTHROPIC_API_KEY not set")
        return self._a

    def _get_openai_client(self):
        return self._o


def _anthropic_client(sent):
    async def create(**kwargs):
        sent.append(kwargs)
        return SimpleNamespace(
            content=[
                SimpleNamespace(type="text", text="Checking."),
                SimpleNamespace(type="tool_use", id="toolu_1", name="echo", input={"text": "a"}),
            ],
            usage=SimpleNamespace(input_tokens=120, output_tokens=30),
            stop_reason="tool_use",
        )

    return SimpleNamespace(messages=SimpleNamespace(create=create))


def _openai_client(sent, arguments='{"text": "a"}'):
    async def create(**kwargs):
        sent.append(kwargs)
        call = SimpleNamespace(id="call_1", function=SimpleNamespace(name="echo", arguments=arguments))
        return SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(content=None, tool_calls=[call]), finish_reason="tool_calls"
                )
            ],
            usage=SimpleNamespace(prompt_tokens=80, completion_tokens=20),
        )

    return SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))


async def _ask(caller, allow_tools=True):
    return await caller(
        system="sys",
        messages=[Message("user", "Go.")],
        tools=[_echo_tool()],
        max_output_tokens=256,
        allow_tools=allow_tools,
    )


@pytest.mark.asyncio
async def test_should_read_an_anthropic_reply_and_switch_calling_off_for_the_report():
    sent = []
    caller = model_caller(
        _Orchestrator(anthropic=_anthropic_client(sent)), [("anthropic", "claude-haiku-4-5")]
    )

    turn = await _ask(caller)
    await _ask(caller, allow_tools=False)

    assert (turn.text, turn.input_tokens, turn.output_tokens) == ("Checking.", 120, 30)
    assert turn.tool_calls == (ToolCall("toolu_1", "echo", {"text": "a"}),)
    assert sent[0]["tools"][0]["input_schema"]["additionalProperties"] is False
    assert "tool_choice" not in sent[0] and sent[1]["tool_choice"] == {"type": "none"}
    assert sent[1]["tools"]  # definitions stay: the conversation may hold earlier tool calls


@pytest.mark.asyncio
async def test_should_read_an_openai_reply_and_flag_arguments_that_are_not_json():
    sent = []
    good = await _ask(model_caller(_Orchestrator(openai=_openai_client(sent)), [("openai", "gpt-5-mini")]))
    bad = await _ask(
        model_caller(_Orchestrator(openai=_openai_client(sent, "{oops")), [("openai", "gpt-5-mini")])
    )

    assert good.tool_calls == (ToolCall("call_1", "echo", {"text": "a"}),)
    assert (good.input_tokens, good.output_tokens) == (80, 20)
    assert (
        "max_completion_tokens" in sent[0] and "temperature" not in sent[0]
    )  # reasoning-model request shape
    assert bad.tool_calls[0].parse_error.startswith("arguments were not JSON")


@pytest.mark.asyncio
async def test_should_fail_over_to_the_next_provider_and_raise_when_all_fail():
    sent = []
    caller = model_caller(
        _Orchestrator(openai=_openai_client(sent)), [("anthropic", None), ("openai", "gpt-5-mini")]
    )
    assert (await _ask(caller)).provider == "openai"

    with pytest.raises(ValueError, match="ANTHROPIC_API_KEY"):
        await _ask(model_caller(_Orchestrator(), [("anthropic", None)]))


@pytest.mark.parametrize("candidates", [[("gemini", None)], [("custom", "x")], []])
def test_should_refuse_a_provider_without_tool_calling(candidates):
    with pytest.raises(ToolCallingUnsupported):
        model_caller(_Orchestrator(), candidates)
