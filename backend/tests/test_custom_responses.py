"""Answers from APIs that are only roughly OpenAI-compatible."""

from __future__ import annotations

import httpx
import pytest

from llm.custom_responses import chat_text, error_text, has_error, is_html, model_ids

SSE = (
    ": keep-alive\n\n"
    'data: {"choices":[{"delta":{"role":"assistant"}}]}\n\n'
    'data: {"choices":[{"delta":{"content":"Hel"}}]}\n\n'
    'data:{"choices":[{"delta":{"content":"lo"}}]}\n\n'
    'data: {"choices":[],"usage":{"total_tokens":3}}\n\n'
    "data: [DONE]\n"
)
PARTS = [{"type": "text", "text": "Hel"}, {"type": "text", "text": "lo"}]


def _json(body):
    return httpx.Response(200, json=body)


@pytest.mark.parametrize(
    "resp",
    [
        _json({"choices": [{"message": {"content": "Hello"}}]}),
        _json({"choices": [{"message": {"content": PARTS}}]}),
        _json({"choices": [{"text": "Hello"}]}),
        _json({"content": PARTS}),
        _json({"message": {"content": "Hello"}}),
        _json({"response": "Hello"}),
        httpx.Response(200, text='\ufeff{"choices":[{"message":{"content":"Hello"}}]}'),
        httpx.Response(200, text=SSE, headers={"content-type": "text/event-stream"}),
        httpx.Response(200, text='{"message":{"content":"Hel"}}\n{"message":{"content":"lo"},"done":true}'),
        httpx.Response(200, text="Hello\n"),
    ],
)
def test_reads_the_answer(resp):
    assert chat_text(resp) == "Hello"


def test_an_empty_answer_is_still_an_answer():
    assert chat_text(_json({"choices": [{"message": {"content": None}}]})) == ""


@pytest.mark.parametrize(
    "resp",
    [
        _json({"ok": True}),
        _json({"choices": []}),
        _json([1]),
        httpx.Response(200, text=""),
        httpx.Response(200, html="<html>Hello</html>"),
        httpx.Response(200, content=b"\x00\xff", headers={"content-type": "application/octet-stream"}),
    ],
)
def test_does_not_guess_an_answer(resp):
    assert not chat_text(resp)


@pytest.mark.parametrize(
    "resp",
    [
        _json({"data": [{"id": "a"}, {"id": "b"}]}),
        _json([{"id": "a"}, {"id": "b"}]),
        _json(["a", "b"]),
        _json({"models": [{"name": "a"}, {"name": "b"}]}),
        _json({"data": {"models": ["a", "b"]}}),
        httpx.Response(200, text='{"id":"a"}\n{"id":"b"}\n'),
    ],
)
def test_reads_model_lists(resp):
    assert model_ids(resp) == (["a", "b"], 2)


@pytest.mark.parametrize("resp", [_json({}), _json("x"), _json([{}]), httpx.Response(200, text="hi there")])
def test_does_not_guess_a_model_list(resp):
    assert model_ids(resp) is None


@pytest.mark.parametrize(
    ("resp", "expected"),
    [
        (_json({"error": {"message": "no k-1"}}), "no ***"),
        (_json({"error": "nope"}), "nope"),
        (_json({"detail": [{"loc": ["x"], "msg": "bad field"}]}), "bad field"),
        (httpx.Response(502, text="upstream down"), "upstream down"),
        (httpx.Response(502, html="<html>secret page</html>"), ""),
        (httpx.Response(200, text='data: {"choices":[]}\n\ndata: {"error":{"message":"quota"}}'), "quota"),
    ],
)
def test_error_text(resp, expected):
    assert error_text(resp, "k-1") == expected


def test_flags():
    assert has_error(_json({"error": "x"})) and not has_error(_json({"error": None, "data": []}))
    assert is_html(httpx.Response(200, text="<!DOCTYPE html>")) and not is_html(_json({}))
