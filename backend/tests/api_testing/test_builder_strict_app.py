"""The proof that matters: a validator nobody wrote to match the builder accepts what it builds."""

from __future__ import annotations

import pytest

from engines.api_testing.builder import PreparedRequest
from engines.api_testing.builder.encode import prepare
from engines.api_testing.builder.generate import Inputs, generate
from engines.api_testing.builder.mutation import select_change
from engines.api_testing.builder.openapi import parse_spec
from tests.api_testing.fake_strict_app import BASE, StrictApp

A = {"Authorization": "Bearer tA"}


async def send(client, shape, inputs=None) -> object:
    instance = generate(shape, inputs or Inputs())
    request = prepare(shape, BASE, instance)
    assert isinstance(request, PreparedRequest), request
    headers = A | ({"Content-Type": request.content_type} if request.content_type else {})
    body = {"json": request.json_body} if request.json_body is not None else {"content": request.content}
    if "json" in body:
        headers.pop("Content-Type", None)
    return await client.request(request.method, request.url, headers=headers, **body)


@pytest.mark.asyncio
async def test_every_write_operation_is_accepted():
    app = StrictApp()
    shapes = {(s.method, s.template): s for s in parse_spec(app.app.openapi())}
    item, task = "/api/projects/{project_id}", "/api/projects/{project_id}/tasks/{task_id}"
    async with app.client() as client:
        project = await send(client, shapes[("POST", "/api/projects")])
        assert project.status_code == 201, project.text
        row = project.json()["data"]
        ids = {"project_id": row["id"]}
        put = await send(client, shapes[("PUT", item)], Inputs(current=row, param_references=ids))
        created = await send(client, shapes[("POST", f"{item}/tasks")], Inputs(param_references=ids))
        assert created.status_code == 201, created.text
        ids["task_id"] = created.json()["data"]["id"]
        change = select_change(shapes[("PATCH", task)], created.json()["data"])
        patch = await send(
            client, shapes[("PATCH", task)], Inputs(override=change.values, param_references=ids)
        )
        assert change.shows(patch.json()["data"], patch.text), patch.text
        others = [await send(client, shapes[("POST", p)]) for p in
                  ("/api/books", "/api/contacts", "/api/files", "/api/tickets")]  # fmt: skip
        gone_task = await send(client, shapes[("DELETE", task)], Inputs(param_references=ids))
        gone = await send(client, shapes[("DELETE", item)], Inputs(param_references=ids))
    assert [put.status_code, patch.status_code] == [200, 200], (put.text, patch.text)
    assert [r.status_code for r in others] == [201] * 4, [r.text for r in others]
    assert [gone_task.status_code, gone.status_code] == [204, 204], gone.text
