"""Objects listed in one place and addressed in another (``/garage/cars`` and ``/garage/{carId}/location``)."""

from __future__ import annotations

import httpx
import pytest

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests

USERS = {"token-a": "2", "token-b": "3"}
CARS = {
    "2": {"id": 11, "uuid": "aaaa1111-0000-4000-8000-000000000011"},
    "3": {"id": 12, "uuid": "bbbb2222-0000-4000-8000-000000000012"},
}
ROUTES = [
    ("GET", "/garage/cars"),
    ("GET", "/garage/{carId}/location"),
    ("GET", "/shop/orders/all"),
    ("GET", "/shop/orders/{order_id}"),
]


def _app(*, checks_owner: bool, orders_need_login: bool = True):
    def handle(request: httpx.Request) -> httpx.Response:
        who = USERS.get(request.headers.get("Authorization", "").removeprefix("Bearer "))
        parts = request.url.path.strip("/").split("/")
        if parts[0] == "shop" and parts[-1] != "all":
            if who is None and orders_need_login:
                return httpx.Response(401, json={"message": "login"})
            owner = {"21": "2", "22": "3"}.get(parts[-1])
            if owner is None or (checks_owner and owner != who):
                return httpx.Response(404, json={"message": "no such order"})
            return httpx.Response(200, json={"order": {"id": int(parts[-1]), "item": f"seat for {owner}"}})
        if who is None:
            return httpx.Response(401, json={"message": "login"})
        if parts == ["shop", "orders", "all"]:
            return httpx.Response(200, json={"orders": [{"id": 21 if who == "2" else 22, "item": "seat"}]})
        if parts == ["garage", "cars"]:
            return httpx.Response(200, json=[CARS[who]])
        owner = next(
            (u for u, car in CARS.items() if car["uuid"] == parts[1]), None
        )  # addressed by uuid, not id
        if owner is None or (checks_owner and owner != who):
            return httpx.Response(404, json={"message": "no such car"})
        return httpx.Response(
            200, json={"carId": parts[1], "location": {"lat": f"5{owner}.1", "long": "8.5"}}
        )

    return httpx.MockTransport(handle)


async def _run(app):
    config = AccessRunConfig(
        base_url="http://app.test", routes=ROUTES, seed_canaries=False,
        primary_auth={"bearer_token": "token-a", "user_id": "2"}, secondary_auth={"bearer_token": "token-b", "user_id": "3"},
    )  # fmt: skip
    async with httpx.AsyncClient(transport=app) as client:
        found = (await run_access_tests(config, client))["findings"]
    return {(f["test_id"], f["file_path"]) for f in found if f.get("proof_outcome") == "confirmed"}


@pytest.mark.asyncio
async def test_should_try_a_users_objects_in_routes_under_the_same_path():
    confirmed = await _run(_app(checks_owner=False))
    assert (
        "FK-BL001",
        "/garage/{carId}/location",
    ) in confirmed  # found through the uuid, the second identifier
    assert ("FK-BL001", "/shop/orders/{order_id}") in confirmed  # listed at /orders/all


@pytest.mark.asyncio
async def test_should_report_nothing_when_the_owner_is_checked():
    assert not await _run(_app(checks_owner=True))


@pytest.mark.asyncio
async def test_should_report_an_object_readable_without_login():
    confirmed = await _run(_app(checks_owner=False, orders_need_login=False))
    assert ("FK-BL011", "/shop/orders/{order_id}") in confirmed
