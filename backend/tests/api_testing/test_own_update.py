"""FK-BL013 on an object the user already has: is -1 stored as a quantity?"""

from __future__ import annotations

import json

import httpx
import pytest

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.checks.own_update import find_field

ROUTES = [("GET", "/api/orders"), ("GET", "/api/orders/{id}"), ("PUT", "/api/orders/{id}")]


class Shop:
    """Two users with one order each. ``validates``: refuses a negative quantity. ``sticky``: never restores."""

    def __init__(
        self, *, validates: bool = False, wrapped: bool = False, sticky: bool = False, method: str = "PUT"
    ):
        self.validates, self.wrapped, self.sticky, self.method = validates, wrapped, sticky, method
        self.orders = {
            "11111111": {
                "id": "11111111",
                "owner": "a",
                "quantity": 2,
                "status": "delivered",
                "product": {"price": 9},
            },
            "22222222": {
                "id": "22222222",
                "owner": "b",
                "quantity": 1,
                "status": "delivered",
                "product": {"price": 9},
            },
        }
        self.writes: list[dict] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        who = request.headers.get("Authorization", "")[-1:]
        path = request.url.path
        if not who:
            return httpx.Response(401, json={})
        if path == "/api/orders" and request.method == "GET":
            return httpx.Response(200, json=[o for o in self.orders.values() if o["owner"] == who])
        order = self.orders.get(path.rsplit("/", 1)[-1])
        if order is None or order["owner"] != who:
            return httpx.Response(404, json={})
        if request.method == self.method:
            body = json.loads(request.content or b"{}")
            self.writes.append(body)
            if self.validates and body.get("quantity", 1) < 0:
                return httpx.Response(400, json={"error": "quantity must be positive"})
            if not (self.sticky and order["quantity"] < 0):
                order.update({k: v for k, v in body.items() if k in ("quantity", "status")})
        elif request.method != "GET":
            return httpx.Response(405, json={})
        return httpx.Response(200, json={"order": order} if self.wrapped else order)


async def _run(shop: Shop, routes=ROUTES, **config) -> list[dict]:
    cfg = AccessRunConfig(
        base_url="http://app.test",
        routes=routes,
        primary_auth={"bearer_token": "a", "user_id": "a"},
        secondary_auth={"bearer_token": "b", "user_id": "b"},
        seed_canaries=False,
        **config,
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(shop)) as client:
        found = (await run_access_tests(cfg, client))["findings"]
    return [f for f in found if f["test_id"] == "FK-BL013" and f["file_path"].endswith("}")]


@pytest.mark.asyncio
@pytest.mark.parametrize("wrapped", [False, True])
async def test_a_negative_quantity_that_is_stored_is_confirmed_and_put_back(wrapped):
    shop = Shop(wrapped=wrapped)
    (finding,) = await _run(shop)
    assert (
        finding["proof_outcome"] == "confirmed"
        and finding["cwe"] == "CWE-1284"
        and finding["method"] == "PUT"
    )
    assert "quantity" in finding["description"] and "put 2 back" in finding["description"]
    assert shop.orders["11111111"]["quantity"] == 2 and shop.orders["22222222"]["quantity"] == 1
    # PUT gets the whole object back, nested parts included, so nothing else is lost.
    assert all(
        body.get("product") == {"price": 9} and body.get("status") == "delivered" for body in shop.writes
    )


@pytest.mark.asyncio
async def test_patch_sends_only_the_field():
    shop = Shop(method="PATCH")
    routes = [*ROUTES[:2], ("PATCH", "/api/orders/{id}")]
    (finding,) = await _run(shop, routes)
    assert finding["proof_outcome"] == "confirmed" and {tuple(b) for b in shop.writes} == {("quantity",)}


@pytest.mark.asyncio
async def test_an_application_that_checks_the_value_is_not_reported():
    shop = Shop(validates=True)
    assert await _run(shop) == [] and shop.orders["11111111"]["quantity"] == 2


@pytest.mark.asyncio
async def test_nothing_is_changed_on_production_or_without_a_write_route():
    shop = Shop()
    assert await _run(shop, is_production=True) == [] and shop.writes == []
    assert await _run(shop, ROUTES[:2]) == [] and shop.writes == []


@pytest.mark.asyncio
async def test_a_value_that_cannot_be_put_back_is_named():
    (finding,) = await _run(Shop(sticky=True))
    assert (
        "could NOT be put back" in finding["description"] and "/api/orders/11111111" in finding["description"]
    )


def test_only_numbers_with_no_negative_meaning_in_the_object_itself_are_tried():
    ids = ("7",)
    assert find_field({"id": 7, "balance": 5, "discount": 1, "rating": 3}, ids) is None
    assert (
        find_field({"id": 7, "quantity": True}, ids) is None
        and find_field({"id": 7, "quantity": "2"}, ids) is None
    )
    assert find_field({"id": 7, "quantity": -3}, ids) is None  # already negative: nothing to learn
    assert find_field({"order": {"id": 7, "Price": 4.5}}, ids) == (("order",), "Price", 4.5)
    assert find_field({"id": 8, "price": 1}, ids) is None  # another object answered
    # A cart item's product is another object: its price is not the cart item's to change.
    assert find_field({"id": 7, "product": {"id": 3, "price": 4}}, ids) is None
    assert (
        find_field({"a": {"b": {"id": 7, "price": 1}}}, ids) is None
        and find_field([{"id": 7, "price": 1}], ids) is None
    )


class Catalogue:
    """Products every user lists: nobody's own. Writes are recorded."""

    def __init__(self) -> None:
        self.product = {"id": "33333333", "price": 5, "tags": ["a"]}
        self.writes = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if not request.headers.get("Authorization"):
            return httpx.Response(401, json={})
        if request.method != "GET":
            self.writes += 1
        listing = request.url.path == "/api/products"
        return httpx.Response(200, json=[self.product] if listing else self.product)


@pytest.mark.asyncio
async def test_an_object_everyone_lists_is_not_the_users_own_and_is_left_alone():
    shop = Catalogue()
    routes = [("GET", "/api/products"), ("GET", "/api/products/{id}"), ("PUT", "/api/products/{id}")]
    found = await _run(shop, routes)
    assert found == [] and shop.writes == 0 and shop.product["price"] == 5


@pytest.mark.asyncio
async def test_a_put_that_loses_other_fields_is_reported_as_not_put_back():
    class Lossy(Shop):
        def __call__(self, request: httpx.Request) -> httpx.Response:
            response = super().__call__(request)
            if request.method == "PUT" and request.url.path.endswith("11111111"):
                self.orders["11111111"]["status"] = "changed-by-the-write"
            return response

    (finding,) = await _run(Lossy())
    assert "could NOT be put back as it was: please check status" in finding["description"]
