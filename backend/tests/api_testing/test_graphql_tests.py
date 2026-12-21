"""FK-GQL001..004 against a hand-parsed fake GraphQL server (task 4.6)."""

from __future__ import annotations

import asyncio
import difflib
import json
import re

import httpx
import pytest

from engines.api_testing.checks.gql_authz import AuthzProbe
from engines.api_testing.checks.gql_schema import DepthSpec, depth_spec_from_schema
from engines.api_testing.checks.graphql_tests import (
    build_graphql_tests,
    run_graphql_tests,
)
from engines.api_testing.identities import Identity, IdentitySession
from engines.api_testing.ledger import current_tags
from engines.api_testing.proof import run_proof
from engines.api_testing.recipes import AuthMaterial

URL = "https://api.test/graphql"
USERS = {"Bearer tA": "1", "Bearer tB": "2"}
ORDERS = {"o1": {"owner": "1", "note": "canary-A-7f3a"}, "o2": {"owner": "2", "note": "plain-B"}}
ROOTS = ["user", "users", "me", "order", "orders", "node", "viewer"]
SCHEMA = {"queryType": {"name": "Query"}, "types": [
    {"name": "Query", "kind": "OBJECT", "fields": [
        {"name": "users", "type": {"kind": "LIST", "name": None, "ofType": {"kind": "OBJECT", "name": "User"}}}]},
    {"name": "User", "kind": "OBJECT", "fields": [
        {"name": "id", "type": {"kind": "SCALAR", "name": "ID", "ofType": None}},
        {"name": "friends", "type": {"kind": "NON_NULL", "name": None, "ofType": {
            "kind": "LIST", "name": None, "ofType": {"kind": "OBJECT", "name": "User"}}}}]},
    {"name": "String", "kind": "SCALAR", "fields": None}]}


class FakeGql:
    """Every control defaults to vulnerable; ``hardened()`` switches them all on."""

    def __init__(self, *, alias_cap=False, batch_cap=False, depth_limit=False, suggestions=True,
                 introspection=True, node_authz=False, nested_filter=False) -> None:
        self.alias_cap, self.batch_cap, self.depth_limit = alias_cap, batch_cap, depth_limit
        self.suggestions, self.introspection = suggestions, introspection
        self.node_authz, self.nested_filter = node_authz, nested_filter
        self.max_aliases, self.classes = 0, set()

    @classmethod
    def hardened(cls, **kw) -> FakeGql:
        base = {"alias_cap": True, "batch_cap": True, "depth_limit": True, "suggestions": False,
                "introspection": False, "node_authz": True, "nested_filter": True}
        return cls(**{**base, **kw})

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.classes.add(current_tags()["attack_class"])
        user = USERS.get(request.headers.get("Authorization", ""))
        body = json.loads(request.content)
        if isinstance(body, list):
            if self.batch_cap and len(body) > 5:
                return httpx.Response(400, json={"errors": [{"message": "Too many operations in batch"}]})
            return httpx.Response(200, json=[self.run(item["query"], user) for item in body])
        return httpx.Response(200, json=self.run(body["query"], user))

    def run(self, q: str, user: str | None) -> dict:
        if "__schema" in q:
            if self.introspection:
                return {"data": {"__schema": SCHEMA}}
            return {"errors": [{"message": "GraphQL introspection is not allowed"}]}
        aliases = re.findall(r"(fk\d+):", q)
        if aliases:
            self.max_aliases = max(self.max_aliases, len(aliases))
            if self.alias_cap and len(aliases) > 15:
                return {"errors": [{"message": "Query is too complex"}]}
            return {"data": {a: "Query" for a in aliases}}
        return self.resolve(q, user)

    def resolve(self, q: str, user: str | None) -> dict:
        node = re.search(r'(node|order)\(id:\s*"(\w+)"\)', q)
        if node or re.search(r"\bme\s*\{", q):
            if user is None:
                return {"errors": [{"message": "unauthenticated"}]}
            return self.authz(q, user, node)
        root = re.match(r"\{\s*(\w+)", q).group(1)
        if root == "__typename":
            return {"data": {"__typename": "Query"}}
        if root not in ROOTS:
            hint = difflib.get_close_matches(root, ROOTS, n=3, cutoff=0.6) if self.suggestions else []
            extra = " Did you mean " + " or ".join(f'"{h}"' for h in hint) + "?" if hint else ""
            return {"errors": [{"message": f'Cannot query field "{root}" on type "Query".{extra}'}]}
        depth = max(q[: i + 1].count("{") - q[: i + 1].count("}") for i in range(len(q)))
        if self.depth_limit and depth > 7:
            return {"errors": [{"message": "Query exceeds maximum depth of 7"}]}
        return {"data": {root: []}}

    def authz(self, q: str, user: str, node: re.Match | None) -> dict:
        if node is None:
            mine = [{"id": k, "note": v["note"]} for k, v in ORDERS.items() if v["owner"] == user]
            return {"data": {"me": {"id": user, "orders": mine}}}
        kind, oid = node.groups()
        order = ORDERS.get(oid)
        enforce = self.node_authz if kind == "node" else True
        if order is None or (enforce and order["owner"] != user):
            return {"errors": [{"message": "forbidden"}], "data": {kind: None}}
        related = [{"id": k, "note": v["note"]} for k, v in ORDERS.items()
                   if not self.nested_filter or v["owner"] == user]
        return {"data": {kind: {"id": oid, "note": order["note"], "related": related}}}


def _sessions(client):
    def mk(name, token):
        mat = AuthMaterial(headers={"Authorization": f"Bearer {token}"}) if token else None
        return IdentitySession(Identity(name, static_material=mat), client)
    return mk("A", "tA"), mk("B", "tB"), mk("anon", None)


NODE = AuthzProbe("node", "{ me { id orders { id note } } }", "me.orders.0.id", "me.orders.0.note",
                  '{ node(id: "$ID") { id note } }', "node.note")
NESTED = AuthzProbe("nested", "{ me { id orders { id note } } }", "me.orders.0.id", "me.orders.0.note",
                    '{ order(id: "$BID") { id related { id note } } }', "order.related.*.note")
SPEC = DepthSpec("users", ("friends",))


def _outcomes(app: FakeGql, **kw) -> dict[str, str]:
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(app)) as client:
            a, b, anon = _sessions(client)
            tests = await build_graphql_tests(URL, a=a, b=b, anon=anon, **kw)
            return {(t.test_id if "[" not in t.target else t.target.split("[")[1][:-1]): (await run_proof(t)).outcome
                    for t in tests}
    return asyncio.run(go())


@pytest.mark.parametrize(("app", "expected"), [
    (FakeGql(), "confirmed"),
    (FakeGql(alias_cap=True), "confirmed"),   # batching alone is enough
    (FakeGql(batch_cap=True), "confirmed"),   # aliases alone are enough
    (FakeGql.hardened(), "not_vulnerable"),
])
def test_should_confirm_amplification_only_when_caps_are_missing(app, expected):
    assert _outcomes(app, depth_spec=SPEC, authz_probes=[])["FK-GQL001"] == expected


@pytest.mark.parametrize(("app", "expected"), [
    (FakeGql(introspection=False), "confirmed"),
    (FakeGql(depth_limit=True, introspection=False), "not_vulnerable"),
])
def test_should_confirm_missing_depth_limit_from_operator_spec(app, expected):
    assert _outcomes(app, depth_spec=SPEC)["FK-GQL002"] == expected


def test_should_discover_depth_path_from_introspection():
    assert depth_spec_from_schema({"data": {"__schema": SCHEMA}}) == SPEC
    out = _outcomes(FakeGql())  # introspection on, no operator spec
    assert out["FK-GQL002"] == "confirmed"
    assert _outcomes(FakeGql(depth_limit=True))["FK-GQL002"] == "not_vulnerable"


def test_should_skip_depth_test_without_schema_or_spec():
    assert "FK-GQL002" not in _outcomes(FakeGql(introspection=False))


@pytest.mark.parametrize(("app", "expected"), [
    (FakeGql(introspection=False, suggestions=True), "confirmed"),
    (FakeGql(introspection=False, suggestions=False), "not_vulnerable"),
    (FakeGql.hardened(), "not_vulnerable"),
    (FakeGql(introspection=True, suggestions=True), "skipped"),  # introspection on: not a finding
])
def test_should_report_field_suggestions_only_when_introspection_is_off(app, expected):
    assert _outcomes(app, depth_spec=SPEC)["FK-GQL003"] == expected


@pytest.mark.parametrize(("flaws", "node", "nested"), [
    ({}, "confirmed", "confirmed"),
    ({"nested_filter": True}, "confirmed", "not_vulnerable"),
    ({"node_authz": True}, "not_vulnerable", "confirmed"),
    ({"node_authz": True, "nested_filter": True}, "not_vulnerable", "not_vulnerable"),
])
def test_should_confirm_node_and_nested_leaks_only_when_unchecked(flaws, node, nested):
    out = _outcomes(FakeGql(**flaws), depth_spec=SPEC, authz_probes=[NODE, NESTED])
    assert (out["node"], out["nested"]) == (node, nested)


def test_should_never_exceed_100_aliases_and_should_tag_traffic():
    app = FakeGql()
    _outcomes(app, depth_spec=SPEC, authz_probes=[NODE])
    assert 0 < app.max_aliases <= 100
    assert {"graphql", "authz_read"} <= app.classes


def test_should_gate_amplification_on_production_without_approval():
    async def go(prod, approved):
        async with httpx.AsyncClient(transport=httpx.MockTransport(FakeGql())) as client:
            a, b, anon = _sessions(client)
            res = await run_graphql_tests(URL, a=a, b=b, anon=anon, depth_spec=SPEC, is_production=prod,
                                          allow_production_burst=approved)
            return {r.test.test_id for r in res}
    assert "FK-GQL001" not in asyncio.run(go(True, False))
    assert "FK-GQL001" in asyncio.run(go(True, True))
    assert "FK-GQL001" in asyncio.run(go(False, False))
    tests = asyncio.run(_build())
    assert next(t for t in tests if t.test_id == "FK-GQL001").requires_approval_in_production


async def _build():
    async with httpx.AsyncClient(transport=httpx.MockTransport(FakeGql())) as client:
        a, b, anon = _sessions(client)
        return await build_graphql_tests(URL, a=a, b=b, anon=anon, depth_spec=SPEC)
