"""Shared wiring for the write-path tests: a guarded client over a fixture app, and one suite run."""

from __future__ import annotations

from typing import Any

import httpx

from engines.agent_pentest.scope import Scope
from engines.agent_pentest.session import PentestSession
from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.context import ContextEngine
from engines.api_testing.egress import EgressPolicy
from engines.api_testing.http import build_client
from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config
from tests.api_testing.crud_app import BASE, A, B


def client_for(app: Any) -> httpx.AsyncClient:
    policy = EgressPolicy(
        scan_id="s",
        allowed_hosts={"app.test"},
        resolver=lambda h, p: ["93.184.216.34"],
        rate_per_s=10000,
        burst=10000,
    )
    return build_client(policy, inner=httpx.MockTransport(app))


def sessions_for(client: httpx.AsyncClient) -> dict[str, IdentitySession]:
    return {
        "primary": IdentitySession(identity_from_auth_config("primary", A), client),
        "secondary": IdentitySession(identity_from_auth_config("secondary", B), client),
        "anonymous": IdentitySession(Identity("anonymous", role="anonymous"), client),
    }


def agent_session(client: httpx.AsyncClient, routes: list, **kwargs: Any) -> PentestSession:
    kwargs.setdefault("scope", Scope(allow_writes=True))
    return PentestSession(
        base_url=BASE, routes=routes, sessions=sessions_for(client), engine=ContextEngine(), **kwargs
    )


async def run_suite(app: Any, routes: list, **cfg: Any) -> dict[str, Any]:
    async with client_for(app) as client:
        config = AccessRunConfig(base_url=BASE, routes=routes, primary_auth=A, secondary_auth=B, **cfg)
        return await run_access_tests(config, client)


def confirmed(result: dict[str, Any], test_id: str) -> list[dict[str, Any]]:
    return [f for f in result["findings"] if f["test_id"] == test_id and f["proof_outcome"] == "confirmed"]
