"""Whether scanning a repository's live target means scanning production (ADR-021).

The label of one repository is not enough: the same production server can be
registered again as staging under another name or address. A target that shares
a host name or an address with any production target of the tenant is
production. An environment nobody stated is production too.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import Any

from api import deps
from auth.models import UserRole
from auth.principal import current_principal
from db_client.tenant_scope import TenantDatabase
from services.target_url import claimed_hosts, host_of, plain_address

PRODUCTION = "production"


def live_url(repo: Mapping[str, Any]) -> str:
    return str(repo.get("target_url") or repo.get("dast_url") or "")


def is_production_repo(repo: Mapping[str, Any]) -> bool:
    """The repository's own label; a registered target without one counts as production."""
    environment = str(repo.get("target_environment") or "").lower()
    return environment == PRODUCTION if environment else bool(live_url(repo))


def _tenant_wide(db: Any) -> Any:
    """Every repository of the caller's tenant, those not assigned to the caller included."""
    principal = current_principal()
    if not isinstance(db, TenantDatabase) or principal is None:
        return db
    return TenantDatabase(deps.get_system_db(), replace(principal, role=UserRole.SECURITY_LEAD))


async def _production_hosts(db: Any, repo_id: str) -> set[str]:
    fields = {"_id": 0, "target_url": 1, "dast_url": 1, "target_environment": 1}
    others = await _tenant_wide(db).repositories.find({"id": {"$ne": repo_id}}, fields).to_list(10_000)
    return set().union(*(claimed_hosts(live_url(doc)) for doc in others if is_production_repo(doc)))


async def _addresses(hosts: Iterable[str]) -> set[str]:
    async def resolve(host: str) -> set[str]:
        try:
            infos = await asyncio.to_thread(socket.getaddrinfo, host, None)
        except OSError:  # nothing connects to a name that does not resolve; names are still compared
            return set()
        return {plain_address(str(info[4][0])) for info in infos}

    found = await asyncio.gather(*(resolve(host) for host in hosts))
    return set().union(*found)


async def shares_production(db: Any, repo_id: str, url: str) -> bool:
    """True when ``url`` reaches a server registered as production by another repository."""
    host = host_of(url)
    others = await _production_hosts(db, repo_id) if host else set()
    if not others:
        return False
    return host in others or bool(await _addresses([host]) & await _addresses(others))


async def targets_production(db: Any, repo: Mapping[str, Any], target_url: str | None = None) -> bool:
    """True when a scan of ``target_url`` (default: the registered one) must follow production rules."""
    if is_production_repo(repo):
        return True
    return await shares_production(db, str(repo.get("id")), target_url or live_url(repo))
