"""Tenant-scoped view of the Mongo database: default deny at the data layer.

Every request and scan gets a ``TenantDatabase`` instead of the raw Motor
database. It adds ``tenant_id`` to every filter and every inserted document,
so a handler that forgets about tenancy still cannot read or write another
tenant's data. For roles limited to a list of repositories it also adds the
repository filter.

Only an explicit list of methods exists here. Anything else (raw commands,
``$lookup``, ``$out``) raises instead of silently running unscoped.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from auth.principal import DEFAULT_TENANT, Principal, current_principal

# Shared public reference data (CVE feeds): the only collections without a tenant.
GLOBAL_COLLECTIONS = frozenset({"epss_cache", "kev_cache"})
# Never reachable through a scoped handle; api/routes/tenants.py uses the raw database.
# notify_lease: which process dispatches notifications (services/notify/lease.py).
# sessions, oidc_states: read before any tenant is known.
SYSTEM_COLLECTIONS = frozenset({"tenants", "notify_lease", "sessions", "oidc_states"})

# Collections whose documents belong to one repository -> the field naming it.
REPO_FIELD: dict[str, str] = {
    "repositories": "id",
    "git_repositories": "repo_id",
    "approvals": "scope.repo_id",
    **dict.fromkeys(
        (
            "scans", "vulnerabilities", "pull_request_findings", "sboms", "quality_issues", "compliance_issues", "unified_scans", "scan_jobs",
            "finding_triage_events", "hidden_findings", "scan_checkpoints", "coverage_routes", "api_code_routes",
            "api_spec_routes",
            "api_harvested_routes", "api_imported_routes", "api_observed_routes", "api_identities", "access_matrices",
            "api_request_shapes", "api_request_overrides", "api_request_attempts",
            "access_policies", "access_policy_drafts", "access_results",
            "test_reports", "pentest_requests",
            "notify_deliveries", "notify_seen", "ticket_links",
            "fix_proposals", "fix_pull_requests",
        ),
        "repo_id",
    ),
}  # fmt: skip

# Everything the tenancy migration must stamp and index.
TENANT_COLLECTIONS = (
    *REPO_FIELD,
    "settings",
    "git_integrations",
    "webhooks",
    "runners",
    "audit_log",
    "api_tokens",
    "autofix_cache",
    "triage_cache",
    "scanner_runs",
    "notify_destinations",
    "users",
)

_FORBIDDEN_STAGES = frozenset({"$lookup", "$graphLookup", "$unionWith", "$out", "$merge", "$currentOp"})
_UPDATE_FIELD_OPS = ("$set", "$setOnInsert", "$unset", "$rename", "$inc", "$push", "$addToSet", "$pull")


class TenancyError(PermissionError):
    """An operation would cross a tenant or repository boundary."""


def _dig(doc: Mapping[str, Any], dotted: str) -> Any:
    value: Any = doc
    for part in dotted.split("."):
        value = value.get(part) if isinstance(value, Mapping) else None
    return value


class TenantCollection:
    def __init__(self, raw: Any, name: str, principal: Callable[[], Principal | None]) -> None:
        self._raw, self._name, self._principal = raw, name, principal

    # ------------------------------------------------------------ scoping
    @property
    def _tenant(self) -> str:
        principal = self._principal()
        return principal.tenant_id if principal else DEFAULT_TENANT

    def _allowed_repos(self) -> list[str] | None:
        """None = every repository of the tenant."""
        principal = self._principal()
        if principal is None or not principal.restricted or self._name not in REPO_FIELD:
            return None
        return sorted(principal.repo_ids)

    def scope(self, query: Mapping[str, Any] | None) -> dict[str, Any]:
        """``query`` limited to the caller; a caller-supplied ``tenant_id`` is overridden."""
        out: dict[str, Any] = {**(query or {}), "tenant_id": self._tenant}
        repos = self._allowed_repos()
        if repos is not None:
            out["$and"] = [*out.get("$and", []), {REPO_FIELD[self._name]: {"$in": repos}}]
        return out

    def _stamp(self, doc: dict[str, Any]) -> dict[str, Any]:
        repos = self._allowed_repos()
        if repos is not None and _dig(doc, REPO_FIELD[self._name]) not in repos:
            raise TenancyError(f"no access to this repository ({self._name})")
        doc["tenant_id"] = self._tenant
        return doc

    def _update(self, update: Any) -> Any:
        """Refuse to move a document to another tenant."""
        if not isinstance(update, Mapping):
            raise TenancyError("pipeline updates are not allowed on tenant data")
        clean = dict(update)
        for op in _UPDATE_FIELD_OPS:
            fields = clean.get(op)
            if isinstance(fields, Mapping) and "tenant_id" in fields:
                clean[op] = {k: v for k, v in fields.items() if k != "tenant_id"}
        return {op: fields for op, fields in clean.items() if fields != {}}

    # ------------------------------------------------------------ reads
    def find(self, query: Mapping[str, Any] | None = None, *args: Any, **kwargs: Any) -> Any:
        return self._raw.find(self.scope(query), *args, **kwargs)

    async def find_one(self, query: Mapping[str, Any] | None = None, *args: Any, **kwargs: Any) -> Any:
        return await self._raw.find_one(self.scope(query), *args, **kwargs)

    async def count_documents(self, query: Mapping[str, Any] | None = None, **kwargs: Any) -> int:
        return await self._raw.count_documents(self.scope(query), **kwargs)

    async def distinct(self, key: str, query: Mapping[str, Any] | None = None) -> list[Any]:
        return await self._raw.distinct(key, self.scope(query))

    def aggregate(self, pipeline: Sequence[Mapping[str, Any]], **kwargs: Any) -> Any:
        for stage in pipeline:
            if _FORBIDDEN_STAGES & stage.keys():
                raise TenancyError(f"aggregation stage not allowed on tenant data: {sorted(stage)}")
        return self._raw.aggregate([{"$match": self.scope({})}, *pipeline], **kwargs)

    # ------------------------------------------------------------ writes
    async def insert_one(self, doc: dict[str, Any], **kwargs: Any) -> Any:
        return await self._raw.insert_one(self._stamp(doc), **kwargs)

    async def insert_many(self, docs: Sequence[dict[str, Any]], **kwargs: Any) -> Any:
        return await self._raw.insert_many([self._stamp(d) for d in docs], **kwargs)

    async def update_one(self, query: Mapping[str, Any], update: Any, **kwargs: Any) -> Any:
        return await self._raw.update_one(self.scope(query), self._update(update), **kwargs)

    async def update_many(self, query: Mapping[str, Any], update: Any, **kwargs: Any) -> Any:
        return await self._raw.update_many(self.scope(query), self._update(update), **kwargs)

    async def find_one_and_update(self, query: Mapping[str, Any], update: Any, **kwargs: Any) -> Any:
        return await self._raw.find_one_and_update(self.scope(query), self._update(update), **kwargs)

    async def delete_one(self, query: Mapping[str, Any], **kwargs: Any) -> Any:
        return await self._raw.delete_one(self.scope(query), **kwargs)

    async def delete_many(self, query: Mapping[str, Any], **kwargs: Any) -> Any:
        return await self._raw.delete_many(self.scope(query), **kwargs)

    async def bulk_update(self, updates: Sequence[tuple[Mapping[str, Any], Any]]) -> None:
        """Scoped replacement for ``bulk_write``: ``(filter, update)`` pairs."""
        from pymongo import UpdateOne

        if updates:
            await self._raw.bulk_write(
                [UpdateOne(self.scope(q), self._update(u)) for q, u in updates], ordered=False
            )

    def __getattr__(self, name: str) -> Any:
        raise TenancyError(f"'{name}' is not available on tenant-scoped collection '{self._name}'")


class TenantDatabase:
    """``db.<collection>`` / ``db["<collection>"]``, scoped to one principal.

    With an explicit ``principal`` the scope is fixed (a request and the
    background work it starts). Without one it follows the current request,
    for long-lived services such as the settings manager.
    """

    def __init__(self, raw: Any, principal: Principal | None = None) -> None:
        self._raw = raw
        self._principal = (lambda: principal) if principal is not None else current_principal

    def __getitem__(self, name: str) -> Any:
        if name in SYSTEM_COLLECTIONS:
            raise TenancyError(f"collection '{name}' is not tenant data")
        raw = self._raw[name]
        return raw if name in GLOBAL_COLLECTIONS else TenantCollection(raw, name, self._principal)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        return self[name]
