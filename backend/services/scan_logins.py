"""Verify a scan's test users once, before any probe that acts as one of them.

A saved user whose login is not verified is left out of those probes: its requests
would go out as nobody and read as refusals. A token or cookie typed into the scan
request has no login to check and is sent as before; the access suite judges it.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

import httpx

from engines.api_testing.identities import IdentitySession, identity_from_auth_config
from engines.api_testing.scan_support import is_production
from engines.api_testing.verify_login import VerifyContext, verify
from services.api_catalog import known_routes
from services.live_identities import auth_config

logger = logging.getLogger(__name__)

_PARTS = ("primary", "secondary")
# Which users each probe acts as.
_ACTS_AS = {"BrowserCrawl": _PARTS, "MultiRoleProber": _PARTS, "WriteAccessProbe": _PARTS, "Schemathesis": _PARTS,
            "JwtProbe": ("primary",), "NoSqlProbe": ("primary",), "ZAP": ("primary",),
            "GraphQLScanner": ("primary",)}  # fmt: skip


@dataclass
class ScanLogins:
    primary: dict[str, Any] | None = None  # None: not configured, or a saved user not verified
    secondary: dict[str, Any] | None = None
    problems: dict[str, str] = field(default_factory=dict)
    verified: set[str] = field(default_factory=set)  # saved users whose login was shown to work

    def mark(self, runs: list[dict[str, Any]], *, jwt: bool, write: bool) -> None:
        """Downgrade what ran without a verified user and list what was asked for and left out."""
        if not self.problems:
            return
        ran = {r["name"] for r in runs}
        for run in runs:
            if run["status"] == "completed":
                self._explain(run, "partial")
        for name, wanted in (("JwtProbe", jwt), ("WriteAccessProbe", write)):
            if wanted and name not in ran:
                runs.append(self._explain({"name": name, "duration_ms": 0, "findings_count": 0}, "skipped"))

    def _explain(self, run: dict[str, Any], status: str) -> dict[str, Any]:
        why = [self.problems[p] for p in _ACTS_AS.get(run["name"], ()) if p in self.problems]
        if why:
            run.update(status=status, reason=why[0], error="; ".join(why), warnings=why)
        return run


async def _routes(db: Any, repo_id: str) -> list[tuple[str, str]]:
    try:
        return await known_routes(db, repo_id)
    except Exception as exc:  # noqa: BLE001 - routes only add evidence; without them less is verified
        logger.warning("known routes were not read before verifying logins: %s", type(exc).__name__)
        return []


def _follow(cfg: dict[str, Any], session: IdentitySession) -> None:
    """Keep ``cfg`` on the newest login: with one session per user, each login ends the one before."""
    identity = cfg["identity"]
    session.login_record.on_renew = lambda material: cfg.update(auth_config(identity, material))


async def check_logins(
    db: Any, repo_id: str, base_url: str, client: httpx.AsyncClient,
    configs: tuple[dict[str, Any] | None, dict[str, Any] | None],
    harvested: list[str], graphql_urls: list[str],
) -> ScanLogins:  # fmt: skip
    out = ScanLogins(*configs)
    saved = [(part, cfg) for part, cfg in zip(_PARTS, configs, strict=True)
             if cfg and cfg.get("identity") is not None]  # fmt: skip
    if not saved:
        return out
    routes = [*await _routes(db, repo_id), *(("GET", t) for t in harvested)]
    context = VerifyContext(
        base_url, routes, await is_production(db, repo_id), graphql_urls=tuple(graphql_urls)
    )
    for part, cfg in saved:
        session = IdentitySession(identity_from_auth_config(part, cfg), client)
        _follow(cfg, session)
        record = await verify(session, context)
        if record.state != "verified":
            out.problems[part] = record.skip_reason(session.display_name)
            setattr(out, part, None)
        else:
            out.verified.add(part)
    return out
