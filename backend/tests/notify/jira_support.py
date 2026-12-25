"""The world the Jira ticket tests run in: a tenant, a fake Jira and a dispatcher."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx

from services.notify import lease, reconcile
from services.notify.config import DestinationInput, create
from services.notify.senders import build_senders
from services.notify.worker import Worker
from tests.notify.fakes.jira import FakeJira
from tests.notify.support import outbound, repo, scoped


def jira(**rule) -> DestinationInput:
    settings = {"project_key": "SEC", **rule}
    return DestinationInput(
        name="jira", kind="jira", secret="made-up-token",
        config={"flavour": "cloud", "api_base": "https://x.atlassian.net",
                "browse_url": "https://x.atlassian.net", "email": "bot@example.com"},
        rules=[{"events": ["finding.new_high"], "jira": settings}],
    )  # fmt: skip


class World:
    def __init__(self, raw, fake: FakeJira) -> None:
        self.raw, self.fake, self.db = raw, fake, scoped(raw)
        self.out = outbound(inner=httpx.ASGITransport(fake))
        self.scans = 0

    async def setup(self, repo_id: str = "r1", **rule):
        await repo(self.raw, repo_id)
        await self.raw.repositories.update_one({"id": repo_id}, {"$set": {"branch": "main"}})
        await lease.acquire(self.raw, "test")
        if not await self.raw.notify_destinations.count_documents({}):
            return await create(self.db, jira(**rule), outbound=self.out)

    async def scan(self, findings=(), *, repo_id: str = "r1", **extra) -> str:
        self.scans += 1
        scan_id = f"s{self.scans}"
        docs = [finding(scan_id, repo_id, **f) for f in findings]
        if docs:
            await self.raw.vulnerabilities.insert_many(docs)
        completed = (datetime.now(UTC) + timedelta(seconds=self.scans)).isoformat()
        scan = {"id": scan_id, "repo_id": repo_id, "tenant_id": "default", "status": "completed",
                "completed_at": completed, "suppressed_findings": [], "suppressed_count": 0,
                "scanner_runs": [{"name": "semgrep", "status": "completed"}]}  # fmt: skip
        await self.raw.scans.insert_one({**scan, **extra})
        await reconcile.run(self.raw)
        await self.drain()
        return scan_id

    async def drain(self, later: float = 0) -> None:
        worker = Worker(self.raw, build_senders(self.out, self.raw))
        if later:  # make backed-off deliveries due
            await self.raw.notify_deliveries.update_many(
                {"state": "pending"}, {"$set": {"next_attempt_at": 0}}
            )
        while await worker.run_once():
            pass

    async def links(self) -> list[dict]:
        return await self.raw.ticket_links.find({}, {"_id": 0}).to_list(None)

    async def rows(self) -> list[dict]:
        return await self.raw.notify_deliveries.find({}, {"_id": 0}).to_list(None)

    def comments(self) -> list[str]:
        return [json.dumps(c) for i in self.fake.issues.values() for c in i["comments"]]


def finding(scan_id: str, repo_id: str = "r1", n: int = 1, **extra) -> dict:
    base = {"id": f"{scan_id}-{repo_id}-f{n}", "scan_id": scan_id, "repo_id": repo_id, "tenant_id": "default",
            "severity": "high", "title": f"SQL injection {n}", "file_path": "app/db.py", "line_start": n,
            "cwe": "CWE-89", "code_snippet": f"run(q + name_{n})", "fingerprint": f"fp-{scan_id}-{n}",
            "detected_by": "Semgrep", "description": f"Query built from input {n}"}  # fmt: skip
    return {**base, **extra}


def dep(n: int, severity: str = "high") -> dict:
    return {"n": n, "category": "dependency", "package": "lodash", "installed_version": "4.0.0",
            "title": f"CVE-2026-000{n} in lodash", "rule_id": f"CVE-2026-000{n}", "cwe": f"CVE-2026-000{n}",
            "severity": severity, "file_path": "package-lock.json", "code_snippet": "lodash@4.0.0"}  # fmt: skip
