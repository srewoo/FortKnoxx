"""What an earlier attempt of the same scan stored, when a queued scan is run again.

WHY: findings are stored as the scan goes, so a second attempt would store each
one twice. Nothing is removed up front, because this attempt may find the target
down or be stopped early. An earlier row is replaced when the same finding is
stored again (and hands over the decision a person made on it). The rows never
seen again are dropped only when this attempt ran to its end.
"""

from __future__ import annotations

from typing import Any

_DECISION = ("triage_status", "triage_owner", "triage_reason", "triage_due_date", "triage_updated_at",
             "risk_acceptance")  # fmt: skip
_MAX_ROWS = 10_000


def _key(finding: dict[str, Any]) -> str:
    return str(finding.get("fingerprint"))


def _place(finding: dict[str, Any]) -> tuple[str, ...]:
    return tuple(str(finding.get(k) or "") for k in ("file_path", "url", "title"))


class EarlierAttempt:
    def __init__(self, db: Any, scan_id: str, repo_id: str) -> None:
        self.db, self.this = db, {"scan_id": scan_id, "repo_id": repo_id}
        self._left: dict[str, list[dict[str, Any]]] = {}
        self._decided: dict[str, dict[str, Any]] = {}
        self._seen: set[str] = set()

    async def load(self) -> list[dict[str, Any]]:
        """Every earlier row: each is still a finding of this scan until it is replaced."""
        rows = await self.db.vulnerabilities.find(self.this, {"_id": 0}).to_list(_MAX_ROWS)
        for row in rows:
            self._left.setdefault(_key(row), []).append(row)
        decided = (row for row in rows if row.get("triage_updated_at"))
        for row in sorted(decided, key=lambda row: str(row.get("triage_updated_at"))):
            self._decided[_key(row)] = row  # the newest decision wins
        return rows

    async def take_over(self, found: list[dict[str, Any]]) -> set[str]:
        """Replace one earlier row per finding seen again; return the ids of the rows replaced."""
        replaced: set[str] = set()
        for finding in found:
            key = _key(finding)
            self._seen.add(key)
            if decision := self._decided.get(key):
                finding.update({k: decision[k] for k in _DECISION if decision.get(k) is not None})
            if old := self._left.get(key):
                same = next((i for i, row in enumerate(old) if _place(row) == _place(finding)), 0)
                replaced.add(old.pop(same)["id"])
        await self._delete(replaced)
        return replaced

    async def drop_unseen(self) -> set[str]:
        """For an attempt that completed: what it did not find again is no longer a finding.
        A decided row stays unless the same finding was stored anew and carries the decision."""
        gone = {
            row["id"]
            for key, rows in self._left.items()
            for row in rows
            if key in self._seen or not row.get("triage_updated_at")
        }
        await self._delete(gone)
        return gone

    def unseen(self) -> int:
        return sum(len(rows) for key, rows in self._left.items() if key not in self._seen)

    async def _delete(self, ids: set[str]) -> None:
        for row_id in ids:
            await self.db.vulnerabilities.delete_one({**self.this, "id": row_id})
