"""Storage interface plus the in-memory implementation.

A multi-replica deployment needs a shared backend (Redis) implementing
``Storage``: an interaction recorded by replica A must be visible to a poll
served by replica B. The in-memory backend is single-process only.
"""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable
from typing import Protocol

from .models import Interaction, Session


class CapacityError(Exception):
    """A hard cap (sessions or payloads per session) was reached."""


class Storage(Protocol):
    async def create_session(self, session: Session) -> None: ...
    async def get_session(self, session_id: str) -> Session | None: ...
    async def delete_session(self, session_id: str) -> bool: ...
    async def add_cid(self, session_id: str, cid: str) -> None: ...
    async def session_id_for_cid(self, cid: str) -> str | None: ...
    async def add_interaction(self, interaction: Interaction) -> bool: ...
    async def list_interactions(self, session_id: str, cid: str | None = None) -> list[Interaction]: ...
    async def count_dropped(self, cid: str) -> None: ...
    async def dropped(self, session_id: str, cid: str | None = None) -> int: ...
    async def purge_expired(self) -> int: ...


class MemoryStorage:
    """Not thread-safe by design: every method runs to completion without awaiting."""

    def __init__(
        self,
        clock: Callable[[], float],
        max_sessions: int,
        max_payloads_per_session: int,
        max_interactions_per_session: int,
    ) -> None:
        self._clock = clock
        self._max_sessions = max_sessions
        self._max_payloads = max_payloads_per_session
        self._max_interactions = max_interactions_per_session
        self._sessions: dict[str, Session] = {}
        self._cid_index: dict[str, str] = {}
        self._interactions: dict[str, deque[Interaction]] = {}
        # Apart from HTTP: one lookup costs far less than one fetch, and lookups
        # must never push out the stronger evidence.
        self._lookups: dict[str, deque[Interaction]] = {}
        self._dropped: dict[str, Counter[str]] = {}

    def _drop(self, session_id: str) -> bool:
        session = self._sessions.pop(session_id, None)
        self._interactions.pop(session_id, None)
        self._lookups.pop(session_id, None)
        self._dropped.pop(session_id, None)
        if session is None:
            return False
        for cid in session.cids:
            self._cid_index.pop(cid, None)
        return True

    def _live(self, session_id: str) -> Session | None:
        session = self._sessions.get(session_id)
        if session is not None and session.expires_at <= self._clock():
            self._drop(session_id)
            return None
        return session

    async def create_session(self, session: Session) -> None:
        if len(self._sessions) >= self._max_sessions:
            await self.purge_expired()
        if len(self._sessions) >= self._max_sessions:
            raise CapacityError("max sessions reached")
        self._sessions[session.id] = session
        self._interactions[session.id] = deque(maxlen=self._max_interactions)
        self._lookups[session.id] = deque(maxlen=self._max_interactions)
        self._dropped[session.id] = Counter()

    async def get_session(self, session_id: str) -> Session | None:
        return self._live(session_id)

    async def delete_session(self, session_id: str) -> bool:
        return self._drop(session_id)

    async def add_cid(self, session_id: str, cid: str) -> None:
        session = self._live(session_id)
        if session is None:
            raise KeyError(session_id)
        if len(session.cids) >= self._max_payloads:
            raise CapacityError("max payloads per session reached")
        session.cids.add(cid)
        self._cid_index[cid] = session_id

    async def session_id_for_cid(self, cid: str) -> str | None:
        session_id = self._cid_index.get(cid)
        if session_id is None or self._live(session_id) is None:
            return None
        return session_id

    async def add_interaction(self, interaction: Interaction) -> bool:
        session_id = await self.session_id_for_cid(interaction.cid)
        if session_id is None:
            return False
        if interaction.via != "dns":
            self._interactions[session_id].append(interaction)  # deque maxlen drops the oldest
            return True
        seen = (interaction.cid, interaction.method, interaction.path)
        if any((i.cid, i.method, i.path) == seen for i in self._lookups[session_id]):
            return False  # resolver retries say nothing new
        self._lookups[session_id].append(interaction)
        return True

    async def list_interactions(self, session_id: str, cid: str | None = None) -> list[Interaction]:
        if self._live(session_id) is None:
            return []
        now = self._clock()
        both = [*self._interactions.get(session_id, ()), *self._lookups.get(session_id, ())]
        live = [i for i in both if i.expires_at > now and (cid is None or i.cid == cid)]
        return sorted(live, key=lambda i: i.ts)

    async def count_dropped(self, cid: str) -> None:
        session_id = await self.session_id_for_cid(cid)
        if session_id is not None:
            self._dropped[session_id][cid] += 1

    async def dropped(self, session_id: str, cid: str | None = None) -> int:
        if self._live(session_id) is None:
            return 0
        counts = self._dropped.get(session_id, Counter())
        return sum(counts.values()) if cid is None else counts[cid]

    async def purge_expired(self) -> int:
        now = self._clock()
        removed = 0
        for session_id in [sid for sid, s in self._sessions.items() if s.expires_at <= now]:
            self._drop(session_id)
            removed += 1
        for queue in (*self._interactions.values(), *self._lookups.values()):
            stale = [i for i in queue if i.expires_at <= now]
            for item in stale:
                queue.remove(item)
            removed += len(stale)
        return removed
