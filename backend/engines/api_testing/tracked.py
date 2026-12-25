"""The objects one proof creates, and their removal when it ends."""

from __future__ import annotations

from typing import Any

from engines.api_testing.created import CreatedObjects, Creation, Made, created_by
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest


class Tracked:
    def __init__(self, collection_url: str) -> None:
        self.collection_url = collection_url.rstrip("/")
        self.ledger: CreatedObjects | None = None
        self.mine: list[Made] = []
        self.stuck = False  # the application kept something this proof tried to delete

    async def create(
        self,
        label: str,
        session: IdentitySession,
        body: dict[str, Any],
        *,
        also: tuple[IdentitySession, ...] = (),
        elevated: str = "",
    ) -> Creation:
        self.ledger = created_by(session.client)
        created = await self.ledger.create(
            label, session, self.collection_url, body, also=also, elevated=elevated
        )
        if created.made:
            self.mine.append(created.made)
        return created

    async def drop(self, made: Made) -> None:
        """Delete one object now rather than at the end."""
        if self.ledger and not await self.ledger.remove(made):
            self.stuck = True

    async def cleanup(self, test: ProofTest) -> None:
        """Delete what is left, and say in the finding what the application would not delete."""
        left = await self.ledger.discard(self.mine) if self.ledger else []
        if not left:
            return
        test.left_data = test.left_listed = True
        names = [f"{m.url} (holds {m.elevated})" if m.elevated else m.url for m in left]
        test.description += (
            f" The application refused to delete what this test created. Please remove: {', '.join(names)}."
        )

    def owned_by(self, test: ProofTest) -> ProofTest:
        async def cleanup() -> None:
            await self.cleanup(test)

        test.cleanup = cleanup
        return test
