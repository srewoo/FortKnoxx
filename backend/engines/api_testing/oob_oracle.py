"""Callback addresses for one live scan, and what a callback (or silence) proves (ADR-026).

One session per scan. Nothing is contacted until a check asks for an address
(the injection proofs do, see ``checks/injection_blind.py``). The listener is the one the operator configured: its address
never comes from a request, a repository or the target, and it is reached with
its own client, not the scan's (which may only talk to the target).

A fetch of the address is proof. A name lookup alone is not: safe code resolves
a name before refusing it. A listener that is off, not configured or not
answering means the check was not run, never that the target is safe.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from engines.api_testing.oob import (
    ENV_TOKEN,
    ENV_URL,
    HTTPOOBProvider,
    OOBError,
    OOBPayload,
    OOBProvider,
    wait_for_callback,
)
from engines.api_testing.proof import Verdict
from engines.feature_tiers import experimental_enabled

logger = logging.getLogger(__name__)

FEATURE = "oob_server"
OFF = "callbacks are switched off"
NOT_CONFIGURED = f"no callback listener is configured ({ENV_URL} and {ENV_TOKEN})"
UNREACHABLE = "the callback listener did not answer"
_MAX_PAYLOADS = 500  # per scan; the listener has its own limits as well


@dataclass
class OOBSession:
    scan_id: str
    provider: OOBProvider | None = None
    unavailable: str = ""  # why this scan can have no callback address; set once
    issued: list[str] = field(default_factory=list)
    fetched: int = 0
    looked_up_only: int = 0

    def _open(self) -> OOBProvider | None:
        if self.unavailable:
            return None
        if self.provider is not None:
            return self.provider
        if not experimental_enabled(FEATURE):
            self.unavailable = OFF
            return None
        try:
            self.provider = HTTPOOBProvider.from_env()
        except OOBError:
            self.unavailable = NOT_CONFIGURED
        return self.provider

    async def fresh(self) -> OOBPayload | None:
        """A new address for one phase of one test. None: ``unavailable`` says why the test is not run."""
        provider = self._open()
        if provider is None:
            return None
        if len(self.issued) >= _MAX_PAYLOADS:
            self.unavailable = f"this scan already asked for {_MAX_PAYLOADS} callback addresses"
            return None
        try:
            payload = await provider.new_payload()
        except OOBError as exc:
            logger.warning("callback listener unavailable for scan %s: %s", self.scan_id, exc)
            self.unavailable = UNREACHABLE  # asked once per scan, not once per test
            return None
        self.issued.append(payload.cid)
        return payload

    async def verdict(self, cid: str, *, timeout_s: float, poll_s: float = 1.0) -> Verdict:
        """Was the address fetched? Only an address this scan was given can be asked about."""
        if self.provider is None or cid not in self.issued:
            return Verdict(False, "callback", "", undecided="not a callback address of this scan")
        try:
            result = await wait_for_callback(self.provider, cid, timeout_s=timeout_s, poll_s=poll_s)
        except OOBError as exc:
            logger.warning("callback listener unavailable for scan %s: %s", self.scan_id, exc)
            return Verdict(False, "callback", "", undecided=f"{UNREACHABLE}, so silence proves nothing")
        if result.hit is not None:
            self.fetched += 1
            return Verdict(
                True, "callback", f"the address was fetched ({result.hit.via}, {result.hit.method})"
            )
        self.looked_up_only += result.dns is not None
        return Verdict(False, "callback", "no fetch", undecided=result.undecided or "")

    async def close(self) -> None:
        """Ends the listener session. Safe to call when nothing was ever asked for."""
        provider, self.provider = self.provider, None
        if provider is not None:
            self.unavailable = self.unavailable or "the scan has ended"
            await provider.close()

    def summary(self) -> dict[str, Any] | None:
        """For the scan record; None when no check asked for a callback address."""
        if not self.issued and self.unavailable in ("", "the scan has ended"):
            return None
        warnings = list(getattr(self.provider, "warnings", ()) or ())
        return {
            "status": "used" if self.issued else "not_run",
            "reason": "" if self.issued else self.unavailable,
            "addresses_issued": len(self.issued),
            "fetched": self.fetched,
            "looked_up_only": self.looked_up_only,
            "warnings": warnings[:20],
        }
