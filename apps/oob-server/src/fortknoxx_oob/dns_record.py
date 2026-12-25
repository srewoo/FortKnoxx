"""Turn a lookup of a payload hostname into an Interaction."""

from __future__ import annotations

import hashlib
import logging
import secrets
from collections.abc import Callable

from .config import Settings
from .dns_wire import Query
from .models import Interaction
from .ratelimit import TokenBucketLimiter
from .storage import Storage

QTYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 15: "MX", 16: "TXT", 28: "AAAA", 65: "HTTPS", 255: "ANY"}
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_SPECIAL = frozenset(b'"().;\\@$')


def _presentation(label: bytes) -> str:
    """RFC 1035 s5.1 text: the target picks these bytes and they end up in reports and terminals."""
    return "".join(
        f"\\{chr(byte)}" if byte in _SPECIAL else chr(byte) if 0x20 < byte < 0x7F else f"\\{byte:03d}"
        for byte in label.lower()
    )


class DNSRecorder:
    def __init__(self, settings: Settings, storage: Storage, clock: Callable[[], float], log: logging.Logger) -> None:
        self._ttl_s = settings.interaction_ttl_s
        self._storage = storage
        self._clock = clock
        self._log = log
        # Its own buckets: a UDP source address is easy to forge, so DNS traffic must
        # not be able to use up what an address or a cid is allowed over HTTP.
        self._cids = TokenBucketLimiter(settings.cid_rate_per_s, settings.cid_burst, clock, settings.max_rate_keys)

    async def record(self, cid: str, query: Query, remote: str) -> None:
        if not self._cids.allow(cid):
            await self._storage.count_dropped(cid)
            self._log.warning("interaction_rate_limited", extra={"cid_prefix": cid[:8], "via": "dns"})
            return
        if await self._storage.session_id_for_cid(cid) is None:
            return
        now = self._clock()
        name = ".".join(_presentation(label) for label in query.labels)
        qtype = QTYPE_NAMES.get(query.qtype, f"TYPE{query.qtype}")
        interaction = Interaction(
            id=secrets.token_hex(8), cid=cid, ts=now, expires_at=now + self._ttl_s,
            method=qtype, path=name[:1024], remote_addr=remote, headers={},
            body="", body_sha256=_EMPTY_SHA256, body_truncated=False, via="dns",
        )
        if await self._storage.add_interaction(interaction):
            self._log.info("interaction_recorded", extra={"cid_prefix": cid[:8], "method": qtype, "via": "dns"})
