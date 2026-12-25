"""What to answer: authoritative for one zone, everything else refused."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .capture import CID_RE
from .dns_wire import BADVERS, CLASS_IN, NOTIMP, REFUSED, TYPE_A, TYPE_AAAA, Query, build_response


@dataclass(frozen=True)
class Answer:
    wire: bytes
    cid: str | None = None  # set when the lookup was for a payload hostname


class Zone:
    def __init__(self, domain: str, answer_ip: str, ttl: int) -> None:
        self._labels = tuple(domain.encode("ascii").split(b"."))
        self._address = ipaddress.ip_address(answer_ip)
        self._address_type = TYPE_A if self._address.version == 4 else TYPE_AAAA
        self._ttl = ttl

    def answer(self, query: Query) -> Answer:
        if query.opcode:
            return Answer(build_response(query, NOTIMP))
        if query.edns_version:
            return Answer(build_response(query, BADVERS))
        depth = len(query.labels) - len(self._labels)
        suffix = tuple(label.lower() for label in query.labels[max(depth, 0) :])
        if query.qclass != CLASS_IN or depth < 0 or suffix != self._labels:
            return Answer(build_response(query, REFUSED))
        # Every name in the zone resolves, known cid or not: the server is not an oracle,
        # and its own nameserver name has to resolve too.
        rdata = self._address.packed if query.qtype == self._address_type else None
        wire = build_response(query, rdata=rdata, ttl=self._ttl, authoritative=True)
        return Answer(wire, _cid(query.labels[:depth]))


def _cid(below_zone: tuple[bytes, ...]) -> str | None:
    if not below_zone:
        return None
    label = below_zone[-1].lower().decode("ascii", errors="replace")
    return label if CID_RE.match(label) else None
