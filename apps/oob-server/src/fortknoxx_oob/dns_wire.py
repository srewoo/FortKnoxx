"""The small part of the DNS wire format this server needs (RFC 1035 s4, RFC 6891).

Hand-written instead of a DNS library so an internet-facing service parses as
little as possible: one question, no compression in queries, no records except
the EDNS OPT. Anything else is dropped rather than guessed at.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

HEADER = struct.Struct("!6H")
FLAG_QR = 0x8000
FLAG_AA = 0x0400
FLAG_RD = 0x0100
OPCODE_MASK = 0x7800
TYPE_A = 1
TYPE_AAAA = 28
TYPE_OPT = 41
CLASS_IN = 1
NOERROR, NOTIMP, REFUSED, BADVERS = 0, 4, 5, 16
MAX_LABEL = 63
MAX_NAME = 255
EDNS_PAYLOAD = 1232
MAX_EXTRA_RECORDS = 4
_POINTER_TO_QUESTION = 0xC00C  # RFC 1035 s4.1.4: the name that starts right after the header


@dataclass(frozen=True)
class Query:
    txid: int
    flags: int
    labels: tuple[bytes, ...] = ()
    qtype: int = 0
    qclass: int = 0
    question: bytes = b""  # echoed byte for byte: resolvers check the letter case they sent
    edns_version: int | None = None

    @property
    def opcode(self) -> int:
        return (self.flags & OPCODE_MASK) >> 11


class _Malformed(Exception):
    pass


def _read_name(wire: bytes, pos: int) -> tuple[tuple[bytes, ...], int]:
    """Uncompressed name at ``pos``. A query has nothing earlier to point at."""
    labels: list[bytes] = []
    start = pos
    while True:
        if pos >= len(wire):
            raise _Malformed("name runs past the packet")
        length = wire[pos]
        pos += 1
        if length == 0:
            return tuple(labels), pos
        if length > MAX_LABEL or pos + length > len(wire) or pos + length - start >= MAX_NAME:
            raise _Malformed("bad label")
        labels.append(wire[pos : pos + length])
        pos += length


def _read_edns(wire: bytes, pos: int, count: int) -> int | None:
    """Walk the additional records and return the EDNS version, if there is an OPT."""
    version: int | None = None
    for _ in range(count):
        name, pos = _read_name(wire, pos)
        rtype, _cls, ttl, rdlength = struct.unpack_from("!HHIH", wire, pos)
        pos += 10 + rdlength
        if pos > len(wire):
            raise _Malformed("record data cut off")
        if rtype == TYPE_OPT:
            if version is not None or name:
                raise _Malformed("bad OPT record")
            version = (ttl >> 16) & 0xFF
    if pos != len(wire):
        raise _Malformed("trailing bytes")
    return version


def parse_query(wire: bytes) -> Query | None:
    """The query in ``wire``, or None when it must be ignored without a reply."""
    if len(wire) < HEADER.size:
        return None
    txid, flags, qdcount, ancount, nscount, arcount = HEADER.unpack_from(wire)
    if flags & FLAG_QR:  # answering a response would let two servers ping-pong forever
        return None
    if flags & OPCODE_MASK:
        return Query(txid, flags)  # refused as NOTIMP from the header alone
    if qdcount != 1 or ancount or nscount or arcount > MAX_EXTRA_RECORDS:
        return None
    try:
        labels, end = _read_name(wire, HEADER.size)
        qtype, qclass = struct.unpack_from("!2H", wire, end)
        end += 4
        version = _read_edns(wire, end, arcount)
    except (_Malformed, struct.error):
        return None
    return Query(txid, flags, labels, qtype, qclass, wire[HEADER.size : end], version)


def build_response(
    query: Query, rcode: int = NOERROR, rdata: bytes | None = None, ttl: int = 0, authoritative: bool = False
) -> bytes:
    """A reply carrying at most one answer record of the queried type."""
    flags = FLAG_QR | (query.flags & (OPCODE_MASK | FLAG_RD)) | (rcode & 0x0F)
    if authoritative:
        flags |= FLAG_AA
    has_opt = query.edns_version is not None
    out = HEADER.pack(query.txid, flags, bool(query.question), rdata is not None, 0, has_opt) + query.question
    if rdata is not None:
        out += struct.pack("!HHHIH", _POINTER_TO_QUESTION, query.qtype, CLASS_IN, ttl, len(rdata)) + rdata
    if has_opt:  # RFC 6891 s6.1.1: an EDNS query gets an OPT back; it carries the rcode's high bits
        out += b"\x00" + struct.pack("!HHIH", TYPE_OPT, EDNS_PAYLOAD, (rcode >> 4) << 24, 0)
    return out
