"""What the listener answers and records, over real UDP and TCP."""

# ruff: noqa: E402 - the dnspython skip has to come before the imports that need it
from __future__ import annotations

import shutil
import subprocess

import pytest

from conftest import new_payload, poll, register

pytest.importorskip("dns", reason="dnspython is needed to build and check real DNS packets")

import dns.edns
import dns.flags
import dns.message
import dns.opcode
import dns.rcode
import dns.rdataclass

from dns_support import ANSWER_IP, LOOPBACK, ZONE, running


def a_query(name: str, rdtype: str = "A", **kwargs) -> dns.message.Message:
    return dns.message.make_query(name, rdtype, **kwargs)


def addresses(reply: dns.message.Message) -> list[str]:
    return [item.address for rrset in reply.answer for item in rrset]


@pytest.mark.parametrize("transport", ["udp", "tcp"])
def test_should_answer_and_record_a_lookup_of_a_payload_host(server, transport):
    session, cid = server.session_and_cid()
    reply = getattr(server, transport)(a_query(f"{cid}.{ZONE}"))

    assert reply.rcode() == dns.rcode.NOERROR
    assert reply.flags & dns.flags.AA and reply.flags & dns.flags.QR
    assert not reply.flags & dns.flags.RA  # authoritative only: never a resolver
    assert addresses(reply) == [ANSWER_IP]
    assert reply.answer[0].ttl == 60
    (hit,) = poll(server.client, session, cid)
    assert (hit["via"], hit["method"], hit["path"]) == ("dns", "A", f"{cid}.{ZONE}")
    assert hit["remote_addr"] == LOOPBACK
    assert hit["headers"] == {} and hit["body"] == "" and hit["body_truncated"] is False


def test_should_echo_the_question_case_and_still_match_the_cid(server):
    # Resolvers randomise letter case (0x20 encoding) and drop replies that do not echo it.
    session, cid = server.session_and_cid()
    name = f"{cid.upper()}.OoB.eXample.COM"
    query = a_query(name)
    reply = server.udp(query)

    assert reply.question[0].name.to_text() == f"{name}."
    assert addresses(reply) == [ANSWER_IP]
    assert [h["cid"] for h in poll(server.client, session)] == [cid]


def test_should_record_labels_below_a_payload_host(server):
    session, cid = server.session_and_cid()
    server.udp(a_query(f"data.more.{cid}.{ZONE}"))
    (hit,) = poll(server.client, session, cid)
    assert hit["path"] == f"data.more.{cid}.{ZONE}"


def test_should_answer_unknown_cids_the_same_way_and_record_nothing(server):
    session, cid = server.session_and_cid()
    unknown = server.udp(a_query(f"{'0' * 32}.{ZONE}"))
    known = server.udp(a_query(f"{cid}.{ZONE}"))
    assert (unknown.rcode(), addresses(unknown), unknown.flags) == (known.rcode(), addresses(known), known.flags)
    assert [h["cid"] for h in poll(server.client, session)] == [cid]


@pytest.mark.parametrize("end", ["expired", "deleted"])
def test_should_record_nothing_once_the_session_is_over(server, end):
    session, cid = server.session_and_cid()
    storage = server.client.app.state.oob.storage
    if end == "expired":
        server.clock.advance(3601)
    else:
        server.client.delete(
            f"/v1/sessions/{session['session_id']}", headers={"Authorization": f"Bearer {session['secret']}"}
        )
    assert addresses(server.udp(a_query(f"{cid}.{ZONE}"))) == [ANSWER_IP]
    assert not any(storage._interactions.values())


@pytest.mark.parametrize("name", [ZONE, f"ns1.{ZONE}", f"not-a-cid.{ZONE}"])
def test_should_resolve_other_names_in_the_zone_without_recording(server, name):
    session = register(server.client)
    new_payload(server.client, session)
    assert addresses(server.udp(a_query(name))) == [ANSWER_IP]
    assert poll(server.client, session) == []


@pytest.mark.parametrize("name", ["example.org", "example.com", "evil-{zone}", "{zone}.attacker.test"])
def test_should_refuse_names_outside_the_zone(server, name):
    session, cid = server.session_and_cid()
    reply = server.udp(a_query(f"{cid}." + name.format(zone=ZONE)))
    assert reply.rcode() == dns.rcode.REFUSED
    assert not reply.answer and not reply.flags & dns.flags.AA
    assert poll(server.client, session) == []


@pytest.mark.parametrize("rdtype", ["AAAA", "TXT", "MX", "ANY"])
def test_should_say_no_data_for_types_it_does_not_serve_but_still_record(server, rdtype):
    session, cid = server.session_and_cid()
    reply = server.udp(a_query(f"{cid}.{ZONE}", rdtype))
    assert reply.rcode() == dns.rcode.NOERROR and not reply.answer
    assert [h["method"] for h in poll(server.client, session, cid)] == [rdtype]


def test_should_answer_aaaa_when_the_address_is_ipv6():
    with running(dns_answer_ip="2001:db8::7") as srv:
        _, cid = srv.session_and_cid()
        assert addresses(srv.udp(a_query(f"{cid}.{ZONE}", "AAAA"))) == ["2001:db8::7"]
        assert not srv.udp(a_query(f"{cid}.{ZONE}", "A")).answer


def test_should_refuse_other_classes(server):
    session, cid = server.session_and_cid()
    reply = server.udp(a_query(f"{cid}.{ZONE}", rdclass=dns.rdataclass.CH))
    assert reply.rcode() == dns.rcode.REFUSED and not reply.answer
    assert poll(server.client, session) == []


@pytest.mark.parametrize("opcode", [dns.opcode.STATUS, dns.opcode.NOTIFY, dns.opcode.UPDATE])
def test_should_not_implement_other_operations(server, opcode):
    query = a_query(ZONE)
    query.set_opcode(opcode)
    wire = server.raw_udp(query.to_wire(), timeout=2.0)
    assert wire is not None
    assert int.from_bytes(wire[:2], "big") == query.id
    assert wire[3] & 0x0F == dns.rcode.NOTIMP


def test_should_answer_an_edns_query_with_an_opt_record(server):
    _, cid = server.session_and_cid()
    cookie = dns.edns.GenericOption(dns.edns.COOKIE, b"12345678")
    reply = server.udp(a_query(f"{cid}.{ZONE}", use_edns=0, payload=4096, options=[cookie]))
    assert reply.edns == 0 and addresses(reply) == [ANSWER_IP]
    assert server.udp(a_query(f"{cid}.{ZONE}", use_edns=False)).edns == -1


def test_should_answer_badvers_for_an_unknown_edns_version(server):
    session, cid = server.session_and_cid()
    reply = server.udp(a_query(f"{cid}.{ZONE}", use_edns=1))
    assert reply.rcode() == dns.rcode.BADVERS and not reply.answer
    assert poll(server.client, session) == []


def test_should_add_only_a_few_bytes_to_a_query(server):
    # A spoofed source must gain nothing by reflecting queries off this server.
    _, cid = server.session_and_cid()
    wire = a_query(f"{cid}.{ZONE}", use_edns=False).to_wire()
    reply = server.raw_udp(wire, timeout=2.0)
    assert reply is not None and len(reply) <= len(wire) + 16


@pytest.mark.skipif(shutil.which("dig") is None, reason="dig is not installed")
@pytest.mark.parametrize("flag", ["+notcp", "+tcp"])
def test_should_satisfy_the_real_dig_client(server, flag):
    session, cid = server.session_and_cid()
    out = subprocess.run(
        ["dig", f"@{LOOPBACK}", "-p", str(server.port), f"{cid}.{ZONE}", "A", flag,
         "+norecurse", "+tries=1", "+time=2", "+noall", "+answer", "+comments"],
        capture_output=True, text=True, timeout=15, check=True,
    ).stdout
    assert ANSWER_IP in out and "status: NOERROR" in out
    assert "malformed" not in out.lower() and "warning" not in out.lower()
    assert [h["via"] for h in poll(server.client, session, cid)] == ["dns"]
