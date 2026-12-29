"""What gets recorded must not lose, hide or distort the evidence."""

# ruff: noqa: E402 - the dnspython skip has to come before the imports that need it
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import auth, new_payload, poll, register

pytest.importorskip("dns", reason="dnspython is needed to build and check real DNS packets")

import dns.message
import dns.name

from dns_support import ZONE, running

SRC = Path(__file__).resolve().parents[1] / "src"


def lookup(srv, name, rdtype: str = "A") -> None:
    assert srv.udp(dns.message.make_query(name, rdtype)) is not None


def dropped(srv, session, cid: str) -> int:
    resp = srv.client.get(
        f"/v1/sessions/{session['session_id']}/interactions", headers=auth(session["secret"]), params={"cid": cid}
    )
    return resp.json()["dropped"]


def wire_for(name: str) -> bytes:
    return dns.message.make_query(name, "A").to_wire()


def test_should_still_resolve_a_payload_host_after_noise_used_up_the_source_limit():
    with running(ip_burst=2, ip_rate_per_s=0.0) as srv:
        session, cid = srv.session_and_cid()
        for _ in range(3):
            srv.raw_udp(wire_for(f"noise.{ZONE}"))
        assert srv.raw_udp(wire_for(f"{cid}.{ZONE}"), timeout=2.0)
        assert [h["via"] for h in poll(srv.client, session, cid)] == ["dns"]
        assert dropped(srv, session, cid) == 0


def test_should_count_lookups_dropped_by_the_source_limit():
    with running(ip_burst=1, ip_rate_per_s=0.0) as srv:
        session, cid = srv.session_and_cid()
        lookup(srv, f"{cid}.{ZONE}")
        assert srv.raw_udp(wire_for(f"{cid}.{ZONE}")) is None
        assert dropped(srv, session, cid) == 1


def test_should_count_lookups_and_hits_dropped_by_the_cid_limit():
    with running(cid_burst=1, cid_rate_per_s=0.0) as srv:
        session, cid = srv.session_and_cid()
        lookup(srv, f"{cid}.{ZONE}")
        lookup(srv, f"{cid}.{ZONE}")
        srv.client.get(f"/i/{cid}")
        srv.client.get(f"/i/{cid}")
        assert dropped(srv, session, cid) == 2  # one DNS, one HTTP


def test_should_never_let_dns_hits_push_out_http_hits():
    with running(max_interactions_per_session=5) as srv:
        session = register(srv.client)
        cids = [new_payload(srv.client, session)["cid"] for _ in range(8)]
        srv.client.get(f"/i/{cids[0]}")
        for cid in cids:
            lookup(srv, f"{cid}.{ZONE}")
        vias = [h["via"] for h in poll(srv.client, session)]
        assert vias.count("path") == 1 and vias.count("dns") == 5


def test_should_record_a_repeated_lookup_once(server):
    session, cid = server.session_and_cid()
    for rdtype in ("A", "A", "AAAA", "A"):
        lookup(server, f"{cid}.{ZONE}", rdtype)
    lookup(server, f"data.{cid}.{ZONE}")
    hits = poll(server.client, session, cid)
    # Both sides sorted: the cid is random, so it can sort before or after "data".
    assert sorted((h["method"], h["path"]) for h in hits) == sorted([
        ("A", f"{cid}.{ZONE}"), ("A", f"data.{cid}.{ZONE}"), ("AAAA", f"{cid}.{ZONE}"),
    ])


def test_should_escape_labels_chosen_by_the_target(server):
    session, cid = server.session_and_cid()
    hostile = (b"\x1b[2J\nFake\x00.x\\;", cid.encode(), *ZONE.encode().split(b"."), b"")
    lookup(server, dns.name.Name(hostile))
    (hit,) = poll(server.client, session, cid)
    assert hit["path"].isprintable()
    # The same RFC 1035 s5.1 text a maintained library produces.
    assert hit["path"] == dns.name.Name([part.lower() for part in hostile]).to_text(omit_final_dot=True)


def settings_log(env: dict[str, str]) -> list[str]:
    code = "from fortknoxx_oob.config import Settings\nSettings.from_env()\n"
    done = subprocess.run(
        [sys.executable, "-c", code], env={**os.environ, **env, "PYTHONPATH": str(SRC)},
        capture_output=True, text=True, timeout=30, check=True,
    )
    return [json.loads(line)["message"] for line in done.stdout.splitlines()]


@pytest.mark.parametrize(
    "base", ["", "http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080", "http://0.0.0.0:8080"]
)
def test_should_warn_when_targets_cannot_reach_the_payload_address(base):
    assert "public_base_unreachable" in settings_log({"FORTKNOXX_OOB_PUBLIC_BASE": base})


def test_should_not_warn_for_an_address_others_can_reach():
    assert settings_log({"FORTKNOXX_OOB_PUBLIC_BASE": "http://10.0.0.5:8080"}) == []
