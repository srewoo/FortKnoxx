"""A finding with nothing to replay is not reported as failed or fixed (dast-orchestration/V7)."""

from __future__ import annotations

import httpx
import pytest

from services.verify_sandbox import execute_non_destructive_verification
from tests.api.memdb import MemDB
from tests.live.support import TARGET

NOT_AUTOMATIC = "cannot be re-verified automatically"

NO_REQUEST = [
    {"detected_by": "zap_dast", "category": "DAST", "file_path": "/api/x", "url": f"{TARGET}/api/x"},
    {"detected_by": "JwtProbe", "category": "DAST", "file_path": "/api/me", "url": f"{TARGET}/api/me"},
    {
        "detected_by": "FortKnoxx Proof Protocol",
        "category": "DAST",
        "test_id": "FK-BL001",
        "file_path": "/api/o/1",
    },
    {"detected_by": "PageCrawler", "category": "csrf-missing-token", "file_path": f"{TARGET}/form"},
]


async def _verify(finding: dict, handler) -> tuple[dict, dict, list]:
    db = MemDB()
    db.vulnerabilities.docs.append({"id": "f1", "scan_id": "s1", **finding})
    sent: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return handler(request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(record)) as client:
        results = await execute_non_destructive_verification(
            db, scan_id="s1", finding_ids=["f1"], http_client=client
        )
    return results[0], db.vulnerabilities.docs[0], sent


def _ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="hello")


@pytest.mark.asyncio
@pytest.mark.parametrize("finding", NO_REQUEST)
async def test_should_say_it_cannot_be_re_verified(finding):
    result, stored, sent = await _verify(finding, _ok)
    assert result["validation_status"] == "not_verifiable" == stored["validation_status"]
    assert NOT_AUTOMATIC in stored["verification_evidence"]
    assert not sent


HEADER = {
    "title": "Missing X-Frame-Options Header",
    "detected_by": "HeaderProbe",
    "category": "security-headers",
    "file_path": f"{TARGET}/",
}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("handler", "outcome"),
    [
        (_ok, "confirmed"),
        (lambda r: httpx.Response(200, headers={"x-frame-options": "DENY"}), "validation_failed"),
        (lambda r: httpx.Response(404), "not_verifiable"),
        (lambda r: httpx.Response(502), "not_verifiable"),
    ],
)
async def test_should_look_for_the_header_again(handler, outcome):
    result, _, _ = await _verify(HEADER, handler)
    assert result["validation_status"] == outcome


@pytest.mark.asyncio
async def test_should_not_report_an_unreachable_target_as_not_reproduced():
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    result, _, _ = await _verify(HEADER, down)
    assert result["validation_status"] == "not_verifiable"


@pytest.mark.asyncio
async def test_should_say_the_same_when_a_retest_is_asked_for():
    from services.retest import retest_findings

    db = MemDB()
    db.repositories.docs.append({"id": "r1"})
    db.vulnerabilities.docs.append({"id": "f1", "repo_id": "r1", "detected_by": "zap_dast"})

    results = await retest_findings(db, "r1", ["f1"], client_factory=lambda repo: None, cipher=None)

    assert results[0]["outcome"] == "not_retestable" and NOT_AUTOMATIC in results[0]["reason"]


def _answers(status: int):
    return lambda request: httpx.Response(status, text="no")


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [302, 401, 403, 404, 429])
@pytest.mark.parametrize("category", ["cors-reflection", "graphql-introspection"])
async def test_should_not_decide_from_a_refused_request(category, status):
    finding = {"category": category, "file_path": f"{TARGET}/graphql", "title": "t"}

    result, _, _ = await _verify(finding, _answers(status))

    assert result["validation_status"] == "not_verifiable"
    assert str(status) in result["evidence"]


@pytest.mark.asyncio
async def test_should_say_a_cors_header_is_gone_when_the_page_answers():
    finding = {"category": "cors-reflection", "file_path": f"{TARGET}/api", "title": "t"}
    result, _, _ = await _verify(finding, _ok)
    assert result["validation_status"] == "validation_failed"


ACCESS = {
    "detected_by": "FortKnoxx Proof Protocol",
    "category": "DAST",
    "test_id": "FK-BL001",
    "file_path": f"{TARGET}/api/x/1",
    "proof_outcome": "confirmed",
    "replay": {"kind": "bola_read", "url": f"{TARGET}/api/x/1", "template": "/api/x/{id}", "owner_id": "1"},
}


@pytest.mark.asyncio
async def test_should_point_a_finding_with_a_stored_request_to_retest():
    result, _, sent = await _verify(ACCESS, _ok)

    assert result["validation_status"] == "not_verifiable"
    assert "Retest" in result["evidence"] and "no stored request" not in result["evidence"]
    assert not sent


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers", [{"location": "/login"}, {"location": "/login", "x-frame-options": "DENY"}]
)
async def test_should_not_judge_the_headers_of_a_redirect(headers):
    result, _, _ = await _verify(HEADER, lambda r: httpx.Response(302, headers=headers))

    assert result["validation_status"] == "not_verifiable"
    assert "302" in result["evidence"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("category", "response"),
    [
        ("cors-reflection", httpx.Response(405)),
        ("graphql-introspection", httpx.Response(200, json={"errors": [{"message": "Not authenticated"}]})),
    ],
)
async def test_should_not_decide_from_an_answer_that_turned_the_check_away(category, response):
    finding = {"category": category, "file_path": f"{TARGET}/graphql", "title": "t"}

    result, _, _ = await _verify(finding, lambda request: response)

    assert result["validation_status"] == "not_verifiable"
