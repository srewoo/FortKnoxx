"""Stored scans and findings for the report tests: shaped like what the product writes."""

from __future__ import annotations

from typing import Any

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890"


def step(label: str, status: int = 200, **more: Any) -> dict[str, Any]:
    return {"label": label, "identity": "alice", "method": "GET", "url": "https://app.test/orders/9?token=tok-12345678",
            "request_headers": {"Authorization": f"Bearer {JWT}", "Accept": "*/*"}, "status": status,
            "response_headers": {"set-cookie": "sid=abcdef123456"},
            "body_excerpt": '{"owner":"bob@example.com","password":"hunter2secret"}', "body_sha256": "ab" * 32,
            **more}  # fmt: skip


def finding(fid: str, **more: Any) -> dict[str, Any]:
    return {"id": fid, "scan_id": "scan-live", "repo_id": "repo-1", "title": "Bob can read Alice's order",
            "severity": "high", "description": "One user reads another's order.", "url": "https://app.test/orders/9",
            "file_path": "https://app.test/orders/9", "line_start": 1, "detected_by": "FortKnoxx Proof Protocol",
            "test_id": "FK-BL001", "proof_outcome": "confirmed",
            "evidence_bundle": {"chain": [step("baseline"), step("control", 403), step("attack")],
                                "control_vs_attack_diff": "-denied\n+order 9", "reproduce": "curl -sS https://app.test/orders/9"},
            **more}  # fmt: skip


def ledger(*runs: tuple[str, str], **errors: str) -> dict[str, Any]:
    rows = [{"name": name, "status": status, "findings_count": 0, **({"error": errors[name]} if name in errors else {})}
            for name, status in runs]  # fmt: skip
    ran = [r for r in rows if r["status"] == "completed"]
    return {"scanners_executed": ran, "scanners_failed_or_skipped": [r for r in rows if r not in ran]}


def access(**more: Any) -> dict[str, Any]:
    return {"status": "completed", "tests_run": 4, "confirmed": 0, "needs_review": 0, "inconclusive": [],
            "not_run": [], "tests_errored": [], "identities": [{"name": "primary", "login_state": "verified"}],
            **more}  # fmt: skip


ENGAGEMENT = {
    "schema_version": 1, "kind": "live", "execution": "server",
    "requested_by": {"token_id": "tok_req", "principal_kind": "api_token", "role": "security_lead",
                     "person": "token:tok_req"},
    "requested_at": "2026-12-25T10:00:00+00:00",
    "target": {"url": "https://app.test", "environment": "staging", "environment_source": "repository setting"},
    "control_proof": {"status": "verified", "host": "app.test", "verified_at": "2026-12-24T10:00:00+00:00"},
    "approvals": [], "identities": [{"name": "primary", "source": "saved", "login_verified": "unknown"}],
    "scope": None, "options": {"profile": "safe"},
}  # fmt: skip


def live_scan(**more: Any) -> dict[str, Any]:
    return {"id": "scan-live", "repo_id": "repo-1", "scan_type": "dast", "status": "completed",
            "started_at": "2026-12-25T10:00:00+00:00", "completed_at": "2026-12-25T10:05:00+00:00",
            "engagement": ENGAGEMENT, "access_suite": access(), "hidden_total": 0,
            "coverage_ledger": ledger(("AccessSuite", "completed"), ("HeaderProbe", "completed"),
                                      ("ZAP", "not_run"), ZAP="ZAP was not requested"),
            **more}  # fmt: skip
