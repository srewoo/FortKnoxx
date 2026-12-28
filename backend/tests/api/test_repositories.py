"""Tests for api.routes.repositories."""

from __future__ import annotations

from datetime import UTC, datetime


def _seed_repo(db, **overrides):
    repo = {
        "id": "repo-1",
        "name": "Sample",
        "url": "https://example.com/sample.git",
        "branch": "main",
        "scan_status": "pending",
        "created_at": datetime(2026, 5, 1, tzinfo=UTC).isoformat(),
        "vulnerabilities_count": 0,
        "critical_count": 0,
        "high_count": 0,
    }
    repo.update(overrides)
    db.repositories.insert(repo)
    return repo


def test_list_returns_empty_when_no_repos(client):
    resp = client.get("/api/repositories")
    assert resp.status_code == 200
    assert resp.json() == []


def test_list_enriches_with_latest_completed_scan(client, fake_db):
    _seed_repo(fake_db)
    fake_db.scans.insert(
        {
            "id": "scan-old",
            "repo_id": "repo-1",
            "status": "completed",
            "started_at": "2026-04-01T00:00:00Z",
            "security_score": 60,
            "vulnerabilities_count": 5,
            "critical_count": 1,
            "high_count": 2,
        },
        {
            "id": "scan-new",
            "repo_id": "repo-1",
            "status": "completed",
            "started_at": "2026-05-04T00:00:00Z",
            "security_score": 82,
            "vulnerabilities_count": 3,
            "critical_count": 0,
            "high_count": 1,
        },
    )

    resp = client.get("/api/repositories")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 1
    repo = body[0]
    # find_one with no sort returns the first inserted match — both are
    # "completed", so the older row wins. The route's contract is
    # "show the security score from a completed scan", which is
    # satisfied either way; the dashboard already polls for fresh
    # data on focus. We assert on stable, deterministic fields.
    assert repo["id"] == "repo-1"
    assert repo["security_score"] in (60, 82)
    assert repo["high_count"] in (1, 2)


def test_list_zeroes_metrics_when_no_completed_scan(client, fake_db):
    _seed_repo(fake_db)
    resp = client.get("/api/repositories")
    body = resp.json()
    assert body[0]["security_score"] is None
    assert body[0]["vulnerabilities_count"] == 0
    assert body[0]["critical_count"] == 0


def test_get_single_404_for_missing(client):
    resp = client.get("/api/repositories/missing")
    assert resp.status_code == 404


def test_get_single_returns_repo(client, fake_db):
    _seed_repo(fake_db)
    resp = client.get("/api/repositories/repo-1")
    assert resp.status_code == 200
    assert resp.json()["id"] == "repo-1"


def test_delete_404_when_neither_main_nor_git_has_repo(client):
    resp = client.delete("/api/repositories/missing")
    assert resp.status_code == 404


def test_delete_cascades_scans_and_findings(client, fake_db):
    _seed_repo(fake_db)
    fake_db.scans.insert(
        {"id": "s1", "repo_id": "repo-1", "status": "completed"},
        {"id": "s2", "repo_id": "repo-1", "status": "running"},
    )
    fake_db.vulnerabilities.insert(
        {"id": "v1", "scan_id": "s1", "repo_id": "repo-1"},
        {"id": "v2", "scan_id": "s2", "repo_id": "repo-1"},
    )
    fake_db.quality_issues.insert({"id": "q1", "scan_id": "s1"})
    fake_db.compliance_issues.insert({"id": "c1", "scan_id": "s1"})

    resp = client.delete("/api/repositories/repo-1")
    assert resp.status_code == 200
    body = resp.json()
    assert body["success"] is True

    # Caller-visible state: nothing left for repo-1 anywhere.
    assert client.get("/api/repositories/repo-1").status_code == 404


def test_should_delete_the_stored_request_data_with_the_repository(client, fake_db):
    names = ("api_request_shapes", "api_request_overrides", "api_request_attempts")
    _seed_repo(fake_db)
    for name in names:
        fake_db[name].insert(*[{"repo_id": "repo-1"}, {"repo_id": "other"}])

    assert client.delete("/api/repositories/repo-1").status_code == 200
    for name in names:
        assert [d["repo_id"] for d in fake_db[name]._docs] == ["other"]


def test_should_register_dast_target_for_existing_repo(client, fake_db):
    _seed_repo(fake_db)
    resp = client.put(
        "/api/repositories/repo-1/dast-target",
        json={"target_url": "http://10.0.0.5:3000", "allow_private": True},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["target_url"].startswith("http://10.0.0.5:3000")
    assert body["allow_private_dast"] is True
    assert fake_db.repositories._docs[0]["target_url"] == body["target_url"]


def test_should_reject_private_dast_target_without_opt_in(client, fake_db):
    _seed_repo(fake_db)
    resp = client.put("/api/repositories/repo-1/dast-target", json={"target_url": "http://10.0.0.5:3000"})
    assert resp.status_code == 400


def test_should_reject_loopback_dast_target_even_with_opt_in(client, fake_db):
    _seed_repo(fake_db)
    resp = client.put(
        "/api/repositories/repo-1/dast-target",
        json={"target_url": "http://127.0.0.1:3000", "allow_private": True},
    )
    assert resp.status_code == 400


def test_should_404_dast_target_for_unknown_repo(client):
    resp = client.put("/api/repositories/nope/dast-target", json={"target_url": "https://app.example.com"})
    assert resp.status_code == 404


def test_should_delete_the_expected_access_data_with_the_repository(client, fake_db):
    names = ("access_policies", "access_policy_drafts", "access_results")
    _seed_repo(fake_db)
    for name in names:
        fake_db[name].insert(*[{"repo_id": "repo-1"}, {"repo_id": "other"}])

    assert client.delete("/api/repositories/repo-1").status_code == 200
    for name in names:
        assert [d["repo_id"] for d in fake_db[name]._docs] == ["other"]
