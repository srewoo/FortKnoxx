"""Who counts as "somebody else" when two people are required."""

from __future__ import annotations

import pytest

from auth.identity import actor_id, may_second, person_id
from auth.models import UserRole
from auth.principal import Principal
from services.dismissal_review import check_decision

SESSION = Principal(token_id="usr_a", kind="user", role=UserRole.SECURITY_LEAD, user_id="usr_a")
OWNED = Principal(token_id="abc", kind="api_token", role=UserRole.SECURITY_LEAD, user_id="usr_b")
SERVICE = Principal(token_id="svc", kind="service", role=UserRole.SECURITY_LEAD)


def test_should_name_the_person_behind_a_session_or_an_owned_token():
    assert [actor_id(p) for p in (SESSION, OWNED, SERVICE)] == ["usr_a", "usr_b", "svc"]
    assert [person_id(p) for p in (SESSION, OWNED, SERVICE)] == ["usr_a", "usr_b", None]


def test_should_let_only_another_signed_in_person_be_the_second():
    assert may_second("usr_x", SESSION)
    for requester, principal in (("usr_a", SESSION), (None, SESSION), ("usr_x", OWNED), ("usr_x", SERVICE)):
        assert not may_second(requester, principal)


def _finding(user: str | None, token: str) -> dict:
    record = {"id": "d1", "state": "pending", "status": "false_positive", "previous_status": "open",
              "requested_by": token, "requested_by_user": user}  # fmt: skip
    return {"dismissal": record}


@pytest.fixture
def sso_on(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_OIDC_ISSUER", "https://idp.test")


@pytest.mark.parametrize("decider", [OWNED, SERVICE], ids=["owned-token", "service-token"])
def test_should_not_let_a_token_approve_a_dismissal_when_sso_is_on(sso_on, decider):
    with pytest.raises(PermissionError, match="signed-in"):
        check_decision(_finding("usr_x", "usr_x"), "d1", decider, approve=True, reason=None)


def test_should_not_approve_a_request_that_names_no_person_when_sso_is_on(sso_on):
    with pytest.raises(PermissionError, match="Ask again"):
        check_decision(_finding(None, "tok"), "d1", SESSION, approve=True, reason=None)
    assert check_decision(_finding("usr_x", "usr_x"), "d1", SESSION, approve=True, reason=None)
    # Rejecting keeps the finding in the gate, so it needs no second person.
    assert check_decision(_finding(None, "tok"), "d1", SERVICE, approve=False, reason="not a false positive")


def test_should_keep_the_token_rule_without_sso(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_OIDC_ISSUER", raising=False)
    assert check_decision(_finding(None, "tok"), "d1", SERVICE, approve=True, reason=None)
    with pytest.raises(PermissionError):
        check_decision(_finding("usr_a", "usr_a"), "d1", SESSION, approve=True, reason=None)
