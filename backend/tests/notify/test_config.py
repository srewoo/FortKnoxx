"""Unit 3: stored destinations. Secrets sealed, connection changes need the secret again."""

from __future__ import annotations

import httpx
import pytest
from pydantic import ValidationError

from services import stored_secrets
from services.notify import config, status
from services.notify.config import ConfigError, DestinationInput, DestinationNotFound
from services.notify.outbound import Outbound
from services.stored_secrets import CredentialStoreUnavailable
from tests.api.memdb import MemDB
from tests.notify.fakes.jira import FakeJira
from tests.notify.support import HOOK, add, outbound, repo, scoped, slack, webhook

pytestmark = pytest.mark.asyncio


def _db():
    raw = MemDB()
    return raw, scoped(raw)


async def test_secret_is_sealed_and_never_returned(lasting_key):
    raw, db = _db()
    made = await add(db, slack())
    stored = raw.notify_destinations.docs[0]
    assert "MADEUPSECRETPART" not in str(stored) and stored_secrets.unseal(stored["secret"]) == HOOK
    assert made.has_secret and made.config == {"url_host": "hooks.slack.com"}
    assert "MADEUPSECRETPART" not in made.model_dump_json()
    assert (await config.list_destinations(db))[0].id == made.id
    assert made.enabled_at and stored["tenant_id"] == "default"


async def test_no_lasting_key_nothing_is_stored(monkeypatch):
    from secrets_vault.encryption import EncryptionService

    monkeypatch.delenv("ENCRYPTION_MASTER_KEY", raising=False)
    monkeypatch.setattr(stored_secrets.seal, "__defaults__", (EncryptionService(),))
    raw, db = _db()
    with pytest.raises(CredentialStoreUnavailable):
        await add(db, slack())
    assert raw.notify_destinations.docs == []


@pytest.mark.parametrize(
    "data",
    [
        {"secret": "https://evil.example.com/services/x"},
        {"secret": "http://hooks.slack.com/services/x"},
        {"secret": "https://hooks.slack.com.evil.example.com/x"},
        {"secret": None},
        {"config": {"url": "https://x.example.com"}},
    ],
)
async def test_slack_takes_only_a_slack_url(lasting_key, data):
    raw, db = _db()
    with pytest.raises(ConfigError):
        await add(db, slack(**data))
    assert raw.notify_destinations.docs == []


@pytest.mark.parametrize(
    "data",
    [
        webhook(secret=None),
        webhook(config={"url": "file:///etc/passwd"}),
        webhook(config={"url": "https://siem.example.com", "extra": 1}),
        DestinationInput(name="t", kind="teams", secret="http://teams.example.com/hook"),
        DestinationInput(name="m", kind="email", secret="pw", config={
            "host": "smtp.example.com", "port": 587, "security": "none", "username": "u",
            "from_addr": "a@example.com", "to": ["b@example.com"]}),
        DestinationInput(name="m", kind="email", config={
            "host": "smtp.example.com", "port": 6379, "security": "starttls",
            "from_addr": "a@example.com", "to": ["b@example.com"]}),
        DestinationInput(name="m", kind="email", config={
            "host": "smtp.example.com", "port": 587, "security": "starttls",
            "from_addr": "a@example.com", "to": ["b@example.com\r\nBcc: x@example.com"]}),
        DestinationInput(name="m", kind="email", config={
            "host": "smtp.example.com", "port": 587, "security": "starttls",
            "from_addr": "a@example.com", "to": []}),
        DestinationInput(name="j", kind="jira", secret="tok", config={
            "flavour": "cloud", "api_base": "https://jira.evil.example.com",
            "browse_url": "https://x.atlassian.net", "email": "a@example.com"}),
        DestinationInput(name="j", kind="jira", secret="tok", config={
            "flavour": "cloud", "api_base": "https://x.atlassian.net",
            "browse_url": "javascript:alert(1)", "email": "a@example.com"}),
        DestinationInput(name="j", kind="jira", secret="tok", config={
            "flavour": "cloud", "api_base": "https://x.atlassian.net",
            "browse_url": "https://x.atlassian.net"}),
    ],
)  # fmt: skip
async def test_bad_settings_are_refused(lasting_key, data):
    raw, db = _db()
    with pytest.raises(ConfigError):
        await add(db, data)
    assert raw.notify_destinations.docs == []


async def test_good_email_and_jira_settings(lasting_key):
    _, db = _db()
    mail = DestinationInput(name="m", kind="email", config={
        "host": "smtp.example.com", "port": 587, "security": "starttls",
        "from_addr": "a@example.com", "to": ["b@example.com"]})  # fmt: skip
    assert not (await add(db, mail)).has_secret
    jira = DestinationInput(name="j", kind="jira", secret="tok", config={
        "flavour": "cloud", "api_base": "https://x.atlassian.net", "browse_url": "https://x.atlassian.net",
        "email": "bot@example.com"}, rules=[{"events": ["finding.new_high"], "jira": {"project_key": "SEC"}}])  # fmt: skip
    far = outbound(inner=httpx.ASGITransport(FakeJira(token="tok")))
    made = await config.create(db, jira, outbound=far)
    assert made.rules[0].jira.project_key == "SEC"


async def test_an_internal_destination_is_refused_at_save(lasting_key):
    _, db = _db()
    with pytest.raises(ConfigError, match="blocked_address"):
        await config.create(db, webhook(), outbound=outbound("10.0.0.3"))


@pytest.mark.parametrize(
    "rules",
    [
        [{"events": ["scan.done"]}],
        [{"repo_id": "not-mine", "events": []}],
        [{"events": []}, {"events": []}],
        [{"events": [], "detail": "full"}],
        [{"events": [], "jira": {"project_key": "SEC"}}],
    ],
)
async def test_bad_rules_are_refused(lasting_key, rules):
    raw, db = _db()
    await repo(raw, "not-mine", tenant="other")
    with pytest.raises((ConfigError, ValidationError)):
        await add(db, slack(rules=rules))
    assert raw.notify_destinations.docs == []


@pytest.mark.parametrize(
    "jira",
    [
        {"project_key": "sec"},
        {"project_key": 'A" OR project != "B'},
        {"project_key": "SEC", "labels": ['x" OR 1=1']},
        {"project_key": "SEC", "extra_fields": {"project": {"key": "OTHER"}}},
        {"project_key": "SEC", "extra_fields": {"summary": "x"}},
    ],
)
async def test_jira_rule_values_cannot_reach_jql_or_replace_fields(jira):
    with pytest.raises(ValidationError):
        slack(rules=[{"events": [], "jira": jira}])


async def test_changing_the_connection_needs_the_secret_again(lasting_key):
    raw, db = _db()
    made = await add(db, webhook())
    moved = webhook(secret=None, config={"url": "https://elsewhere.example.com/in"})
    with pytest.raises(ConfigError, match="secret"):
        await config.update(db, made.id, moved, outbound=outbound())
    renamed = await config.update(db, made.id, webhook(secret=None, name="new"), outbound=outbound())
    assert renamed.name == "new" and renamed.has_secret
    with pytest.raises(ConfigError, match="kind"):
        await config.update(db, made.id, slack(), outbound=outbound())


async def test_reenabling_starts_from_now_and_fixing_clears_broken(lasting_key):
    raw, db = _db()
    made = await add(db, webhook())
    raw.notify_destinations.docs[0].update(enabled_at="2000-01-01", state="broken")
    off = await config.update(db, made.id, webhook(enabled=False), outbound=outbound())
    assert off.enabled_at == "2000-01-01" and off.state == "ok"
    on = await config.update(db, made.id, webhook(secret=None), outbound=outbound())
    assert on.enabled_at > "2026"


async def test_another_tenants_destination_does_not_exist(lasting_key):
    raw, db = _db()
    made = await add(db, webhook())
    other = scoped(raw, "globex")
    with pytest.raises(DestinationNotFound):
        await config.update(other, made.id, webhook(), outbound=outbound())
    assert not await config.delete(other, made.id) and raw.notify_destinations.docs


async def test_changes_are_audited_without_secrets(lasting_key, monkeypatch):
    seen = []

    async def record(**kwargs):
        seen.append(kwargs)
        return True

    monkeypatch.setattr(config, "record_audit", record)
    _, db = _db()
    made = await add(db, slack())
    await config.update(db, made.id, slack(rules=[]), outbound=outbound())
    await config.delete(db, made.id)
    assert [a["action"].split(".")[-1] for a in seen] == ["created", "updated", "deleted"]
    assert seen[1]["diff"]["before"]["rules"] and seen[1]["diff"]["after"]["rules"] == []
    assert "MADEUPSECRETPART" not in str(seen)


async def test_removing_the_mail_user_name_removes_the_stored_password(lasting_key):
    raw, db = _db()
    settings = {"host": "smtp.example.com", "port": 587, "security": "starttls", "username": "bot",
                "from_addr": "a@example.com", "to": ["b@example.com"]}  # fmt: skip
    made = await add(db, DestinationInput(name="m", kind="email", secret="pw", config=settings))
    without = DestinationInput(
        name="m", kind="email", config={**settings, "username": None, "security": "none"}
    )
    changed = await config.update(db, made.id, without, outbound=outbound())
    assert not changed.has_secret and raw.notify_destinations.docs[0]["secret"] is None


def _unresolvable():
    def fails(host, port):
        raise OSError("no such host")

    return Outbound(resolver=fails)


async def test_a_destination_whose_host_is_gone_can_still_be_switched_off(lasting_key):
    _, db = _db()
    made = await add(db, webhook())
    off = await config.update(db, made.id, webhook(enabled=False, secret=None), outbound=_unresolvable())
    assert not off.enabled
    moved = webhook(enabled=False, config={"url": "https://elsewhere.example.com/in"})
    with pytest.raises(ConfigError, match="address"):
        await config.update(db, made.id, moved, outbound=_unresolvable())


async def test_a_dead_delivery_of_a_switched_off_destination_cannot_be_retried(lasting_key):
    raw, db = _db()
    made = await add(db, webhook(enabled=False))
    row = {"id": "d1", "destination_id": made.id, "state": "dead", "tenant_id": "default"}
    raw.notify_deliveries.docs.append(row)
    with pytest.raises(status.NotRetryable, match="switched off"):
        await status.retry(db, "d1")
    assert raw.notify_deliveries.docs[0]["state"] == "dead"
