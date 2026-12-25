"""Unit 4: SMTP to a fake relay over real sockets and real TLS, through the address guard."""

from __future__ import annotations

from email import message_from_bytes, policy

import pytest

from services.notify.outbound import UnsafeDestination
from services.notify.smtp import SmtpServer, check_server, send_mail
from tests.notify.fakes.smtp import HOSTNAME, FakeSMTP

PUBLIC = "93.184.216.34"
PASSWORD = "made-up-relay-password"  # noqa: S105


def _server(**extra) -> SmtpServer:
    base = {"host": HOSTNAME, "port": 587, "security": "starttls", "username": "bot",
            "from_addr": "fk@example.com", "recipients": ("a@example.com", "b@example.com")}  # fmt: skip
    return SmtpServer(**{**base, **extra})


async def _send(fake: FakeSMTP, server: SmtpServer, password: str | None = PASSWORD, **kwargs):
    options = {"resolver": lambda h, p: [PUBLIC], "context": fake.client_context, "dial": fake.dial}
    return await send_mail(server, password, "Scan finished", "body text", **{**options, **kwargs})


@pytest.mark.asyncio
async def test_starttls_then_login_and_send_to_the_pinned_address():
    with FakeSMTP() as fake:
        result = await _send(fake, _server())
    assert (result.outcome, result.code) == ("delivered", "")
    assert fake.dialled == [(PUBLIC, 587)]
    assert fake.auth == [[b"bot", PASSWORD.encode()]]
    assert all(secure for verb, secure in fake.commands if verb in ("AUTH", "MAIL", "DATA"))
    message = message_from_bytes(fake.messages[0], policy=policy.default)
    assert message["Subject"] == "Scan finished" and "b@example.com" in message["To"]
    assert message.get_content_type() == "text/plain"


@pytest.mark.asyncio
async def test_implicit_tls():
    with FakeSMTP(implicit_tls=True) as fake:
        result = await _send(fake, _server(port=465, security="tls"))
    assert result.outcome == "delivered" and fake.messages


@pytest.mark.asyncio
async def test_a_stripped_starttls_offer_sends_nothing():
    with FakeSMTP(starttls=False) as fake:
        result = await _send(fake, _server())
    assert (result.outcome, result.code) == ("broken", "starttls_not_offered")
    assert not fake.auth and not fake.messages


@pytest.mark.asyncio
async def test_an_untrusted_certificate_sends_nothing():
    other = FakeSMTP().client_context
    with FakeSMTP() as fake:
        result = await _send(fake, _server(), context=other)
    assert (result.outcome, result.code) == ("broken", "tls_failed")
    assert not fake.auth and not fake.messages


@pytest.mark.asyncio
async def test_no_password_without_tls():
    with FakeSMTP() as fake:
        with pytest.raises(UnsafeDestination, match="tls_required"):
            await check_server(_server(security="none"), has_password=True, resolver=lambda h, p: [PUBLIC])
        result = await _send(fake, _server(security="none"))
    assert result.outcome == "broken" and fake.commands == []


@pytest.mark.asyncio
async def test_without_password_plain_is_allowed():
    with FakeSMTP() as fake:
        result = await _send(fake, _server(security="none", port=25, username=None), None)
    assert result.outcome == "delivered" and not fake.auth


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "10.0.0.2", "::ffff:100.100.100.200"])
@pytest.mark.asyncio
async def test_internal_relays_are_blocked(address):
    with FakeSMTP() as fake:
        result = await _send(fake, _server(), resolver=lambda h, p: [address])
    assert (result.outcome, result.code) == ("broken", "blocked_address") and fake.dialled == []


@pytest.mark.asyncio
async def test_odd_ports_need_the_operator(monkeypatch):
    def resolver(host, port):
        return [PUBLIC]

    with pytest.raises(UnsafeDestination, match="port_not_allowed"):
        await check_server(_server(port=6379), has_password=True, resolver=resolver)
    monkeypatch.setenv("FORTKNOXX_NOTIFY_PRIVATE_HOSTS", HOSTNAME)
    assert await check_server(_server(port=6379), has_password=True, resolver=resolver) == PUBLIC


@pytest.mark.parametrize(
    ("command", "reply", "outcome", "code"),
    [
        ("AUTH", "535 5.7.8 bad credentials", "broken", "auth_failed"),
        ("MAIL", "451 4.3.0 try later", "retry", "smtp_451"),
        ("MAIL", "553 5.1.8 sender rejected", "dead", "smtp_553"),
        ("DATA", "554 5.6.0 refused", "dead", "smtp_554"),
    ],
)
@pytest.mark.asyncio
async def test_relay_errors(command, reply, outcome, code):
    with FakeSMTP() as fake:
        fake.replies[command] = reply
        result = await _send(fake, _server())
    assert (result.outcome, result.code) == (outcome, code) and not fake.messages


@pytest.mark.parametrize(
    ("reply", "outcome"), [("550 5.1.1 no such user", "dead"), ("450 4.2.1 later", "retry")]
)
@pytest.mark.asyncio
async def test_every_recipient_refused(reply, outcome):
    with FakeSMTP() as fake:
        fake.refuse = {"a@example.com": reply, "b@example.com": reply}
        result = await _send(fake, _server())
    assert result.outcome == outcome and not fake.messages


@pytest.mark.asyncio
async def test_some_recipients_refused_is_delivered_and_said():
    with FakeSMTP() as fake:
        fake.refuse = {"a@example.com": "550 no such user"}
        result = await _send(fake, _server())
    assert (result.outcome, result.code) == ("delivered", "recipients_refused:1") and fake.messages


@pytest.mark.asyncio
async def test_a_relay_that_is_down_is_retried():
    def dial(address, timeout, source=None):
        raise ConnectionRefusedError

    result = await send_mail(_server(), PASSWORD, "s", "b", resolver=lambda h, p: [PUBLIC], dial=dial)
    assert (result.outcome, result.code) == ("retry", "network_error")


@pytest.mark.asyncio
async def test_a_subject_cannot_add_headers():
    with FakeSMTP() as fake:
        options = {"resolver": lambda h, p: [PUBLIC], "context": fake.client_context, "dial": fake.dial}
        await send_mail(_server(), PASSWORD, "repo\r\nBcc: spy@example.com", "b", **options)
    message = message_from_bytes(fake.messages[0], policy=policy.default)
    assert message["Bcc"] is None and "spy@" in message["Subject"]
