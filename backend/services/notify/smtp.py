"""SMTP through the same address guard as HTTP.

``smtplib`` resolves names itself, so ``_get_socket`` (private in CPython, covered
by tests/notify/test_smtp.py) connects to the checked address while the host name
stays in place for the certificate check.
"""

from __future__ import annotations

import asyncio
import re
import smtplib
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any, Literal

from engines.api_testing.egress import Resolver, system_resolver
from services.notify.models import SendResult
from services.notify.outbound import Unresolved, UnsafeDestination, private_hosts, resolve_guarded

ALLOWED_PORTS = frozenset({25, 465, 587, 2525})
_TIMEOUT_S = 15.0
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")

Dial = Callable[..., socket.socket]


@dataclass(frozen=True)
class SmtpServer:
    host: str
    port: int
    security: Literal["starttls", "tls", "none"]
    from_addr: str
    recipients: tuple[str, ...]
    username: str | None = None


class _Pinned(smtplib.SMTP):
    def __init__(self, host: str, port: int, ip: str, dial: Dial, **kwargs: Any) -> None:
        self._ip, self._dial = ip, dial
        super().__init__(host, port, local_hostname="fortknoxx", timeout=_TIMEOUT_S, **kwargs)

    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        return self._dial((self._ip, port), timeout, None)


class _PinnedSSL(smtplib.SMTP_SSL, _Pinned):
    """SMTP_SSL wraps whatever ``_Pinned._get_socket`` returns, checking the host name."""

    def __init__(self, host: str, port: int, ip: str, dial: Dial, context: ssl.SSLContext) -> None:
        self._ip, self._dial = ip, dial
        super().__init__(host, port, local_hostname="fortknoxx", timeout=_TIMEOUT_S, context=context)


async def check_server(
    server: SmtpServer, *, has_password: bool, resolver: Resolver = system_resolver
) -> str:
    """The pinned address, or why this relay may not be used."""
    if has_password and server.security == "none":
        raise UnsafeDestination("tls_required")
    if server.port not in ALLOWED_PORTS and server.host.lower().rstrip(".") not in private_hosts():
        raise UnsafeDestination("port_not_allowed")
    return await resolve_guarded(server.host, server.port, resolver=resolver)


def _message(server: SmtpServer, subject: str, body: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = server.from_addr
    message["To"] = ", ".join(server.recipients)
    message["Subject"] = _CONTROL.sub(" ", subject)[:200]
    message["Date"] = formatdate()
    message["Message-ID"] = make_msgid(domain="fortknoxx")
    message.set_content(body)
    return message


def _transmit(
    server: SmtpServer,
    ip: str,
    password: str | None,
    message: EmailMessage,
    context: ssl.SSLContext,
    dial: Dial,
) -> dict[str, tuple[int, bytes]]:
    if server.security == "tls":
        client: smtplib.SMTP = _PinnedSSL(server.host, server.port, ip, dial, context)
    else:
        client = _Pinned(server.host, server.port, ip, dial)
    with client:
        if server.security == "starttls":
            client.starttls(context=context)  # raises when not offered: never carry on in clear text
        if server.username and password:
            client.login(server.username, password)
        return client.send_message(message)


def _by_code(code: int) -> SendResult:
    return SendResult("retry" if 400 <= code < 500 else "dead", f"smtp_{code}")


def _failed(exc: Exception) -> SendResult:
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return SendResult("broken", "auth_failed") if exc.smtp_code == 535 else _by_code(exc.smtp_code)
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        codes = [code for code, _ in exc.recipients.values()]
        temporary = any(400 <= code < 500 for code in codes)
        return SendResult("retry" if temporary else "dead", "recipients_refused")
    if isinstance(exc, smtplib.SMTPNotSupportedError):
        return SendResult("broken", "starttls_not_offered" if "STARTTLS" in str(exc) else "auth_not_offered")
    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return SendResult("retry", "network_error")
    if isinstance(exc, smtplib.SMTPResponseException):
        return _by_code(exc.smtp_code)
    if isinstance(exc, ssl.SSLError):
        return SendResult("broken", "tls_failed")
    if isinstance(exc, TimeoutError):
        return SendResult("retry", "timeout")
    return SendResult("retry", "network_error")


async def send_mail(
    server: SmtpServer,
    password: str | None,
    subject: str,
    body: str,
    *,
    resolver: Resolver = system_resolver,
    context: ssl.SSLContext | None = None,
    dial: Dial = socket.create_connection,
) -> SendResult:
    try:
        ip = await check_server(server, has_password=bool(password), resolver=resolver)
    except UnsafeDestination as exc:
        return SendResult("broken", str(exc))
    except Unresolved:
        return SendResult("retry", "dns_failed")
    message = _message(server, subject, body)
    tls = context or ssl.create_default_context()
    try:
        refused = await asyncio.to_thread(_transmit, server, ip, password, message, tls, dial)
    except (smtplib.SMTPException, OSError) as exc:
        return _failed(exc)
    return SendResult("delivered", f"recipients_refused:{len(refused)}" if refused else "")
