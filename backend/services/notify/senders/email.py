"""Plain-text mail: the subject is fixed words and the repository's name, and the
recipients come from the destination's settings only."""

from __future__ import annotations

import socket
import ssl

from engines.api_testing.egress import Resolver, system_resolver
from services.notify.models import Delivery, Destination, Notification, SendResult
from services.notify.senders import text
from services.notify.smtp import Dial, SmtpServer, send_mail


def body(note: Notification) -> str:
    parts = [text.title(note), "\n".join(text.summary(note))]
    parts += [text.finding(line) for line in note.findings]
    parts.append(text.more(note))
    written = [text.inert_links(part) for part in parts if part]
    if link := text.web_link(note):
        written.append(f"Open in FortKnoxx: {link}")
    return "\n\n".join(written) + "\n"


class EmailSender:
    """``context`` and ``dial`` are replaced in tests; the address guard is not."""

    def __init__(
        self,
        resolver: Resolver = system_resolver,
        *,
        context: ssl.SSLContext | None = None,
        dial: Dial = socket.create_connection,
    ) -> None:
        self.resolver, self.context, self.dial = resolver, context, dial

    async def send(self, delivery: Delivery, destination: Destination, secret: str | None) -> SendResult:
        config = destination.config
        if config.get("username") and not secret:
            return SendResult("broken", "no_secret")
        note = Notification.model_validate(delivery.payload)
        server = SmtpServer(config["host"], config["port"], config["security"], config["from_addr"],
                            tuple(config["to"]), config.get("username"))  # fmt: skip
        subject = text.inert_links(f"FortKnoxx: {text.title(note)}")
        return await send_mail(server, secret, subject, body(note),
                               resolver=self.resolver, context=self.context, dial=self.dial)  # fmt: skip
