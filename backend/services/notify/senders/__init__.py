"""The sender of each destination kind. A delivery whose kind has none becomes
``dead`` with code ``no_sender``; it is never reported as delivered."""

from __future__ import annotations

from typing import Any

from services.notify.jira.upsert import JiraSender
from services.notify.models import DestinationKind, Sender
from services.notify.outbound import Outbound
from services.notify.senders.email import EmailSender
from services.notify.senders.slack import SlackSender
from services.notify.senders.teams import TeamsSender
from services.notify.senders.webhook import WebhookSender


def build_senders(outbound: Outbound, raw: Any = None) -> dict[DestinationKind, Sender]:
    """Jira keeps its links in the database, so it is only there with ``raw``."""
    senders: dict[DestinationKind, Sender] = {
        DestinationKind.SLACK: SlackSender(outbound),
        DestinationKind.TEAMS: TeamsSender(outbound),
        DestinationKind.EMAIL: EmailSender(outbound.resolver),
        DestinationKind.WEBHOOK: WebhookSender(outbound),
    }
    if raw is not None:
        senders[DestinationKind.JIRA] = JiraSender(raw, outbound)
    return senders
