"""Jira issues for findings (ADR-031). ``client_for`` picks the flavour of a destination."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from services.notify.jira.client import JiraClient
from services.notify.jira.cloud import CloudJira
from services.notify.jira.datacenter import DataCenterJira
from services.notify.outbound import Outbound

__all__ = ["client_for"]


def client_for(config: Mapping[str, Any], secret: str, outbound: Outbound) -> JiraClient:
    if config["flavour"] == "cloud":
        return CloudJira(config["api_base"], config["email"], secret, outbound)
    return DataCenterJira(config["api_base"], secret, outbound)
