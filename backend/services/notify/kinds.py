"""Connection settings of each destination kind, checked before anything is stored."""

from __future__ import annotations

import re
from typing import Any, Literal

import httpx
from pydantic import Field, ValidationError, field_validator

from services.notify.models import DestinationKind, Strict
from services.notify.outbound import Outbound, Unresolved, UnsafeDestination
from services.notify.smtp import SmtpServer, check_server

SLACK_HOSTS = frozenset({"hooks.slack.com", "hooks.slack-gov.com"})
_ADDRESS = re.compile(r"[^\s@<>,;:\"\\\[\]()]+@[A-Za-z0-9.-]+")


class ConfigError(ValueError):
    """The settings can't be used; the message is safe to show."""


class NoSettings(Strict):
    """Slack and Teams: the whole webhook URL is the secret."""


class WebhookSettings(Strict):
    url: str = Field(max_length=2000)


class EmailSettings(Strict):
    host: str = Field(pattern=r"^[A-Za-z0-9.-]+$", max_length=253)
    port: int = Field(ge=1, le=65535)
    security: Literal["starttls", "tls", "none"]
    username: str | None = Field(default=None, max_length=200)
    from_addr: str = Field(max_length=254)
    to: list[str] = Field(min_length=1, max_length=50)

    @field_validator("from_addr", "to")
    @classmethod
    def _addresses(cls, value: str | list[str]) -> str | list[str]:
        for address in [value] if isinstance(value, str) else value:
            if not _ADDRESS.fullmatch(address):
                raise ValueError("Not a plain e-mail address")
        return value


class JiraSettings(Strict):
    flavour: Literal["cloud", "datacenter"]
    api_base: str = Field(max_length=2000)
    browse_url: str = Field(max_length=2000)  # becomes a link in the UI
    email: str | None = Field(default=None, max_length=254)


_MODELS: dict[DestinationKind, type[Strict]] = {
    DestinationKind.SLACK: NoSettings,
    DestinationKind.TEAMS: NoSettings,
    DestinationKind.WEBHOOK: WebhookSettings,
    DestinationKind.EMAIL: EmailSettings,
    DestinationKind.JIRA: JiraSettings,
}
# Changing one of these would send the stored secret somewhere else.
CONNECTION_FIELDS: dict[DestinationKind, tuple[str, ...]] = {
    DestinationKind.WEBHOOK: ("url",),
    DestinationKind.EMAIL: ("host", "port", "security", "username"),
    DestinationKind.JIRA: ("flavour", "api_base", "email"),
}


def parse(kind: DestinationKind, config: dict[str, Any]) -> dict[str, Any]:
    try:
        return _MODELS[kind].model_validate(config).model_dump()
    except ValidationError as exc:
        problems = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        raise ConfigError(f"Invalid {kind} settings: {problems}") from exc


def _web_url(value: str) -> httpx.URL:
    try:
        url = httpx.URL(value)
    except (httpx.InvalidURL, TypeError) as exc:
        raise ConfigError("invalid_url") from exc
    if url.scheme not in ("http", "https") or not url.host:
        raise ConfigError("invalid_url")
    return url


def _check_jira(config: dict[str, Any]) -> None:
    _web_url(config["browse_url"])
    if config["flavour"] != "cloud":
        return
    host = _web_url(config["api_base"]).host.lower()
    if not (host.endswith(".atlassian.net") or host == "api.atlassian.com"):
        raise ConfigError("A Jira Cloud address ends in .atlassian.net, or is api.atlassian.com")
    if not config["email"]:
        raise ConfigError("Jira Cloud needs the account's e-mail address")


async def _check_address(kind: DestinationKind, config: dict, secret: str | None, outbound: Outbound) -> None:
    if kind is DestinationKind.EMAIL:
        server = SmtpServer(config["host"], config["port"], config["security"], config["from_addr"],
                            tuple(config["to"]), config["username"])  # fmt: skip
        await check_server(server, has_password=bool(config["username"]), resolver=outbound.resolver)
    elif kind is DestinationKind.WEBHOOK:
        await outbound.check_url(config["url"])
    elif kind is DestinationKind.JIRA:
        _check_jira(config)
        await outbound.check_url(config["api_base"], require_https=True)
    elif secret is not None:  # Slack and Teams
        if kind is DestinationKind.SLACK and _web_url(secret).host.lower() not in SLACK_HOSTS:
            raise ConfigError("A Slack webhook URL is on hooks.slack.com or hooks.slack-gov.com")
        await outbound.check_url(secret, require_https=True)


async def prepare(
    kind: DestinationKind, config: dict, secret: str | None, stored: dict | None, *, outbound: Outbound,
    enabled: bool = True,
) -> dict[str, Any]:  # fmt: skip
    """The settings to store. ``stored``: the current document when this is a change."""
    parsed = parse(kind, config)
    moved = stored is not None and any(
        stored["config"].get(name) != parsed.get(name) for name in CONNECTION_FIELDS.get(kind, ())
    )
    has_secret = secret is not None or bool(stored and stored.get("secret"))
    needs = kind is not DestinationKind.EMAIL or bool(parsed["username"])
    if moved and needs and secret is None:
        raise ConfigError("Enter the secret again: the connection settings changed")
    if needs and not has_secret:
        raise ConfigError(f"A {kind} destination needs its secret")
    if not needs and secret is not None:
        raise ConfigError("A password needs a user name")
    hook = kind in (DestinationKind.SLACK, DestinationKind.TEAMS)
    # Switching off what is stored must work after its host is gone or became blocked.
    kept = not enabled and stored is not None and secret is None and (hook or parsed == stored["config"])
    if not kept:
        try:
            await _check_address(kind, parsed, secret, outbound)
        except (UnsafeDestination, Unresolved) as exc:
            raise ConfigError(f"The address can't be used: {exc}") from exc
    if not hook:
        return parsed
    return {"url_host": _web_url(secret).host} if secret is not None else stored["config"]  # type: ignore[index]
