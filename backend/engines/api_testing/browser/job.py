"""What the runner is asked, and reading its answer as the hostile input it is."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import ValidationError

from engines.api_testing.auth_material import AUTH_HEADERS
from engines.api_testing.browser.contract import BrowserLoginFailed, LoginResult, Pin
from engines.api_testing.egress import EgressBlocked, EgressPolicy
from engines.api_testing.recipe_models import BrowserLogin

_MAX_RESULT = 256 * 1024
_MAX_VALUE = 8192
_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_FORBIDDEN = frozenset(
    {"host", "content-length", "transfer-encoding", "connection", "x-fortknoxx-scan", "cookie"}
)


def split_host(entry: str) -> tuple[str, int]:
    host, _, port = entry.partition(":")
    return host, int(port or 443)


def port_of(url: str) -> int:
    parts = urlsplit(url)
    return parts.port or (443 if parts.scheme == "https" else 80)


def pins_for(recipe: BrowserLogin, policy: EgressPolicy) -> list[Pin]:
    """Every address the browser may connect to. Raises ``EgressBlocked``.

    Third parties are resolved by a policy of their own that refuses private
    addresses: the scan's policy keeps refusing them altogether.
    """
    pins: dict[tuple[str, int], Pin] = {}
    for url in (recipe.login_url, recipe.check_url):
        host, port = (urlsplit(url).hostname or "").lower(), port_of(url)
        pins[host, port] = Pin(host=host, port=port, ip=policy.resolve_pinned(host, port), kind="target")
    others = [(h, "identity") for h in recipe.identity_hosts] + [
        (h, "resource") for h in recipe.resource_hosts
    ]
    public = EgressPolicy(scan_id=policy.scan_id, allowed_hosts={split_host(h)[0] for h, _ in others},
                          allow_private=False, resolver=policy.resolver)  # fmt: skip
    for entry, kind in others:
        host, port = split_host(entry)
        if (host, port) not in pins:
            pins[host, port] = Pin(host=host, port=port, ip=public.resolve_pinned(host, port), kind=kind)
    if len(pins) > 20:
        raise EgressBlocked("too many hosts for one login")
    return list(pins.values())


def read_result(job_dir: Path) -> LoginResult:
    """A compromised browser can write anything here, a link to a backend file included."""
    try:
        descriptor = os.open(job_dir / "result.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise BrowserLoginFailed("crashed", "The browser left no result.") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_RESULT:
            raise BrowserLoginFailed("crashed", "The browser left a result that cannot be read.")
        raw = os.read(descriptor, _MAX_RESULT)
    finally:
        os.close(descriptor)
    try:
        return LoginResult.model_validate_json(raw)
    except ValidationError as exc:
        raise BrowserLoginFailed("crashed", "The browser left a result that is not valid.") from exc


def _clean(value: str, extra: str = "") -> bool:
    return len(value) <= _MAX_VALUE and not set(value) & set("\r\n\0" + extra)


def check_values(result: LoginResult, recipe: BrowserLogin) -> None:
    """Only headers this recipe could yield, and no value that could add a second one."""
    allowed = (AUTH_HEADERS | {h.lower() for h in recipe.capture_headers}
               | {t.header.lower() for t in recipe.token_from}) - _FORBIDDEN  # fmt: skip
    headers = [*result.headers.items(), *result.public_headers.items()]
    good = all(_TOKEN.match(name) and name.lower() in allowed and _clean(value) for name, value in headers)
    good = good and all(_TOKEN.match(c.name) and _clean(c.value, ";") for c in result.cookies)
    if not good:
        raise BrowserLoginFailed("crashed", "The browser reported a header or cookie that may not be sent.")
