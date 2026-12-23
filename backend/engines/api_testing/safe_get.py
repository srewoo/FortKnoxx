"""Which GET addresses are opened just to look around.

A GET should be harmless, but some apps reset, delete or log out with one.
Opening those would change the target, or end the scan's own session.
"""

from __future__ import annotations

import re

_CHANGES_STATE = re.compile(
    r"(?:^|[/_=-])(?:log[-_]?out|log[-_]?off|sign[-_]?out|delete|remove|destroy|erase|reset|drop|clear|purge|wipe"
    r"|flush|create(?!d(?![a-z])|or)|init(?:ialize|db)?(?![a-z])|seed(?![a-z])|migrate|install|uninstall"
    r"|shutdown|restart|reboot|revoke|disable|deactivate|unsubscribe|unregister|cancel(?!l?ed|lation)|populate"
    r"|update(?!s|d)|set(?![a-z])|add(?![a-z])|enable|activate|approve(?!d|rs?(?![a-z]))|reject(?!ed)|ban(?![a-z])"
    r"|unban|block(?![a-z])|unblock|send(?!er)|resend|pay(?![a-z])|transfer(?!s)|refund(?!s)|confirm(?!ed|ation)"
    r"|publish(?!ed|er)|unpublish|run(?![a-z])|exec(?:ute)?(?![a-z])|trigger(?!s)|start(?![a-z])|stop(?![a-z])"
    r"|sync(?![a-z])|promote|grant|subscribe(?!d|rs?(?![a-z]))|vote(?![a-z])|like(?![a-z])|follow(?![a-z]))",
    re.IGNORECASE,
)


def is_safe_to_open(address: str) -> bool:
    """``address``: path and query. False for addresses that, going by their name, do something instead of showing it."""
    return not _CHANGES_STATE.search(address)


# For tools that take URL patterns (ZAP): addresses that, by their name, wipe or stop the application.
WIPES_STATE_URL = r".*/(createdb|initdb|resetdb|reset|dropdb|drop|wipe|purge|shutdown|restart|reboot|uninstall)([/?#].*)?$"
