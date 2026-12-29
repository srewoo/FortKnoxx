"""OpenID Connect sign-in (ADR-030). ``client`` is the only module that imports Authlib."""

from .config import OidcSettings, load_settings

__all__ = ["OidcSettings", "load_settings"]
