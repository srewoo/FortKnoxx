"""Authentication and authorisation checks on source code (static analysis only)."""

from .static_analyzer import AuthStaticAnalyzer, AuthVulnerability

__all__ = ["AuthStaticAnalyzer", "AuthVulnerability"]
