"""Roles, shared by API tokens, the permission matrix and the UI."""

from enum import Enum


class UserRole(str, Enum):
    ADMIN = "admin"  # everything in its tenant
    SECURITY_LEAD = "security_lead"  # scans, triage, approvals; no secrets or tokens
    DEVELOPER = "developer"  # scan and triage assigned repositories
    AUDITOR = "auditor"  # read-only, assigned repositories
