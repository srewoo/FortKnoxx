"""Passwords people make up count; labels, templates and manual examples don't."""

from __future__ import annotations

import pytest

from engines.triage.secret_tier import has_password


@pytest.mark.parametrize(
    ("line", "path"),
    [
        ('DB_PASSWORD = "Summer2024!"', "settings.py"),
        ("db_password: 'Summer2024!'", "a.yml"),
        ("DB_PASSWORD=Summer2024!", ".env.production"),
        ('os.Setenv("DB_PASSWORD", "Summer2024!")', "a.go"),
        ('DB = "postgres://app:hunter2@db.corp.io/x"', "a.py"),
        ("redis://:s3cretpw9@cache.corp.io:6379", "a.txt"),
    ],
)
def test_passwords_in_use(line, path):
    assert has_password(line, path)


@pytest.mark.parametrize(
    ("line", "path"),
    [
        ('const passwordLabel = "Enter your password";', "form.js"),
        ("PASSWORD_FIELD = 'user_password'", "auth.py"),
        ('passwordEncoder = "Pbkdf2.Sha256"', "a.py"),
        ("password: ${DB_PASSWORD_V2}", "a.yml"),
        ("password: {{ .Values.dbPassword1 }}", "a.yaml"),
        ("password = cfg.DbPassword1", "a.py"),
        ("password = readPassword2()", "a.toml"),
        ('passwordPath = "/Account/Reset1"', "a.ts"),
        ('"postgres://postgres:postgres@db.corp.io/x"', "a.py"),
        ('"postgres://user:password@db.corp.io/x"', "a.py"),
        ('"postgres://app:hunter2@localhost/x"', "a.py"),
        ('f"postgres://app:{password}@db.corp.io/x"', "a.py"),
        ('"https://user:hunter2@example.com"', "a.py"),
    ],
)
def test_labels_templates_and_examples(line, path):
    assert not has_password(line, path)
