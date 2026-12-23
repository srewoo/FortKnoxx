"""The real TruffleHog on a repository with several secrets: all are reported, with their lines."""

from __future__ import annotations

import os
import subprocess

import pytest

from scanners.trufflehog_scanner import TruffleHogScanner

pytestmark = pytest.mark.skipif(
    os.environ.get("FORTKNOXX_CONTRACT") != "1", reason="needs real scanner binaries"
)


def _git(path, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=path, check=True
    )


@pytest.mark.asyncio
async def test_all_secrets_with_their_lines(tmp_path):
    # Made-up values, assembled here so that this file isn't reported itself.
    (tmp_path / "token.py").write_text(
        'y = 1\ntoken = "ghp_' + "q7Zp9Lk2Vx4Rt8Wm1Nc6" + 'Hj5Yb3Td0Gs8Ku6E"\n'
    )
    (tmp_path / "url.py").write_text(
        '\n\nu = "https://admin:' + "S3cr3tPassw0rdXyz" + '@db.host.invalid/app"\n'
    )
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "x")
    found = await TruffleHogScanner().scan(str(tmp_path))
    assert {(f["file_path"], f["line_start"]) for f in found} == {("token.py", 2), ("url.py", 3)}
