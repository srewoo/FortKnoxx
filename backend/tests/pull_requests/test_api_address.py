"""The saved token is sent to the server in the repository's address, port included."""

from __future__ import annotations

import pytest

from services.git_tokens import api_host


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://git.example:8443/a/b.git", "git.example:8443"),
        ("https://git.example:443/a/b", "git.example"),
        ("https://user@www.git.example/a/b", "www.git.example"),
        ("http://git.example/a/b", ""),
        ("git@git.example:a/b.git", ""),
        ("https://git.example:port/a", ""),
        (None, ""),
    ],
)
def test_should_name_the_server_exactly(url, expected):
    assert api_host(url) == expected
