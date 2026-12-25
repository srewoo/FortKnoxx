"""The rebuilt address must mean the same host to every parser that may read it."""

from __future__ import annotations

from urllib.parse import urlsplit

import httpx
import pytest
from urllib3.util import parse_url

from services.target_url import TargetGuardError, canonical_url

ACCEPTED = [
    ("HTTPS://App.Example.com./a?b=1#c", "https://app.example.com/a?b=1"),
    ("http://10.0.0.5:3000", "http://10.0.0.5:3000"),
    ("http://[2001:DB8::1]:8080/x", "http://[2001:db8::1]:8080/x"),
    ("https://bücher.example/", "https://xn--bcher-kva.example/"),
    ("https://app.example.com:443/@me", "https://app.example.com:443/@me"),
    ("http://fkx-bench-juice_shop:3000", "http://fkx-bench-juice_shop:3000"),
]


@pytest.mark.parametrize(("given", "rebuilt"), ACCEPTED)
def test_every_parser_should_read_the_same_host_from_an_accepted_address(given, rebuilt):
    url = canonical_url(given)

    assert url == rebuilt
    host = urlsplit(url).hostname
    assert parse_url(url).host.strip("[]") == host  # urllib3: what Schemathesis connects with
    assert httpx.URL(url).raw_host.decode() == host


@pytest.mark.parametrize("url", [
    "http://other\\@app.example.com/", "http://user:pw@app.example.com/", "http://app.example.com\\other/",
    "http://app.exa\nmple.com/", "http://app.example.com/a b", "http://app%2eexample.com/", "http://a..b/",
    "http://app.example.com:port/", "http://./", "file:///etc/passwd", "//app.example.com", "",
])  # fmt: skip
def test_should_refuse_an_address_that_can_be_read_two_ways(url):
    with pytest.raises(TargetGuardError):
        canonical_url(url)
