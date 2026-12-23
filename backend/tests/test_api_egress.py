"""Egress hardening for live API tests (PRD Part II task 2.6)."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from engines.api_testing.egress import EgressBlocked, EgressPolicy, TokenBucket
from engines.api_testing.http import SCAN_MARKER_HEADER, build_client


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


def _resolver(answers: dict[str, list[list[str]]]):
    """Each call for a host pops the next answer (last one repeats)."""
    def resolve(host: str, _port: int) -> list[str]:
        queue = answers[host]
        return queue.pop(0) if len(queue) > 1 else queue[0]
    return resolve


def _policy(**kw) -> EgressPolicy:
    clock = FakeClock()
    base = {"scan_id": "scan-1", "allowed_hosts": {"app.example.com"}, "clock": clock, "sleep": clock.sleep,
                "resolver": _resolver({"app.example.com": [["93.184.216.34"]]})}
    base.update(kw)
    return EgressPolicy(**base)


def _run(policy: EgressPolicy, handler, urls: list[str]) -> list[httpx.Request]:
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    async def go():
        async with build_client(policy, inner=httpx.MockTransport(record)) as client:
            for url in urls:
                await client.get(url)

    asyncio.run(go())
    return seen


def test_should_mark_every_request_and_connect_to_pinned_ip_with_original_host():
    seen = _run(_policy(), lambda r: httpx.Response(200), ["https://app.example.com/a", "https://app.example.com/b"])
    assert all(r.headers[SCAN_MARKER_HEADER] == "scan-1" for r in seen)
    assert {r.url.host for r in seen} == {"93.184.216.34"}
    assert seen[0].headers["Host"] == "app.example.com"
    assert seen[0].extensions["sni_hostname"] == "app.example.com"


def test_should_block_host_outside_allowlist_before_sending():
    policy = _policy()
    with pytest.raises(EgressBlocked, match="allowlist"):
        _run(policy, lambda r: httpx.Response(200), ["https://evil.example.net/"])
    assert policy.stats["blocked"] == 1 and policy.stats["allowed"] == 0


def test_should_block_dns_rebinding_to_private_or_metadata_address():
    policy = _policy(resolver=_resolver({"app.example.com": [["93.184.216.34"], ["169.254.169.254"]]}))
    with pytest.raises(EgressBlocked, match="rebinding|blocked address"):
        _run(policy, lambda r: httpx.Response(200), ["http://app.example.com/1", "http://app.example.com/2"])
    assert policy.stats == {"allowed": 1, "blocked": 1, "backoffs": 0}


def test_should_block_name_that_first_resolves_to_loopback():
    policy = _policy(resolver=_resolver({"app.example.com": [["127.0.0.1"]]}))
    with pytest.raises(EgressBlocked, match="blocked address"):
        _run(policy, lambda r: httpx.Response(200), ["http://app.example.com/"])


def test_should_allow_private_target_when_scan_allows_private():
    policy = _policy(allow_private=True, resolver=_resolver({"app.example.com": [["10.0.0.5"]]}))
    seen = _run(policy, lambda r: httpx.Response(200), ["http://app.example.com/"])
    assert seen[0].url.host == "10.0.0.5"


def test_should_stop_all_requests_after_kill_switch():
    policy = _policy()
    policy.stop()
    with pytest.raises(EgressBlocked, match="stopped"):
        _run(policy, lambda r: httpx.Response(200), ["https://app.example.com/"])


def test_should_honour_rate_within_ten_percent():
    clock = FakeClock()
    bucket = TokenBucket(rate_per_s=20, burst=1, clock=clock, sleep=clock.sleep)

    async def go():
        for _ in range(41):
            await bucket.acquire()

    asyncio.run(go())
    assert clock.now == pytest.approx(2.0, rel=0.10)  # 40 waits at 20/s


def test_should_back_off_after_5xx_spike_and_recover():
    policy = _policy(rate_per_s=1000, burst=1000)
    # Window of 10: after 6 errors it takes successes rolling them out to recover.
    statuses = iter([503] * 6 + [200] * 8)
    _run(policy, lambda r: httpx.Response(next(statuses)), [f"https://app.example.com/{i}" for i in range(14)])
    assert policy.stats["backoffs"] >= 1
    assert policy._penalty["app.example.com"] == 0.0  # recovered after successes


def test_plain_500s_slow_a_scan_down_only_a_little():
    """Some apps answer every unknown path with a 500; the scan must still finish."""
    policy = _policy(rate_per_s=1000, burst=1000)
    _run(policy, lambda r: httpx.Response(500), [f"https://app.example.com/{i}" for i in range(100)])
    assert policy.stats["backoffs"] > 0
    assert policy._penalty["app.example.com"] <= 0.2


def test_a_path_that_worked_and_now_fails_counts_as_overload():
    """Many apps answer 500, not 503, when their database can't keep up."""
    policy = _policy(rate_per_s=1000, burst=1000)
    statuses = iter([200] + [500] * 30)
    _run(policy, lambda r: httpx.Response(next(statuses)), ["https://app.example.com/orders"] * 31)
    assert policy._penalty["app.example.com"] == policy.max_backoff_s


def test_overload_answers_keep_raising_the_pause():
    policy = _policy(rate_per_s=1000, burst=1000)
    _run(policy, lambda r: httpx.Response(429), [f"https://app.example.com/{i}" for i in range(30)])
    assert policy._penalty["app.example.com"] == policy.max_backoff_s


def test_should_never_carry_one_responses_cookies_into_the_next_request():
    """Guard for _NoPersistCookies: a Set-Cookie for user A must not reach user B."""
    seen = _run(_policy(), lambda r: httpx.Response(200, headers={"Set-Cookie": "sid=userA"}),
                ["https://app.example.com/login", "https://app.example.com/as-b"])
    assert "cookie" not in {k.lower() for k in seen[1].headers}


def test_a_part_of_the_site_that_is_down_does_not_slow_the_scan():
    """A gateway answers 502 for a service that is not running; the rest of the site is fine."""
    policy = _policy(rate_per_s=1000, burst=1000)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502 if request.url.path.startswith("/chatbot/genai") else 200)

    # "/chatbot" itself is a page that loads; the service behind "/chatbot/genai" is not running.
    urls = ["https://app.example.com/api/a", "https://app.example.com/chatbot"]
    for i in range(30):  # as in a scan: requests to the dead service between requests that work
        urls += [f"https://app.example.com/chatbot/genai/{i}", f"https://app.example.com/chatbot/genai/{i}/x"]
        urls += [f"https://app.example.com/api/{i}"]
    _run(policy, handler, urls)
    assert policy._penalty["app.example.com"] <= policy.error_pause_s  # the short pause for plain errors, at most


def test_a_site_that_is_down_everywhere_is_still_given_time():
    policy = _policy(rate_per_s=1000, burst=1000)
    _run(policy, lambda r: httpx.Response(502), [f"https://app.example.com/chatbot/{i}" for i in range(30)])
    assert policy._penalty["app.example.com"] == policy.max_backoff_s


def test_a_part_that_worked_and_now_fails_is_overload_not_down():
    policy = _policy(rate_per_s=1000, burst=1000)
    statuses = iter([200, 200] + [503] * 30)
    urls = ["https://app.example.com/api/a"] + ["https://app.example.com/shop/orders"] * 31
    _run(policy, lambda r: httpx.Response(next(statuses)), urls)
    assert policy._penalty["app.example.com"] == policy.max_backoff_s


def test_good_answers_after_a_few_bad_ones_do_not_raise_the_pause():
    """Five 502s then normal answers: each good answer halves the pause instead of doubling it."""
    policy = _policy(rate_per_s=1000, burst=1000)
    statuses = iter([200] * 4 + [502] * 5 + [200] * 3)
    seen: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(policy._penalty.get("app.example.com", 0.0))
        return httpx.Response(next(statuses))

    _run(policy, handler, [f"https://app.example.com/s{i}/x" for i in range(12)])
    assert max(seen) <= policy.backoff_s * 2 and policy._penalty["app.example.com"] < policy.backoff_s


def _lossy_run(policy: EgressPolicy, down: range, total: int, ledger=None, step_s: float = 1.0) -> tuple[int, int]:
    """Send ``total`` requests, ``step_s`` apart, to a target that refuses connections for the request
    numbers (of those that reach it) in ``down``. Returns (requests that reached it, requests that failed)."""
    reached, failed = 0, 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal reached
        reached += 1
        if reached - 1 in down:
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(200)

    async def go():
        nonlocal failed
        async with build_client(policy, inner=httpx.MockTransport(handler), ledger=ledger) as client:
            for i in range(total):
                policy.clock.now += step_s
                try:
                    await client.get(f"https://app.example.com/{i}")
                except httpx.ConnectError:
                    failed += 1

    asyncio.run(go())
    return reached, failed


def test_a_target_that_stops_answering_is_not_hammered_and_is_remembered():
    from engines.api_testing.ledger import RequestLedger

    policy, ledger = _policy(rate_per_s=1000, burst=1000), RequestLedger()
    reached, failed = _lossy_run(policy, range(5, 10_000), 215, ledger)
    # 5 answered, 10 failures until it counts as gone, then one look every 5 seconds: 200 requests, 40 looks.
    assert failed == 210 and reached == 5 + 10 + 40
    assert policy.lost and ledger.target_lost


def test_a_target_that_comes_back_is_scanned_again_but_the_gap_is_remembered():
    policy = _policy(rate_per_s=1000, burst=1000)
    reached, failed = _lossy_run(policy, range(0, 10), 100)  # down for the first 10 requests that reach it
    assert policy.lost and failed == 10 + 4 and reached == 100 - 4  # back at the first look, 5 seconds later
    assert not policy.is_gone("app.example.com")


def test_a_few_failed_connections_are_not_a_lost_target():
    policy = _policy(rate_per_s=1000, burst=1000)
    reached, failed = _lossy_run(policy, range(3, 12), 40)
    assert (reached, failed, policy.lost) == (40, 9, False)


def test_slow_or_reset_answers_are_not_a_lost_target():
    policy = _policy(rate_per_s=1000, burst=1000)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    async def go():
        async with build_client(policy, inner=httpx.MockTransport(handler)) as client:
            for i in range(30):
                with pytest.raises(httpx.ReadTimeout):
                    await client.get(f"https://app.example.com/{i}")

    asyncio.run(go())
    assert not policy.lost


def test_a_part_that_answered_anything_is_alive_and_its_503s_are_overload():
    """401s then 503s: the part was answering, so this is a server in trouble, not a missing component."""
    policy = _policy(rate_per_s=1000, burst=1000)
    statuses = iter([200] + [401] * 20 + [503] * 40)
    urls = ["https://app.example.com/"] + ["https://app.example.com/api/orders"] * 60
    _run(policy, lambda r: httpx.Response(next(statuses)), urls)
    assert policy._penalty["app.example.com"] == policy.max_backoff_s


def test_parts_never_seen_are_not_called_down_when_the_whole_server_fails():
    """One early 200, then every new address answers 503: nothing works now, so the scan must slow down."""
    policy = _policy(rate_per_s=1000, burst=1000)
    statuses = iter([200] + [503] * 60)
    urls = ["https://app.example.com/"] + [f"https://app.example.com/svc/a/{i}" for i in range(60)]
    _run(policy, lambda r: httpx.Response(next(statuses)), urls)
    assert policy._penalty["app.example.com"] == policy.max_backoff_s


def test_a_path_with_a_space_is_still_put_in_its_own_part():
    policy = _policy()
    policy.after_response("app.example.com", 200, "GET /api/a b/c d")
    assert ("app.example.com", "api/a b") in policy._areas


@pytest.mark.asyncio
async def test_a_lost_target_makes_the_scan_incomplete_not_clean():
    from engines.api_testing.ledger import RequestLedger
    from engines.api_testing.scan_support import TARGET_LOST, record_route_coverage

    coverage: dict = {"scan_completeness": "COMPLETE", "scanners_failed_or_skipped": []}
    await record_route_coverage(None, "r", "s", RequestLedger(target_lost=True), [], coverage)
    assert coverage["scan_completeness"] == "PARTIAL"
    assert coverage["scanners_failed_or_skipped"][0]["error"] == TARGET_LOST
    untouched: dict = {"scan_completeness": "COMPLETE", "scanners_failed_or_skipped": []}
    await record_route_coverage(None, "r", "s", RequestLedger(), [], untouched)
    assert untouched == {"scan_completeness": "COMPLETE", "scanners_failed_or_skipped": []}
