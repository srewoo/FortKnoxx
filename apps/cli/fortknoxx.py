#!/usr/bin/env python3
"""FortKnoxx on the command line and in CI. Needs only Python 3.9 or later.

    export FORTKNOXX_URL=https://fortknoxx.example.com FORTKNOXX_TOKEN=...
    fortknoxx.py scan  REPO_ID
    fortknoxx.py diff  REPO_ID --base main --commit $(git rev-parse HEAD) --pull-request 12
    fortknoxx.py gate  SCAN_ID
    fortknoxx.py export SCAN_ID --format sarif --output results.sarif

Exit code: 0 the gate passed, 1 it did not, 2 there is no verdict (wrong
arguments, server unreachable, scan failed or incomplete).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

PASSED, BLOCKED, NO_VERDICT = 0, 1, 2
ENDED = {"completed", "partial", "failed", "cancelled", "timed_out"}
POLL_S = 5.0
RETRIES = 5


class CliError(Exception):
    """Ends the program with a message and exit code 2."""


class Api:
    def __init__(self, url: str, token: str) -> None:
        parts = urllib.parse.urlsplit(url)
        is_local = parts.hostname in ("localhost", "127.0.0.1", "::1")
        if parts.scheme != "https" and not (parts.scheme == "http" and is_local):
            raise CliError("FORTKNOXX_URL must start with https:// (http only for localhost)")
        self.base, self.token = url.rstrip("/") + "/api", token

    def call(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Any:
        data = None if body is None else json.dumps(body).encode()
        headers = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - scheme checked above
                return json.loads(response.read() or b"null")
        except ValueError as exc:
            raise CliError("The server's answer is not from FortKnoxx. Check FORTKNOXX_URL") from exc
        except urllib.error.HTTPError as exc:
            if method == "GET" and exc.code in (502, 503, 504):
                raise ConnectionError(f"HTTP {exc.code}") from exc  # a proxy whose server restarts
            raise CliError(f"{_detail(exc)} (HTTP {exc.code})") from exc

    def get(self, path: str) -> Any:
        """Reading is safe to repeat, so a restart of the server doesn't fail the build."""
        for attempt in range(RETRIES):
            try:
                return self.call("GET", path)
            except (urllib.error.URLError, OSError) as exc:
                if attempt == RETRIES - 1:
                    raise CliError(f"FortKnoxx can't be reached: {exc}") from exc
                time.sleep(2**attempt)
        raise AssertionError("unreachable")

    def post(self, path: str, body: Optional[Dict[str, Any]] = None) -> Any:
        try:
            return self.call("POST", path, body)
        except (urllib.error.URLError, OSError) as exc:
            raise CliError(f"FortKnoxx can't be reached: {exc}") from exc


def _detail(exc: urllib.error.HTTPError) -> str:
    try:
        return str(json.loads(exc.read()).get("detail"))
    except (ValueError, AttributeError):
        return "The server refused the request"


def _plain(value: Any) -> str:
    """Titles come from scanned code: no control characters, and no CI log commands."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value)).replace("::", ": :").replace("##[", "# #[")


def wait(api: Api, scan_id: str, timeout_s: float) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while True:
        scan = api.get(f"/scans/detail/{urllib.parse.quote(scan_id, safe='')}")
        if scan["status"] in ENDED:
            return scan
        if time.monotonic() > deadline:
            raise CliError(f"The scan did not end within {int(timeout_s)} seconds. It goes on as {scan_id}")
        time.sleep(POLL_S)


def report(api: Api, scan: Dict[str, Any]) -> int:
    """Print the verdict of an ended scan and return the exit code."""
    if scan["status"] not in ("completed", "partial"):
        raise CliError(f"The scan is {scan['status']}: {_plain(scan.get('error_message') or 'no reason given')}")
    gate = api.get(f"/scans/detail/{urllib.parse.quote(scan['id'], safe='')}/gate")
    for finding in gate["breaches"]:
        place = f"{finding.get('file_path') or '?'}:{finding.get('line_start') or 0}"
        print(f"{_plain(finding['severity']).upper():8} {_plain(place)}  {_plain(finding['title'])}")
    if gate["passed"]:
        print("Passed: nothing blocks this change")
        return PASSED
    for reason in gate["reasons"]:
        print(_plain(reason))
    return BLOCKED if gate["breach_count"] or gate["scan_status"] == "completed" else NO_VERDICT


def _save(api: Api, scan_id: str, kind: str, output: Optional[str]) -> None:
    document = json.dumps(api.get(f"/scans/detail/{urllib.parse.quote(scan_id, safe='')}/{kind}"), indent=2)
    if output:
        with open(output, "w", encoding="utf-8") as handle:
            handle.write(document + "\n")
    else:
        print(document)


def _follow(api: Api, args: argparse.Namespace, started: Dict[str, Any]) -> int:
    print(f"Scan {started['scan_id']} queued")
    if args.no_wait:
        return PASSED
    scan = wait(api, started["scan_id"], args.timeout)
    if args.sarif and scan["status"] in ("completed", "partial"):
        _save(api, scan["id"], "sarif", args.sarif)
    return report(api, scan)


def run(api: Api, args: argparse.Namespace) -> int:
    if args.command == "scan":
        query = {"tier": args.tier, **({"profile": args.profile} if args.profile else {})}
        path = f"/scans/{urllib.parse.quote(args.repo_id, safe='')}?{urllib.parse.urlencode(query)}"
        return _follow(api, args, api.post(path))
    if args.command == "diff":
        body = {"base": args.base, "branch": args.branch, "commit_sha": args.commit,
                "pull_request": args.pull_request, "profile": args.profile}  # fmt: skip
        wanted = {key: value for key, value in body.items() if value is not None}
        return _follow(api, args, api.post(f"/scans/{urllib.parse.quote(args.repo_id, safe='')}/diff", wanted))
    if args.command == "gate":
        return report(api, wait(api, args.scan_id, 0))
    _save(api, args.scan_id, args.format, args.output)
    return PASSED


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="fortknoxx", description="Scan code with FortKnoxx and check the result")
    commands = root.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("repo_id")
    common.add_argument("--profile", help="quick, standard or comprehensive")
    common.add_argument("--sarif", metavar="FILE", help="also write the findings as SARIF")
    common.add_argument("--timeout", type=float, default=1800, help="seconds to wait (default 1800)")
    common.add_argument("--no-wait", action="store_true", help="only queue the scan")
    scan = commands.add_parser("scan", parents=[common], help="scan the whole repository")
    scan.add_argument("--tier", choices=("auto", "fast", "deep"), default="auto")
    diff = commands.add_parser("diff", parents=[common], help="scan only what a branch or commit changes")
    diff.add_argument("--base", help="target branch (default: the repository's)")
    diff.add_argument("--branch", help="branch with the changes")
    diff.add_argument("--commit", help="commit with the changes")
    diff.add_argument("--pull-request", type=int, help="report the result on this pull request")
    commands.add_parser("gate", help="check an earlier scan").add_argument("scan_id")
    export = commands.add_parser("export", help="download the findings")
    export.add_argument("scan_id")
    export.add_argument("--format", choices=("sarif", "vex"), default="sarif")
    export.add_argument("--output", metavar="FILE")
    return root


def main(argv: Optional[List[str]] = None) -> int:
    args = parser().parse_args(argv)
    url, token = os.environ.get("FORTKNOXX_URL"), os.environ.get("FORTKNOXX_TOKEN")
    try:
        if not url or not token:
            raise CliError("Set FORTKNOXX_URL and FORTKNOXX_TOKEN")
        return run(Api(url, token), args)
    except CliError as exc:
        print(f"fortknoxx: {exc}", file=sys.stderr)
        return NO_VERDICT


if __name__ == "__main__":
    sys.exit(main())
