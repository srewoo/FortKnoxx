"""``python -m fkx_browser [job_dir]``: consume ``job.json``, write ``result.json``.

Prints event codes only. An error message from the browser can quote what was
typed into the page, so no exception text is ever written out.
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from .contract import LoginJob
from .crawl import run_crawl
from .login import run_login
from .scan_contract import CrawlJob, XssJob
from .xss import run_xss

_MAX_JOB = 512 * 1024
_JOB: TypeAdapter[LoginJob | CrawlJob | XssJob] = TypeAdapter(LoginJob | CrawlJob | XssJob)


def read_job(job_dir: Path) -> LoginJob | CrawlJob | XssJob:
    """Read once and delete: the password does not stay on the shared volume."""
    path = job_dir / "job.json"
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        raw = os.read(descriptor, _MAX_JOB)
    finally:
        os.close(descriptor)
        path.unlink(missing_ok=True)
    return _JOB.validate_json(raw)


def write_result(job_dir: Path, text: str) -> None:
    partial = job_dir / "result.partial"
    descriptor = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    try:
        os.write(descriptor, text.encode())
    finally:
        os.close(descriptor)
    partial.replace(job_dir / "result.json")


def main(argv: list[str]) -> int:
    job_dir = Path(argv[0] if argv else "/job").resolve()
    try:
        job = read_job(job_dir)
    except (OSError, ValidationError, ValueError) as exc:
        print(f"event=job_refused reason={type(exc).__name__}", file=sys.stderr)
        return 2
    if isinstance(job, CrawlJob):
        asyncio.run(run_crawl(job, job_dir))
        print("event=crawl_finished")
        return 0
    if isinstance(job, XssJob):
        asyncio.run(run_xss(job, job_dir))
        print("event=xss_finished")
        return 0
    result = asyncio.run(run_login(job))
    write_result(job_dir, result.model_dump_json())
    print(f"event=login_finished outcome={result.outcome}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
