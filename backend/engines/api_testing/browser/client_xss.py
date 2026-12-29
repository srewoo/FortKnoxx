"""Script proof for parameters the crawl saw (ADR-025): the runner observes, this decides.

``confirmed`` needs injected script to have run twice and a control, the same
payload in a parameter nothing reads, to have loaded and stayed silent. A load
that failed decides nothing.
"""

from __future__ import annotations

import asyncio
import secrets
import shutil
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from engines.api_testing.browser.container import run_job, write_job
from engines.api_testing.browser.contract import Pin
from engines.api_testing.browser.events import Address, read_text
from engines.api_testing.browser.job import port_of
from engines.api_testing.browser.scan_contract import Candidate, XssJob
from engines.api_testing.egress import EgressPolicy
from engines.api_testing.evidence import record
from engines.api_testing.identities import Exchange
from engines.api_testing.proof import ProofTest, Run, Verdict, run_proof
from engines.api_testing.safe_get import _CHANGES_STATE, HAS_SIDE_EFFECT
from services.scanner_broker import ScannerBrokerClient

__all__ = ["Candidate", "Observation", "candidates", "decide", "run_xss", "xss_job"]

MAX_CANDIDATES = 60
# Each breaks out of a different context: markup, a quoted attribute, a script string, a script block.
VARIANTS = ("<img src=x onerror={call}>", '"><img src=x onerror={call}>', "'><img src=x onerror={call}>",
            "<svg onload={call}>", "';{call};//", '";{call};//', "</script><script>{call}</script>")  # fmt: skip
_A03 = "A03:2021 - Injection"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Load(_Strict):
    loaded: bool
    fired: bool
    blocked: bool
    url: str = Field(max_length=2048)


class Observation(_Strict):
    kind: Literal["xss"]
    id: int = Field(ge=0, lt=MAX_CANDIDATES)
    canary_loaded: bool
    reflected: bool
    variant: int | None = Field(ge=0, lt=len(VARIANTS))
    control: Load | None
    attacks: list[Load] = Field(max_length=2)
    csp_blocked: bool


class Done(_Strict):
    kind: Literal["done"]
    sandboxed: bool
    failure: str | None = Field(max_length=64)
    stopped_by: str | None = Field(max_length=32)


def candidates(addresses: list[Address]) -> list[Candidate]:
    seen = dict.fromkeys(
        (a.path, a.hash_path, name) for a in addresses for name in a.params
        if 0 < len(name) <= 128 and not _CHANGES_STATE.search(f"{a.path}?{name}=")
    )  # fmt: skip
    return [Candidate(id=i, path=path, hash_path=route, param=name)
            for i, (path, route, name) in enumerate(list(seen)[:MAX_CANDIDATES])]  # fmt: skip


def xss_job(target_url: str, found: list[Candidate], policy: EgressPolicy) -> XssJob:
    """Raises ``EgressBlocked``."""
    host, port = (urlsplit(target_url).hostname or "").lower(), port_of(target_url)
    return XssJob(
        pins=[Pin(host=host, port=port, ip=policy.resolve_pinned(host, port), kind="target")],
        target_url=target_url, candidates=found, binding=f"fkx{secrets.token_hex(8)}", variants=list(VARIANTS),
        changes_state=_CHANGES_STATE.pattern, side_effect_words=HAS_SIDE_EFFECT.pattern,
        requests_per_s=max(1.0, min(policy.rate_per_s, 200.0)),
        user_agent_suffix=f"FortKnoxx-Scan/{policy.scan_id}"[:128])  # fmt: skip


async def run_xss(
    broker: ScannerBrokerClient, job: XssJob, policy: EgressPolicy
) -> tuple[list[Observation], Done | None]:
    """Raises ``JobStopped`` and ``BrokerError``. The file read back is hostile input."""
    job_dir = broker.new_job_dir("xss")
    observed: dict[int, Observation] = {}
    done = None
    try:
        await asyncio.to_thread(write_job, job_dir, job.model_dump_json())
        await run_job(broker, "browser-scan", job_dir, policy, job.max_seconds + 30)
        for line in read_text(job_dir / "events.jsonl").splitlines():
            try:
                if '"xss"' in line[:20]:
                    seen = Observation.model_validate_json(line)
                    observed[seen.id] = seen
                elif '"done"' in line[:20]:
                    done = Done.model_validate_json(line)
            except ValidationError:
                continue  # the gate's request lines share the file
    finally:
        shutil.rmtree(job_dir, ignore_errors=True)
    return [o for o in observed.values() if o.id < len(job.candidates)], done


def _undecided(seen: Observation) -> bool:
    if not seen.canary_loaded:
        return True
    if seen.variant is None:
        return False
    return seen.control is None or len(seen.attacks) < 2 or not all(
        load.loaded for load in (seen.control, *seen.attacks)
    )  # fmt: skip


def _phase(label: str, load: Load):
    async def run() -> Run:
        step = record(label, "anonymous", Exchange("GET", load.url), None)
        step.status = 200  # the browser loaded it; unloaded ones never get here
        return Run(steps=[step], verdict=Verdict(load.fired, "script_executed"))

    return run


def _location(candidate: Candidate) -> str:
    return candidate.path + (f"#{candidate.hash_path}" if candidate.hash_path is not None else "")


async def _proved(candidate: Candidate, seen: Observation) -> dict[str, Any] | None:
    attacks = iter(seen.attacks)

    async def attack() -> Run:
        return await _phase("attack", next(attacks))()

    async def baseline() -> Run:
        return Run()

    where = _location(candidate)
    test = ProofTest(
        "FK-XSS001", f"Script injection through the parameter '{candidate.param}' of {where}", "CWE-79", "high",
        candidate.path, baseline, _phase("control", seen.control), attack, method="GET",
        description="A value from the address is put into the page unescaped, and script in it runs in the browser.",
    )  # fmt: skip
    finding = (await run_proof(test)).to_finding()
    return {**finding, "owasp_category": _A03} if finding else None


def _blocked(candidate: Candidate) -> dict[str, Any]:
    where = _location(candidate)
    return {
        "title": f"Markup injection through the parameter '{candidate.param}' of {where}", "test_id": "FK-XSS001",
        "rule_id": "FK-XSS001", "severity": "info", "cwe": "CWE-79", "owasp_category": _A03, "category": "DAST",
        "description": "Injected markup reached the page, and only its Content Security Policy stopped the script.",
        "file_path": candidate.path, "url": candidate.path, "method": "GET", "line_start": 1, "line_end": 1,
        "detected_by": "FortKnoxx Proof Protocol", "triage_tier": "needs_review", "runtime_verified": False,
    }  # fmt: skip


async def decide(
    found: list[Candidate], observed: list[Observation]
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    findings, undecided = [], 0
    for seen in observed:
        candidate = found[seen.id]
        if _undecided(seen):
            undecided += 1
        elif seen.variant is not None:
            if finding := await _proved(candidate, seen):
                findings.append(finding)
        elif seen.csp_blocked:
            findings.append(_blocked(candidate))
    report = {"candidates": len(found), "tried": len(observed), "inconclusive": undecided,
              "not_reflected": sum(o.canary_loaded and not o.reflected for o in observed),
              "confirmed": sum(f.get("proof_outcome") == "confirmed" for f in findings)}  # fmt: skip
    return findings, report
