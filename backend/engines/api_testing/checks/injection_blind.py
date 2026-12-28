"""Proofs for flaws that show nothing in the answer: a delay, or a call to the scan's own listener.

Delay: the same input with a wait of zero must not be slow (the control), and
the waiting input must be slow twice, by at least most of the wait asked for.
An application that is slow anyway, or slow for any odd character, is not
reported.

Callback: an address is fresh for every phase and every variant. Only a fetch
of it is proof. A lookup, silence with a listener that could not be reached,
or no listener at all leaves the test undecided or not run, never "safe".
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from engines.api_testing.evidence import Step
from engines.api_testing.identities import Exchange
from engines.api_testing.injection_common import Candidate, Injector, fill
from engines.api_testing.proof import ProofTest, Run, Verdict, timing_oracle

NO_ANSWER = "the application did not answer the starting request"


@dataclass
class Env:
    """What a check is given besides the candidate."""

    inj: Injector
    callbacks: Any  # engines.api_testing.oob_oracle.OOBSession
    delay_s: float = 3.0  # how long a delay proof asks the target to wait
    wait_s: float = 6.0  # how long to wait for a callback
    quiet_s: float = 2.0  # how long the control's address must stay silent


@dataclass
class _Timing:
    cls: str
    cand: Candidate
    env: Env
    templates: Sequence[str]
    base: list[float] = field(default_factory=list)
    chosen: str | None = None

    async def baseline(self) -> Run:
        steps: list[Step] = []
        for _ in range(3):
            resp, step, took = await self.env.inj.send("baseline", self.cand.request(self.cand.honest))
            steps.append(step)
            if resp is None:
                return Run(steps, ok=False, why=NO_ANSWER)
            self.base.append(took)
        return Run(steps)

    async def _twice(self, label: str, template: str, seconds: float) -> tuple[list[Step], Verdict]:
        steps, took = [], []
        for _ in range(2):
            value = self.cand.honest + fill(self.cls, template, n=_seconds(seconds))
            resp, step, elapsed = await self.env.inj.send(label, self.cand.request(value))
            steps.append(step)
            if resp is None:  # an unanswered request is not a measured delay
                return steps, Verdict(False, "timing", "", undecided="a timed request was not answered")
            took.append(elapsed)
        seen = timing_oracle(self.base, took)
        slow = min(took) >= 0.8 * self.env.delay_s
        return steps, Verdict(seen.passed and slow, "timing", seen.detail)

    async def control(self) -> Run:
        steps: list[Step] = []
        for template in self.templates:
            more, verdict = await self._twice("control", template, 0)
            steps += more
            if verdict.passed:
                return Run(steps, verdict=verdict)
        return Run(steps, verdict=Verdict(False, "timing", "no delay without a wait"))

    async def attack(self) -> Run:
        steps: list[Step] = []
        undecided = ""
        for template in [self.chosen] if self.chosen else self.templates:
            more, verdict = await self._twice("attack", template, self.env.delay_s)
            steps += more
            undecided = verdict.undecided or undecided
            if verdict.passed:
                self.chosen = template
                return Run(steps, verdict=verdict)
        return Run(steps, verdict=Verdict(False, "timing", "no delay followed", undecided=undecided))


def _seconds(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else f"{value:g}"


def timing_proof(cls: str, cand: Candidate, env: Env, templates: Sequence[str], **about: Any) -> ProofTest:
    """``about``: test_id, title, cwe, severity, description."""
    state = _Timing(cls, cand, env, templates)
    return ProofTest(target=cand.template, method=cand.method, baseline=state.baseline, control=state.control,
                     attack=state.attack, repeats=1, **about)  # fmt: skip


Build = Callable[[Any], Exchange]  # from a callback address (OOBPayload) to the request that carries it


@dataclass
class _Callback:
    cand: Candidate
    env: Env
    variants: Sequence[Build]
    control_request: Build | None
    starting: Exchange
    accepts: Callable[[Any], bool]

    async def baseline(self) -> Run:
        resp, step, _ = await self.env.inj.send("baseline", self.starting)
        if resp is None:
            return Run([step], ok=False, why=NO_ANSWER)
        if not self.accepts(resp):
            return Run([step], ok=False, why="the application does not accept this kind of request here")
        return Run([step])

    async def control(self) -> Run:
        address = await self.env.callbacks.fresh()
        if address is None:
            return Run(ok=False, why=f"no callback address: {self.env.callbacks.unavailable}")
        # Without a request of its own the control asks about an address that was never sent anywhere:
        # a listener that reports a fetch of it would report one for anything.
        request = self.control_request(address) if self.control_request else self.starting
        _, step, _ = await self.env.inj.send("control", request)
        verdict = await self.env.callbacks.verdict(address.cid, timeout_s=self.env.quiet_s)
        return Run([step], verdict=verdict)

    async def attack(self) -> Run:
        steps, cids = [], []
        for build in self.variants:
            address = await self.env.callbacks.fresh()
            if address is None:
                why = f"no callback address: {self.env.callbacks.unavailable}"
                return Run(steps, verdict=Verdict(False, "callback", "", undecided=why))
            _, step, _ = await self.env.inj.send("attack", build(address))
            steps.append(step)
            cids.append(address.cid)
        verdicts = await asyncio.gather(
            *(self.env.callbacks.verdict(cid, timeout_s=self.env.wait_s) for cid in cids)
        )
        proven = next((v for v in verdicts if v.passed), None)
        undecided = next((v.undecided for v in verdicts if v.undecided), "")
        return Run(steps, verdict=proven or Verdict(False, "callback", "no fetch", undecided=undecided))


def callback_proof(
    cand: Candidate,
    env: Env,
    variants: Sequence[Build],
    *,
    control: Build | None = None,
    starting: Exchange | None = None,
    accepts: Callable[[Any], bool] = lambda resp: True,
    **about: Any,
) -> ProofTest:
    """``variants``: one request per way of carrying the address. ``about``: as for ``timing_proof``."""
    state = _Callback(cand, env, variants, control, starting or cand.request(cand.honest), accepts)
    return ProofTest(target=cand.template, method=cand.method, baseline=state.baseline, control=state.control,
                     attack=state.attack, repeats=1, **about)  # fmt: skip
