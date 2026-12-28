"""Server-side template injection: the server works out a sum that was sent as text.

Two random four-digit numbers are multiplied inside a template expression. Proof
needs the product in the answer and the expression itself gone from it: a page
that merely shows the input back still holds the expression. The control sends
the same expression with a sum that has another result.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field

from engines.api_testing.checks.injection_blind import NO_ANSWER, Env
from engines.api_testing.injection_common import Candidate, allow, fill
from engines.api_testing.proof import ProofTest, Run, Verdict

CLS = "ssti"
CWE = "CWE-1336"
FORMS = allow(CLS, "{{{a}{op}{b}}}", "${{a}{op}{b}}", "#{{a}{op}{b}}", "<%= {a}{op}{b} %>", "@({a}{op}{b})")


def _number() -> int:
    return 1000 + secrets.randbelow(9000)


@dataclass
class _Sum:
    cand: Candidate
    env: Env
    a: int = field(default_factory=_number)
    b: int = field(default_factory=_number)
    chosen: str | None = None

    def _seen(self, text: str, sent: str) -> Verdict:
        worked_out = str(self.a * self.b) in text and sent not in text
        return Verdict(worked_out, "marker", f"{self.a}*{self.b} was worked out by the server")

    async def _ask(self, label: str, value: str) -> Run:
        resp, step, _ = await self.env.inj.send(label, self.cand.request(value))
        if resp is None:
            return Run([step], ok=False, why=NO_ANSWER)
        return Run([step], verdict=self._seen(resp.text, value))

    async def baseline(self) -> Run:
        return await self._ask("baseline", self.cand.honest)

    async def control(self) -> Run:
        return await self._ask("control", fill(CLS, FORMS[0], a=self.a, op="+", b=self.b))

    async def attack(self) -> Run:
        steps = []
        for form in [self.chosen] if self.chosen else FORMS:
            run = await self._ask("attack", fill(CLS, form, a=self.a, op="*", b=self.b))
            steps += run.steps
            if run.verdict and run.verdict.passed:
                self.chosen = form
                return Run(steps, verdict=run.verdict)
        return Run(steps, verdict=Verdict(False, "marker", "no sum was worked out"))


def applies(cand: Candidate) -> bool:
    return True


def build(cand: Candidate, env: Env) -> list[ProofTest]:
    state = _Sum(cand, env)
    return [ProofTest(
        test_id="FK-INJ040", title=f"Template injection in '{cand.name}'", cwe=CWE, severity="critical",
        target=cand.template, method=cand.method, baseline=state.baseline, control=state.control,
        attack=state.attack,
        description=(f"Text sent in '{cand.name}' is run as a template on the server: a multiplication sent as "
                     "text came back as its result. Template expressions can usually run code on the server; "
                     "only arithmetic was tried."),
    )]  # fmt: skip
