"""Open redirect: the application sends the browser to an address taken from the request.

Proof is a redirect whose ``Location`` names a made-up host that exists nowhere
(``.invalid`` never resolves), so nothing is fetched. The control sends a path on
the application itself: an application that redirects to that host whatever it
is given fails it. A refusal proves nothing about guards that compare text.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

import httpx

from engines.api_testing.checks.injection_blind import NO_ANSWER, Env
from engines.api_testing.injection_common import Candidate, allow, fill
from engines.api_testing.proof import ProofTest, Run, Verdict

CLS = "open_redirect"
CWE = "CWE-601"
ELSEWHERE = "fortknoxx-oast.invalid"
AWAY = allow(CLS, f"https://{ELSEWHERE}/", f"//{ELSEWHERE}/", f"/\\{ELSEWHERE}/")
_NAME = re.compile(
    r"redirect|return|next|continue|url|goto|dest|target|back|forward|to$|^to|rurl|checkout_url|success|cancel",
    re.IGNORECASE,
)
_VALUE = re.compile(r"^(?:https?:)?/")


def leaves(resp: httpx.Response | None) -> Verdict:
    """A redirect to the made-up host, as a browser would read the ``Location``."""
    if resp is None or not 300 <= resp.status_code < 400:
        return Verdict(False, "signature", "no redirect")
    location = resp.headers.get("location", "").strip().replace("\\", "/")
    host = (urlsplit(location if "//" in location[:8] else "").hostname or "").lower()
    return Verdict(host == ELSEWHERE, "signature", f"Location: {location[:120]}")


def applies(cand: Candidate) -> bool:
    return cand.location == "query" and bool(_NAME.search(cand.name) or _VALUE.match(cand.honest))


def build(cand: Candidate, env: Env) -> list[ProofTest]:
    async def ask(label: str, value: str) -> Run:
        resp, step, _ = await env.inj.send(label, cand.request(value))
        if resp is None:
            return Run([step], ok=False, why=NO_ANSWER)
        return Run([step], verdict=leaves(resp))

    async def baseline() -> Run:
        return await ask("baseline", cand.honest)

    async def control() -> Run:
        return await ask("control", "/")

    async def attack() -> Run:
        steps = []
        for away in AWAY:
            run = await ask("attack", fill(CLS, away))
            steps += run.steps
            if run.verdict and run.verdict.passed:
                return Run(steps, verdict=run.verdict)
        return Run(steps, verdict=Verdict(False, "signature", "no redirect to another host"))

    return [ProofTest(
        test_id="FK-INJ060", title=f"Open redirect through '{cand.name}'", cwe=CWE, severity="medium",
        target=cand.template, method=cand.method, baseline=baseline, control=control, attack=attack,
        description=(f"The application redirects to whatever address is sent in '{cand.name}'. A link to the "
                     "real application can so send a visitor to a site that imitates it."),
    )]  # fmt: skip
