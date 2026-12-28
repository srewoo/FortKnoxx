"""Path traversal: a file name that climbs out of its folder returns a known system file.

Only inputs that look like they hold a file name are tried. Proof is the layout
of ``/etc/passwd`` or the section headers of ``win.ini`` in the answer, where a
made-up file name returns neither. Both files are readable by every local user;
what was read is not kept in the evidence.
"""

from __future__ import annotations

import re
import secrets

from engines.api_testing.checks.injection_blind import NO_ANSWER, Env
from engines.api_testing.injection_common import Candidate, allow, fill
from engines.api_testing.proof import ProofTest, Run, Verdict, signature_oracle

CLS = "path_traversal"
CWE = "CWE-22"
CLIMBS = allow(
    CLS, "../../../../../../etc/passwd", "....//....//....//....//....//etc/passwd", "/etc/passwd",
    "..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "..\\..\\..\\..\\..\\windows\\win.ini",
)  # fmt: skip
SYSTEM_FILE = re.compile(r"root:[^:\n]*:0:0:|\[(?:fonts|extensions|mci extensions)\]\s*\r?\n", re.IGNORECASE)
WITHHELD = "<a system file was returned here; its content is not kept>"
_NAME = re.compile(
    r"file|path|doc|page|template|download|attachment|image|img|name|folder|dir|report|log|include|view|load",
    re.IGNORECASE,
)
_VALUE = re.compile(r"[\\/]|\.[A-Za-z0-9]{2,5}$")


def applies(cand: Candidate) -> bool:
    return bool(_NAME.search(cand.name) or _VALUE.search(cand.honest))


def build(cand: Candidate, env: Env) -> list[ProofTest]:
    async def ask(label: str, value: str) -> Run:
        resp, step, _ = await env.inj.send(label, cand.request(value))
        if resp is None:
            return Run([step], ok=False, why=NO_ANSWER)
        verdict = signature_oracle(resp, SYSTEM_FILE)
        if verdict.passed:
            step.body_excerpt = WITHHELD
        return Run([step], verdict=Verdict(verdict.passed, "signature", "the layout of a known system file"))

    async def baseline() -> Run:
        return await ask("baseline", cand.honest)

    async def control() -> Run:
        return await ask("control", f"fortknoxx-{secrets.token_hex(4)}.txt")

    async def attack() -> Run:
        steps = []
        for climb in CLIMBS:
            run = await ask("attack", fill(CLS, climb))
            steps += run.steps
            if run.verdict and run.verdict.passed:
                return Run(steps, verdict=run.verdict)
        return Run(steps, verdict=Verdict(False, "signature", "no system file came back"))

    return [ProofTest(
        test_id="FK-INJ050", title=f"Path traversal in '{cand.name}'", cwe=CWE, severity="high",
        target=cand.template, method=cand.method, baseline=baseline, control=control, attack=attack,
        description=(f"A file name sent in '{cand.name}' that climbs out of its folder returned a system file. "
                     "Any file the application's account can read can be fetched the same way."),
    )]  # fmt: skip
