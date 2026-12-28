"""OS command injection: a delay, or a call to the scan's listener. POSIX shells only.

Nothing is run on the target but ``sleep`` and one fetch of the scan's own
address. The callback's control sends the same address as plain text: an
application that fetches any address it is shown is a different flaw (FK-INJ020)
and must not be reported as a command being run.
"""

from __future__ import annotations

from engines.api_testing.checks.injection_blind import Env, callback_proof, timing_proof
from engines.api_testing.injection_common import Candidate, allow, fill
from engines.api_testing.proof import ProofTest

CLS = "cmd"
CWE = "CWE-78"
DELAYS = allow(CLS, "; sleep {n}", "| sleep {n}", "`sleep {n}`", "$(sleep {n})", "& sleep {n} #")
FETCHES = allow(CLS, "; curl -s {url}", "$(curl -s {url})", "`curl -s {url}`", "| wget -q -O /dev/null {url}")
PLAIN = allow(CLS, " {url}")[0]  # the control: the address with nothing that a shell would act on
_SEEN = "A command put into the input '{name}' was run by the server"


def _delay(cand: Candidate, env: Env) -> ProofTest:
    return timing_proof(
        CLS, cand, env, DELAYS, test_id="FK-INJ010", title=f"Command injection in '{cand.name}'", cwe=CWE,
        severity="critical",
        description=(_SEEN.format(name=cand.name) + ": asking it to wait made the answer slower by that time, "
                     "twice, and asking it to wait zero seconds did not."),
    )  # fmt: skip


def _callback(cand: Candidate, env: Env) -> ProofTest:
    variants = [
        (lambda address, t=template: cand.request(cand.honest + fill(CLS, t, url=address.url)))
        for template in FETCHES
    ]
    return callback_proof(
        cand, env, variants,
        control=lambda address: cand.request(cand.honest + fill(CLS, PLAIN, url=address.url)),
        test_id="FK-INJ011", title=f"Command injection in '{cand.name}'", cwe=CWE, severity="critical",
        description=(_SEEN.format(name=cand.name) + ": it fetched an address made for this test, and did not "
                     "fetch the same kind of address when it was sent as plain text."),
    )  # fmt: skip


def applies(cand: Candidate) -> bool:
    return True


def build(cand: Candidate, env: Env) -> list[ProofTest]:
    return [_delay(cand, env), _callback(cand, env)]
