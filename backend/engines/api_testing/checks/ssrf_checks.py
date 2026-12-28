"""Server-side request forgery: the server fetches an address the caller chose.

Only inputs that look like they hold an address are tried. Proof is a fetch of
an address made for this one request. The control asks the listener about an
address that was never sent, so a listener that answers "fetched" for anything
is caught. What this shows is that the server fetches what it is told to; it
does not try to reach anything inside the target's network.
"""

from __future__ import annotations

import re

from engines.api_testing.checks.injection_blind import Env, callback_proof
from engines.api_testing.injection_common import Candidate, allow, fill
from engines.api_testing.proof import ProofTest

CLS = "ssrf"
CWE = "CWE-918"
ADDRESS = allow(CLS, "{url}")[0]
_NAME = re.compile(
    r"url|uri|link|href|callback|webhook|hook|avatar|image|img|feed|fetch|proxy|remote|site|host|endpoint|src"
    r"|source|target|dest",
    re.IGNORECASE,
)
_VALUE = re.compile(r"^(?:https?:)?//", re.IGNORECASE)


def applies(cand: Candidate) -> bool:
    return cand.location != "path" and bool(_NAME.search(cand.name) or _VALUE.match(cand.honest))


def build(cand: Candidate, env: Env) -> list[ProofTest]:
    return [callback_proof(
        cand, env, [lambda address: cand.request(fill(CLS, ADDRESS, url=address.url))],
        test_id="FK-INJ020", title=f"The server fetches the address given in '{cand.name}'", cwe=CWE,
        severity="high",
        description=(f"The server fetched an address that was made for this test and sent in '{cand.name}'. "
                     "Anyone who can send this request can make the server call addresses of their choice, "
                     "including ones only the server can reach. Reaching such an address was not tried."),
    )]  # fmt: skip
