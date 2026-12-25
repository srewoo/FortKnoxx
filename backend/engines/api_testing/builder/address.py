"""The caller's address with its placeholders filled, or why nothing may be sent."""

from __future__ import annotations

from urllib.parse import quote, urlsplit

from engines.api_testing.builder.catalog import placeholders
from engines.api_testing.builder.encode import is_dot_segment
from engines.api_testing.builder.inputs import Gathered
from engines.api_testing.builder.model import NotRun, NotRunReason
from engines.api_testing.builder.plan import Plan


def filled_address(plan: Plan, gathered: Gathered) -> str | NotRun:
    """Refused when an id would make it another address, or one is missing."""
    inputs, url, bad = gathered.inputs, plan.url, []
    values = {**inputs.param_override, **inputs.param_references}
    for name in placeholders(plan.template):
        if f"{{{name}}}" not in url:
            continue
        value = str(values.get(name, ""))
        if not value or is_dot_segment(value):
            bad.append(name)
        url = url.replace(f"{{{name}}}", quote(value, safe=""))
    path = urlsplit(url).path
    if not bad and not set("{}") & set(path) and not any(map(is_dot_segment, path.split("/"))):
        return url
    return NotRun(method=plan.method, template=plan.template, fields=bad or ["path"],
                  reason=NotRunReason.UNSATISFIABLE_CONSTRAINT)  # fmt: skip
