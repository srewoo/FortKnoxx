"""What a reader must not conclude from the report, and what stops it from being signed."""

from __future__ import annotations

from typing import Any

from reporting.test_report.model import Area, ReportDocument, ReportFinding

DISCLAIMER = (
    "This report describes one automated run at one point in time. It is a record of what that run did and "
    "saw. It is not a penetration test, and it does not show that the tested system is secure."
)
ACCURACY = (
    "False positive and false negative rates have not been measured per check; see docs/benchmarks for "
    "dataset results."
)
PROTOCOL = (
    "A finding is listed as proven only when the run recorded a baseline request, a negative control that was "
    "refused, and the attack repeated. Everything else is listed as observed, tool-reported or for review."
)
_FIXED = (
    "Network layer, infrastructure and segmentation were not tested.",
    "Redaction of evidence is pattern-based. It can miss personal data and secrets, for example in an address path.",
    "Likelihood and impact are not scored separately. Severity is the rating of the check or tool that reported it.",
    "No conformance to any standard is claimed.",
    "The reviewer's identity, when the report is signed, is asserted by the signer and not verified by FortKnoxx.",
)


def limitations(
    scan: dict[str, Any], areas: list[Area], findings: list[ReportFinding], *,
    engagement_recorded: bool, without_evidence: int, hidden: int | None, minimal: bool,
) -> list[str]:  # fmt: skip
    out: list[str] = []
    status = str(scan.get("status") or "unknown")
    if status != "completed":
        why = str(scan.get("error_message") or scan.get("error") or "no reason was recorded")[:500]
        out.append(
            f"The run did not complete (status: {status}): {why}. Areas it did not reach are not tested."
        )
    if not engagement_recorded:
        out.append("The engagement (who asked, on what authority, with which test users) was not recorded for "
                   "this scan. Nothing about it was filled in from current settings.")  # fmt: skip
    untested = [a.title for a in areas if a.status == "not_tested"]
    if untested:
        out.append(f"{len(untested)} of {len(areas)} listed areas were not tested: {', '.join(untested[:12])}"
                   + ("." if len(untested) <= 12 else f", and {len(untested) - 12} more."))  # fmt: skip
    undecided = [a.title for a in areas if a.status == "inconclusive"]
    if undecided:
        out.append(
            f"{len(undecided)} areas were attempted and could not be decided: {', '.join(undecided[:12])}."
        )
    quiet = [a.title for a in areas if a.status == "tool_ran_no_alert"]
    if quiet:
        out.append("For these, a tool ran and reported nothing, and the requests it sent are not recorded, so "
                   f"nothing is known about what it covered: {', '.join(quiet[:12])}.")  # fmt: skip
    if any(f.finding_class == "observed" for f in findings):
        out.append("Findings listed as observed were seen once, without a negative control.")
    if without_evidence:
        out.append(
            f"{without_evidence} findings are listed without their evidence to keep the report readable."
        )
    if hidden is None:
        out.append("Whether the scan removed or held findings was not recorded.")
    elif hidden:
        out.append(f"The scan removed or held {hidden} findings (duplicates, ignore rules, comments in the code, "
                   "review). They are not in this report; the scan's Left out tab lists them.")  # fmt: skip
    if minimal:
        out.append("Evidence is in minimal form: bodies, differences and commands were left out on request.")
    if scan.get("scan_type") == "pentest":
        out.append("A model chose which tests to run. The proof protocol, not the model, decided each result, "
                   "and no model-written text is part of this report.")  # fmt: skip
    return [*out, *_FIXED]


def sign_blockers(document: ReportDocument, scan: dict[str, Any], *, signer: str | None = None,
                  reviewed: list[str] | None = None, accepted_incomplete: bool = False) -> list[str]:  # fmt: skip
    """Why this report may not be signed as it stands. With no ``signer`` it lists what is already known."""
    out: list[str] = []
    if not document.engagement.recorded:
        out.append("The engagement was not recorded for this scan, so the report cannot say on whose authority "
                   "the test ran.")  # fmt: skip
    requester = (document.engagement.requested_by or {}).get("person")
    if signer and requester and signer == requester:
        out.append("The person who started the scan cannot sign its report.")
    must = [f for f in document.findings if f.severity in ("critical", "high")]
    missing = [f.ref for f in must if f.finding_id not in set(reviewed or [])] if signer else []
    if missing:
        out.append(
            f"Every critical and high finding must be marked as reviewed; missing: {', '.join(missing[:20])}."
        )
    if document.summary.incomplete and not accepted_incomplete:
        out.append("The run is incomplete. Signing needs an explicit acceptance of that.")
    if document.header.status != "draft":
        out.append("Only a draft can be signed.")
    if scan.get("status") is None:
        out.append("The scan this report was built from no longer exists.")
    return out
