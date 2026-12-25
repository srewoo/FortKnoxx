"""Precision / recall / F1 / FP-rate per scanner per CWE family."""

from __future__ import annotations

import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

# Allow `from engines.triage import canonical_cwe_family` when the harness is
# invoked outside the backend venv path.
_BACKEND = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from engines.triage import canonical_cwe_family  # noqa: E402


@dataclass
class _Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    off_target: int = 0
    unclassified: int = 0
    needs_review: int = 0


@dataclass
class ScannerMetrics:
    scanner: str
    cwe_family: str
    tp: int
    fp: int
    fn: int
    tn: int
    off_target: int = 0
    unclassified: int = 0
    needs_review: int = 0
    # Findings on files with no label; only known per scanner, so only on the ALL row.
    unlabelled: int = 0

    @property
    def precision_strict(self) -> float:
        """Everything the scanner said counts: what is not a true positive is noise."""
        noise = self.fp + self.off_target + self.unclassified + self.needs_review + self.unlabelled
        return self.tp / (self.tp + noise) if self.tp + noise else 0.0

    @property
    def tpr(self) -> float:
        return self.recall

    @property
    def youden(self) -> float:
        """OWASP Benchmark score: TPR - FPR. 0 = guessing, 1 = perfect.

        Only meaningful when the family has benign cases (FP+TN > 0)."""
        return self.recall - self.fp_rate

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def fp_rate(self) -> float:
        denom = self.fp + self.tn
        return self.fp / denom if denom else 0.0

    def to_dict(self) -> dict:
        strict = {}
        if self.cwe_family == "ALL":
            strict = {"precision_strict": round(self.precision_strict, 4), "unlabelled": self.unlabelled}
        return {
            "scanner": self.scanner,
            "cwe_family": self.cwe_family,
            "tp": self.tp, "fp": self.fp, "fn": self.fn, "tn": self.tn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "fp_rate": round(self.fp_rate, 4),
            "youden": round(self.youden, 4),
            "off_target": self.off_target,
            "unclassified": self.unclassified,
            "needs_review": self.needs_review,
            **strict,
        }


def compute_metrics(
    predictions: list[dict], ground_truth: list[dict], scanners: list[str] | None = None
) -> list[ScannerMetrics]:
    """OWASP-Benchmark-style scorecard, per scanner per CWE family.

    For each case the only question is "did the scanner report *this case's*
    weakness?" (matched by canonical CWE family):

    * vulnerable case: reported -> TP, else FN
    * benign case:     reported -> FP, else TN

    Findings of *other* families on a case are not scored as FP: every test
    file carries incidental code (cookies, logging, helpers) and penalising
    that would measure the dataset's scaffolding, not detection quality. They
    are surfaced as ``off_target`` for transparency, and ``precision_strict``
    counts them against the scanner.

    A prediction is ``{case_id, scanner, cwe}`` (plus ``needs_review`` for one
    held back from the main list); ground truth is ``{case_id, cwe,
    is_vulnerable}``. ``scanners`` names those that ran, so one that found
    nothing still gets a row.
    """
    reported: dict[tuple[str, str], set[str]] = defaultdict(set)
    held_back: dict[tuple[str, str], set[str]] = defaultdict(set)
    seen: set[str] = set(scanners or ())
    for p in predictions:
        seen.add(p["scanner"])
        bucket = held_back if p.get("needs_review") else reported
        bucket[(p["scanner"], p["case_id"])].add(canonical_cwe_family(p.get("cwe")))

    counts: dict[tuple[str, str], _Counts] = defaultdict(_Counts)
    for scanner in seen:
        for gt in ground_truth:
            family = canonical_cwe_family(gt.get("cwe"))
            key = (scanner, gt["case_id"])
            _score_case(counts[(scanner, family)], gt, family, reported.get(key, set()))
            counts[(scanner, family)].needs_review += len(held_back.get(key, ()))

    return [
        ScannerMetrics(scanner=sc, cwe_family=fam, **vars(c))
        for (sc, fam), c in sorted(counts.items())
    ]


def _score_case(c: _Counts, gt: dict, family: str, fams: set[str]) -> None:
    hit = family in fams
    if gt["is_vulnerable"]:
        c.tp += hit
        c.fn += not hit
    else:
        c.fp += hit
        c.tn += not hit
    c.off_target += len(fams - {family, "unclassified"})
    c.unclassified += "unclassified" in fams - {family}


def overall(metrics: list[ScannerMetrics], unlabelled: dict[str, int] | None = None) -> list[ScannerMetrics]:
    """Micro-averaged totals per scanner (sum of the per-family counts)."""
    totals: dict[str, _Counts] = defaultdict(_Counts)
    for m in metrics:
        t = totals[m.scanner]
        t.tp += m.tp
        t.fp += m.fp
        t.fn += m.fn
        t.tn += m.tn
        t.off_target += m.off_target
        t.unclassified += m.unclassified
        t.needs_review += m.needs_review
    return [
        ScannerMetrics(scanner=sc, cwe_family="ALL", unlabelled=(unlabelled or {}).get(sc, 0), **vars(c))
        for sc, c in sorted(totals.items())
    ]


_COLUMNS = "| Scanner | CWE family | TP | FP | FN | TN | Precision (scorecard) | Recall | F1 | FP rate | Youden |"
_RULE = "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
_STRICT_COLUMNS = " Precision (strict) | Other-family | Unclassified | Unlabelled | Needs review |"
_DEFINITIONS = (
    "Precision (scorecard): a case counts only for its own weakness; other findings are left out.",
    "Precision (strict): other-family, unclassified, unlabelled and needs-review findings count against the scanner.",
    "Needs review: the product's later triage stages are not measured, so no SAST finding is marked for review.",
    "A 0 in that column does not mean the product holds nothing back.",
)


def _row(m: ScannerMetrics) -> str:
    youden = f"{m.youden:.3f}" if (m.fp + m.tn) else "n/a"
    return (
        f"| {m.scanner} | {m.cwe_family} | {m.tp} | {m.fp} | {m.fn} | {m.tn} "
        f"| {m.precision:.3f} | {m.recall:.3f} | {m.f1:.3f} | {m.fp_rate:.3f} | {youden} |"
    )


def _strict_cells(m: ScannerMetrics) -> str:
    return f" {m.precision_strict:.3f} | {m.off_target} | {m.unclassified} | {m.unlabelled} | {m.needs_review} |"


def render_summary(metrics: list[ScannerMetrics], *, dataset: str, unlabelled: dict[str, int] | None = None) -> str:
    """Markdown summary — totals first, then the per-family breakdown."""
    totals = overall(metrics, unlabelled)
    lines = [f"# Benchmark — {dataset}", "", "## Overall", ""]
    lines += [_COLUMNS + _STRICT_COLUMNS, _RULE + " ---: |" * 5]
    lines += [_row(m) + _strict_cells(m) for m in totals]
    lines += ["", *_DEFINITIONS]
    if totals and not any(m.fp + m.tn for m in totals):
        lines.append("This dataset has no benign cases: scorecard precision and FP rate are true by construction.")
    lines += ["", "## Per CWE family", "", _COLUMNS, _RULE]
    lines += [_row(m) for m in metrics]
    return "\n".join(lines) + "\n"
