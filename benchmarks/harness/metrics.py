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


@dataclass
class ScannerMetrics:
    scanner: str
    cwe_family: str
    tp: int
    fp: int
    fn: int
    tn: int
    off_target: int = 0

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
        }


def compute_metrics(predictions: list[dict], ground_truth: list[dict]) -> list[ScannerMetrics]:
    """OWASP-Benchmark-style scorecard, per scanner per CWE family.

    For each case the only question is "did the scanner report *this case's*
    weakness?" (matched by canonical CWE family):

    * vulnerable case: reported -> TP, else FN
    * benign case:     reported -> FP, else TN

    Findings of *other* families on a case are not scored as FP: every test
    file carries incidental code (cookies, logging, helpers) and penalising
    that would measure the dataset's scaffolding, not detection quality. They
    are surfaced as ``off_target`` for transparency instead.

    A prediction is ``{case_id, scanner, cwe}``; ground truth is
    ``{case_id, cwe, is_vulnerable}``.
    """
    reported: dict[tuple[str, str], set[str]] = defaultdict(set)
    scanners_seen: set[str] = set()
    for p in predictions:
        scanners_seen.add(p["scanner"])
        reported[(p["scanner"], p["case_id"])].add(canonical_cwe_family(p.get("cwe")))

    counts: dict[tuple[str, str], _Counts] = defaultdict(_Counts)
    for scanner in scanners_seen:
        for gt in ground_truth:
            family = canonical_cwe_family(gt.get("cwe"))
            fams = reported.get((scanner, gt["case_id"]), set())
            c = counts[(scanner, family)]
            hit = family in fams
            if gt["is_vulnerable"]:
                c.tp += hit
                c.fn += not hit
            else:
                c.fp += hit
                c.tn += not hit
            c.off_target += len(fams - {family, "unclassified"})

    return [
        ScannerMetrics(scanner=sc, cwe_family=fam, **vars(c))
        for (sc, fam), c in sorted(counts.items())
    ]


def overall(metrics: list[ScannerMetrics]) -> list[ScannerMetrics]:
    """Micro-averaged totals per scanner (sum of the per-family counts)."""
    totals: dict[str, _Counts] = defaultdict(_Counts)
    for m in metrics:
        t = totals[m.scanner]
        t.tp += m.tp
        t.fp += m.fp
        t.fn += m.fn
        t.tn += m.tn
        t.off_target += m.off_target
    return [ScannerMetrics(scanner=sc, cwe_family="ALL", **vars(c)) for sc, c in sorted(totals.items())]


def render_summary(metrics: list[ScannerMetrics], *, dataset: str) -> str:
    """Markdown summary — totals first, then the per-family breakdown."""
    header = [
        "| Scanner | CWE family | TP | FP | FN | TN | Precision | Recall | F1 | FP rate | Youden |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    def row(m: ScannerMetrics) -> str:
        youden = f"{m.youden:.3f}" if (m.fp + m.tn) else "n/a"
        return (
            f"| {m.scanner} | {m.cwe_family} | {m.tp} | {m.fp} | {m.fn} | {m.tn} "
            f"| {m.precision:.3f} | {m.recall:.3f} | {m.f1:.3f} | {m.fp_rate:.3f} | {youden} |"
        )

    lines = [f"# Benchmark — {dataset}", "", "## Overall", "", *header]
    lines += [row(m) for m in overall(metrics)]
    lines += ["", "## Per CWE family", "", *header]
    lines += [row(m) for m in metrics]
    return "\n".join(lines) + "\n"
