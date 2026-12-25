"""The PDF sections that print findings: the overview tables and one block per finding."""

from __future__ import annotations

from collections import Counter
from typing import Any

from reportlab.lib.styles import StyleSheet1
from reportlab.lib.units import inch
from reportlab.platypus import Flowable, KeepTogether, Spacer

from reporting.pdf_text import SEVERITY_COLORS, para, plain, table

_PER_SEVERITY = 10


def _count_table(title: str, column: str, counts: Counter, top: int, styles: StyleSheet1) -> list[Flowable]:
    rows = [[column, "Findings"], *([name, count] for name, count in counts.most_common(top))]
    return [
        para(styles["Executive"], f"<b>{title}</b>"),
        Spacer(1, 0.1 * inch),
        table(rows, [4 * inch, 1.5 * inch], styles, header=True),
        Spacer(1, 0.3 * inch),
    ]


def overview_section(vulns: list[dict[str, Any]], styles: StyleSheet1) -> list[Flowable]:
    out: list[Flowable] = [
        para(styles["SectionHeader"], "Vulnerability Overview"),
        Spacer(1, 0.2 * inch),
    ]
    if not vulns:
        return out
    owasp = Counter(plain(v.get("owasp_category"), "Unknown", 80) for v in vulns)
    files = Counter(plain(v.get("file_path"), "Unknown", 120) for v in vulns)
    out += _count_table("OWASP Top 10 categories:", "OWASP category", owasp, 10, styles)
    out += _count_table("Most affected files:", "File path", files, 5, styles)
    return out


def _finding_block(vuln: dict[str, Any], styles: StyleSheet1) -> list[Flowable]:
    lines = f"{plain(vuln.get('line_start'))}-{plain(vuln.get('line_end'))}"
    details = [
        ["File", vuln.get("file_path")],
        ["Line", lines],
        ["Tool", vuln.get("detected_by")],
        ["OWASP", vuln.get("owasp_category")],
    ]
    block: list[Flowable] = [
        para(styles["Executive"], "<b>{title}</b>", title=vuln.get("title") or "Unknown Vulnerability"),
        table(details, [1 * inch, 4.5 * inch], styles, header=False),
        para(
            styles["VulnDesc"],
            "<i>{text}</i>",
            text=plain(vuln.get("description"), "No description available", 300),
        ),
    ]
    if fix := vuln.get("remediation") or vuln.get("fix_recommendation"):
        block.append(para(styles["Remediation"], "<b>Recommended Fix:</b> {fix}", fix=fix))
    return block


def detailed_section(vulns: list[dict[str, Any]], styles: StyleSheet1) -> list[Flowable]:
    out: list[Flowable] = [para(styles["SectionHeader"], "Detailed Findings"), Spacer(1, 0.2 * inch)]
    for severity, color in SEVERITY_COLORS.items():
        group = [v for v in vulns if v.get("severity") == severity]
        if not group:
            continue
        heading = f"<font color='{color}'>{severity.upper()} Severity ({len(group)} findings)</font>"
        out += [para(styles["SectionHeader"], heading), Spacer(1, 0.1 * inch)]
        for vuln in group[:_PER_SEVERITY]:
            out += [KeepTogether(_finding_block(vuln, styles)), Spacer(1, 0.15 * inch)]
        if len(group) > _PER_SEVERITY:
            more = f"<i>... and {len(group) - _PER_SEVERITY} more {severity} severity findings</i>"
            out += [para(styles["Executive"], more), Spacer(1, 0.2 * inch)]
    return out
