"""Self-contained interactive HTML security report exporter."""

from __future__ import annotations

import html
from typing import Any

from services.scan_state import ignore_file_notes
from services.wstg import map_finding_to_wstg


def _default_remediation(category: str) -> str:
    cat = category.lower()
    if "csrf" in cat:
        return "Add an anti-CSRF token to all state-changing HTML forms and set SameSite=Lax/Strict on session cookies."
    if "insecure-transport" in cat or "strict-transport" in cat:
        return "Serve all authentication and password forms exclusively over HTTPS and enable HSTS."
    if "cors" in cat:
        return "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins; never reflect arbitrary Origins with credentials."
    if "graphql-introspection" in cat:
        return "Disable GraphQL schema introspection in production environments."
    if "graphql-batching" in cat:
        return "Enforce query-depth, complexity, and batch-size limits on the GraphQL endpoint."
    if "security-headers" in cat:
        return "Configure Content-Security-Policy, Strict-Transport-Security, and X-Frame-Options response headers."
    if "unauthenticated" in cat or "cross-tenant" in cat:
        return "Enforce authentication and tenant-scoped authorization checks on every endpoint and resolver."
    return "Review the affected location, apply least-privilege validation, and re-verify with `fortknoxx.verify_finding`."


def render_html_report(
    *,
    scan: dict[str, Any],
    findings: list[dict[str, Any]],
    coverage_ledger: dict[str, Any] | None = None,
) -> str:
    """Render a zero-dependency, XSS-safe, interactive standalone HTML report."""
    scan_id = html.escape(str(scan.get("id", "unknown")))
    repo_id = html.escape(str(scan.get("repo_id", "unknown")))
    status = html.escape(str(scan.get("status", "unknown")))
    completeness = html.escape(str((coverage_ledger or {}).get("scan_completeness", "UNKNOWN")))
    wstg_pct = html.escape(str(((coverage_ledger or {}).get("wstg_coverage") or {}).get("coverage_pct", 0.0)))

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    rows_html: list[str] = []
    for idx, f in enumerate(findings):
        sev = str(f.get("severity", "low")).lower()
        if sev in counts:
            counts[sev] += 1
        title = html.escape(str(f.get("title", "Untitled")))
        owasp = html.escape(str(f.get("owasp_category", "-")))
        wstg = html.escape(str(f.get("wstg_id") or map_finding_to_wstg(f)))
        cwe = html.escape(str(f.get("cwe", "-")))
        loc = html.escape(f"{f.get('file_path', '?')}:{f.get('line_start', '?')}")
        scanner = html.escape(str(f.get("detected_by", "unknown")))
        adv_obj = f.get("adversarial_triage") or {}
        adv = html.escape(str(adv_obj.get("verdict", "-")))
        adv_reason = html.escape(str(adv_obj.get("reason", "")))
        desc = html.escape(str(f.get("description") or "No additional description provided."))
        val_status = html.escape(str(f.get("validation_status") or (f.get("validation_gate") or {}).get("verdict", "unverified")))
        evidence = html.escape(str(f.get("verification_evidence") or ""))
        remediation = html.escape(str(f.get("remediation") or _default_remediation(str(f.get("category", "")))))

        rows_html.append(
            f'<tr class="summary-row" data-idx="{idx}" data-sev="{html.escape(sev)}" onclick="toggleDetail({idx})">'
            f'<td><span class="badge sev-{html.escape(sev)}">{html.escape(sev.upper())}</span></td>'
            f'<td><strong>{title}</strong> <span class="hint">▸ details</span></td>'
            f"<td>{owasp}</td><td>{wstg}</td><td><code>{loc}</code></td>"
            f"<td>{scanner}</td><td>{adv}</td></tr>"
            f'<tr class="detail-row" id="detail-{idx}" data-sev="{html.escape(sev)}" style="display:none">'
            f'<td colspan="7"><div class="drawer">'
            f'<p><strong>What is the issue:</strong> {desc}</p>'
            f'<p><strong>CWE:</strong> <code>{cwe}</code> &nbsp;|&nbsp; <strong>WSTG:</strong> <code>{wstg}</code> &nbsp;|&nbsp; <strong>Validation:</strong> <code>{val_status}</code></p>'
            + (f'<p><strong>Evidence:</strong> {evidence}</p>' if evidence else '')
            + (f'<p><strong>Adversarial Check:</strong> {adv_reason}</p>' if adv_reason else '')
            + f'<p><strong>How to fix:</strong> {remediation}</p>'
            f'</div></td></tr>'
        )

    notes_block = "".join(f"<p>{html.escape(note)}</p>" for note in ignore_file_notes(scan))
    rows_block = "\n".join(rows_html) if rows_html else '<tr><td colspan="7">No findings.</td></tr>'
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>FortKnoxx Security Report — {scan_id}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }}
  .cards {{ display: flex; gap: 1rem; margin: 1rem 0; flex-wrap: wrap; }}
  .card {{ background: #1e293b; padding: 1rem 1.25rem; border-radius: 8px; min-width: 120px; cursor: pointer; border: 1px solid #334155; }}
  .card:hover {{ border-color: #60a5fa; }}
  .badge {{ padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: 700; }}
  .sev-critical {{ background: #991b1b; color: #fecaca; }}
  .sev-high {{ background: #9a3412; color: #fed7aa; }}
  .sev-medium {{ background: #854d0e; color: #fef08a; }}
  .sev-low {{ background: #1e3a8a; color: #bfdbfe; }}
  .controls {{ display: flex; gap: 0.6rem; align-items: center; flex-wrap: wrap; }}
  input, select, button {{ background: #1e293b; color: #e2e8f0; border: 1px solid #334155; padding: 0.45rem 0.7rem; border-radius: 6px; cursor: pointer; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
  th, td {{ text-align: left; padding: 0.65rem; border-bottom: 1px solid #334155; }}
  .summary-row {{ cursor: pointer; }}
  .summary-row:hover {{ background: #1e293b; }}
  .hint {{ color: #94a3b8; font-size: 0.8rem; margin-left: 0.4rem; }}
  .drawer {{ background: #0b1220; border-left: 3px solid #3b82f6; padding: 0.85rem 1rem; border-radius: 4px; line-height: 1.5; }}
  .drawer p {{ margin: 0.35rem 0; }}
</style>
</head>
<body>
  <h1>FortKnoxx Security Report</h1>
  <p>Scan: <code>{scan_id}</code> | Repo: <code>{repo_id}</code> | Status: <strong>{status}</strong> | Completeness: <strong>{completeness}</strong> | WSTG Coverage: <strong>{wstg_pct}%</strong></p>
  {notes_block}
  <div class="cards">
    <div class="card" onclick="setSeverity('critical')">Critical: <strong>{counts['critical']}</strong></div>
    <div class="card" onclick="setSeverity('high')">High: <strong>{counts['high']}</strong></div>
    <div class="card" onclick="setSeverity('medium')">Medium: <strong>{counts['medium']}</strong></div>
    <div class="card" onclick="setSeverity('low')">Low: <strong>{counts['low']}</strong></div>
  </div>
  <div class="controls">
    <input id="q" placeholder="Filter findings..." oninput="filterRows()" />
    <select id="sev" onchange="filterRows()">
      <option value="">All severities</option>
      <option value="critical">Critical</option>
      <option value="high">High</option>
      <option value="medium">Medium</option>
      <option value="low">Low</option>
    </select>
    <button onclick="setSeverity('')">Reset</button>
    <button onclick="toggleAll(true)">Expand All</button>
    <button onclick="toggleAll(false)">Collapse All</button>
  </div>
  <table>
    <thead><tr><th>Severity</th><th>Title</th><th>OWASP</th><th>WSTG</th><th>Location</th><th>Scanner</th><th>Adversarial</th></tr></thead>
    <tbody id="rows">{rows_block}</tbody>
  </table>
<script>
function toggleDetail(idx) {{
  const el = document.getElementById('detail-' + idx);
  if (!el) return;
  el.style.display = (el.style.display === 'none') ? '' : 'none';
}}
function toggleAll(open) {{
  for (const row of document.querySelectorAll('#rows tr.detail-row')) {{
    const sum = row.previousElementSibling;
    if (sum && sum.style.display !== 'none') {{
      row.style.display = open ? '' : 'none';
    }}
  }}
}}
function setSeverity(s) {{
  document.getElementById('sev').value = s;
  filterRows();
}}
function filterRows() {{
  const q = document.getElementById('q').value.toLowerCase();
  const sev = document.getElementById('sev').value;
  for (const tr of document.querySelectorAll('#rows tr.summary-row')) {{
    const idx = tr.dataset.idx;
    const detail = document.getElementById('detail-' + idx);
    const text = (tr.innerText + ' ' + (detail ? detail.innerText : '')).toLowerCase();
    const matchQ = !q || text.includes(q);
    const matchS = !sev || tr.dataset.sev === sev;
    const visible = matchQ && matchS;
    tr.style.display = visible ? '' : 'none';
    if (!visible && detail) detail.style.display = 'none';
  }}
}}
</script>
</body>
</html>"""
