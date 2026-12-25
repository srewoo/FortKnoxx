"""What the model is asked, and the lines of the file it is shown."""

from __future__ import annotations

from pathlib import Path


def _build_prompt(finding: dict, file_excerpt: str) -> str:
    return (
        f"Vulnerability: {finding.get('title') or finding.get('rule_id') or 'unknown'}\n"
        f"CWE: {finding.get('cwe') or finding.get('cwe_id') or 'unknown'}\n"
        f"Severity: {finding.get('severity', 'medium')}\n"
        f"File: {finding.get('file_path')}\n"
        f"Line: {finding.get('line_start') or finding.get('line') or '?'}\n"
        f"Description: {(finding.get('description') or '')[:600]}\n"
        f"\n"
        f"--- Current file content (excerpt) ---\n"
        f"{file_excerpt}\n"
        f"--- end ---\n"
        f"\n"
        f"Produce a minimal unified diff that fixes ONLY this vulnerability. "
        f"The diff's `---`/`+++` paths must be `a/{finding.get('file_path')}` "
        f"and `b/{finding.get('file_path')}` so it applies from the repo root."
    )


def _inside(repo_path: str, rel_path: str) -> Path | None:
    """``rel_path`` in the checkout, or None if it leads elsewhere.

    Findings can come from outside (runner uploads), so ``../../etc/passwd`` or
    a symlink in the repository must not become a file read.
    """
    root = Path(repo_path).resolve()
    full = (root / rel_path.lstrip("/")).resolve()
    return full if full.is_relative_to(root) else None


def _read_excerpt(repo_path: str, rel_path: str, line: int, *, window: int = 40) -> str:
    full = _inside(repo_path, rel_path)
    if full is None or not full.is_file() or full.stat().st_size > 500_000:
        return ""
    try:
        lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    lo = max(0, int(line) - window // 2)
    hi = min(len(lines), int(line) + window // 2)
    numbered = [f"{i + 1:5d} | {lines[i]}" for i in range(lo, hi)]
    return "\n".join(numbered)
