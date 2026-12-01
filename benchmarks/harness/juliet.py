"""NIST Juliet Java 1.3 — testcase-level ground truth.

Juliet puts the flawed code in ``bad*`` methods and the fixed variants in
``good*`` methods (goodG2B = safe source, goodB2G = sanitized sink) of the
SAME file, so file-level labels are meaningless. Multi-file variants split a
single *testcase* across ``_51a.java`` .. ``_54e.java`` (source in ``a``,
sink in the last file). Scoring is therefore TESTCASE-level, the standard for
SAST tools on Juliet: each testcase yields ``<testcase>::bad`` (vulnerable)
and ``<testcase>::good`` (benign); a prediction counts for the testcase whose
``bad*``/``good*`` method encloses its line, in any of the testcase's files.

Provenance (be honest when quoting numbers): the dataflow verifier was built
against OWASP Benchmark and first evaluated on Juliet as a held-out set; that
evaluation exposed soundness bugs (fixed) and informed the detector's remote
source modelling, so Juliet is no longer strictly held-out.
"""

from __future__ import annotations

import re
from functools import cache
from pathlib import Path

TESTCASES = "Java/src/testcases"

# Weakness directories in scope (families the SAST stack + verifier judge).
CWE_DIRS: dict[str, str] = {
    "CWE89_SQL_Injection": "CWE-89",
    "CWE78_OS_Command_Injection": "CWE-78",
    "CWE80_XSS": "CWE-80",
    "CWE81_XSS_Error_Message": "CWE-81",
    "CWE83_XSS_Attribute": "CWE-83",
    "CWE90_LDAP_Injection": "CWE-90",
    "CWE643_Xpath_Injection": "CWE-643",
    "CWE23_Relative_Path_Traversal": "CWE-23",
    "CWE36_Absolute_Path_Traversal": "CWE-36",
    "CWE601_Open_Redirect": "CWE-601",
}

_METHOD_RE = re.compile(r"^\s*(?:public|private|protected)[^(=;]*?\b(bad\w*|good\w*)\s*\(", re.M)


def _polarity(method_name: str) -> str | None:
    if method_name.startswith("bad"):
        return "bad"
    if method_name.startswith("good"):
        return "good"
    return None


@cache
def method_spans(path: str) -> tuple[tuple[int, int, str], ...]:
    """(start_line, end_line, polarity) for every bad*/good* method (1-based)."""
    import tree_sitter_java as tsj
    from tree_sitter import Language, Parser

    src = Path(path).read_bytes()
    root = Parser(Language(tsj.language())).parse(src).root_node
    spans = []
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "method_declaration":
            name_node = n.child_by_field_name("name")
            name = src[name_node.start_byte:name_node.end_byte].decode()
            pol = _polarity(name)
            if pol:
                spans.append((n.start_point[0] + 1, n.end_point[0] + 1, pol))
        stack.extend(n.named_children)
    return tuple(spans)


_PART_RE = re.compile(r"_(\d+)[a-e]$")


def testcase_id(stem: str) -> str:
    """``CWE89_..._52b`` -> ``CWE89_..._52`` (all parts of one testcase)."""
    return _PART_RE.sub(r"_\1", stem)


def case_for_line(path: Path, line: int | None) -> str:
    if not line:
        return ""
    for start, end, pol in method_spans(str(path)):
        if start <= line <= end:
            return f"{testcase_id(path.stem)}::{pol}"
    return ""


def iter_files(root: Path):
    base = root / TESTCASES
    for dirname, cwe in CWE_DIRS.items():
        for path in sorted((base / dirname).rglob("*.java")):
            yield path, cwe


def load_cases(root: Path) -> list[tuple[str, str, bool, str]]:
    """Return ``(case_id, cwe, is_vulnerable, file_path)`` tuples.

    Uses a regex pre-filter to find which polarities a file contains, so
    loading 9k files stays fast; precise spans are parsed lazily per hit.
    """
    seen: dict[str, tuple[str, str, bool, str]] = {}
    for path, cwe in iter_files(root):
        names = _METHOD_RE.findall(path.read_text(errors="replace"))
        for pol in sorted({p for p in (_polarity(n) for n in names) if p}):
            cid = f"{testcase_id(path.stem)}::{pol}"
            seen.setdefault(cid, (cid, cwe, pol == "bad", str(path)))
    return list(seen.values())
