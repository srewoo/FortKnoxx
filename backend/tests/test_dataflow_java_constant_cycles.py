"""Constants that refer to each other across files must not stop the Java detector.

Real projects do this: on the HPE Jenkins plugin it left 54 of 532 files unchecked.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from engines.triage.dataflow.detector import scan_java

_SERVLET = """class Page extends HttpServlet {
  %s
  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
    new Out().show(response, request.getParameter("q"));
  }
}
"""
_OUT = """class Out {
  void show(HttpServletResponse response, String text) throws Exception { response.getWriter().println(text); }
}
"""

_CYCLES = {
    "two files": {
        "Page.java": _SERVLET % "static final String A = Other.B;",
        "Other.java": "class Other { static final String B = Page.A; }\n",
    },
    "an enum of the same file": {
        "Page.java": _SERVLET % "enum Kind { ONE, TWO }\n  static final Kind K = Kind.ONE;",
    },
    "methods called by the constants": {
        "Page.java": _SERVLET % "static final String A = new Other().make();\n  String name() { return A; }",
        "Other.java": "class Other { static final String B = new Page().name(); String make() { return B; } }\n",
    },
}


def _scan(root: Path, files: dict[str, str]) -> list[dict]:
    for name, source in {**files, "Out.java": _OUT}.items():
        (root / name).write_text(source)
    return scan_java(root)


@pytest.mark.parametrize("files", _CYCLES.values(), ids=_CYCLES.keys())
def test_should_still_find_the_flaw_when_constants_refer_to_each_other(tmp_path, caplog, files):
    found = _scan(tmp_path, files)
    assert [f["cwe_family"] for f in found] == ["xss"]
    assert "could not check" not in caplog.text and "failed on" not in caplog.text
