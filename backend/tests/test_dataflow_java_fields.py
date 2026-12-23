"""Request data that travels through fields, in one class or between classes."""

from __future__ import annotations

from pathlib import Path

import pytest

from engines.triage.dataflow import verify_file
from engines.triage.dataflow.detector import scan_java
from engines.triage.dataflow.project import ProjectIndex

SERVLET = """public class T extends HttpServlet {{
  {fields}
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {{
    String p = request.getParameter("a");
    {body}
    st.executeQuery("x" + {sink}); // SINK
  }}
}}
"""
BOX = """public class Box {
  public String value;
  public static String shared;
  public static String UPPER = "a";
  public static String preset = "a";
  public static final String FIXED = "a";
  public void setValue(String v) { this.value = v; }
}
"""

CASES = {
    "object_field": ("", "Box b = new Box(); b.value = p;", "b.value", "confirmed"),
    "object_field_overwritten": ("", 'Box b = new Box(); b.value = p; b.value = "ok";', "b.value", "refuted"),
    "static_field_of_other_class": ("", "Box.shared = p;", "Box.shared", "confirmed"),
    "static_field_overwritten": ("", 'Box.shared = p; Box.shared = "ok";', "Box.shared", "refuted"),
    # Another request may have filled it: never proven harmless.
    "static_field_nobody_set_here": ("", "", "Box.shared", "unknown"),
    "constant": ("", "", "Box.FIXED", "refuted"),
    "uppercase_but_not_final": ("", "", "Box.UPPER", "unknown"),
    "preset_but_not_final": ("", "", "Box.preset", "unknown"),
    "static_in_one_branch": ("", 'if (c) Box.shared = p; else Box.shared = "ok";', "Box.shared", "confirmed"),
    "static_cleaned_in_one_branch": (
        "",
        'Box.shared = p; if (c) Box.shared = "ok";',
        "Box.shared",
        "confirmed",
    ),
    "static_cleaned_in_a_loop": (
        "",
        'Box.shared = p; while (c) { Box.shared = "ok"; }',
        "Box.shared",
        "confirmed",
    ),
    "static_cleaned_after_an_early_return": (
        'void m(String v) { if (v.isEmpty()) { Box.shared = v; return; } Box.shared = "ok"; }',
        "m(p);",
        "Box.shared",
        "confirmed",
    ),
    "break_skips_the_cleaning": (
        "",
        'String q = "a"; while (c) { q = p; if (d) break; q = "ok"; }',
        "q",
        "confirmed",
    ),
    "setter_after_write": ("", 'Box b = new Box(); b.value = "ok"; b.setValue(p);', "b.value", "unknown"),
    "inherited_setter": ("", 'Sub b = new Sub(); b.value = "ok"; b.setValue(p);', "b.value", "unknown"),
    "alias": ("", 'Box b = new Box(); b.value = "ok"; Box z = b; z.value = p;', "b.value", "unknown"),
    "changed_by_a_helper": (
        "void fill(Box x, String v) { x.value = v; }",
        'Box b = new Box(); b.value = "ok"; fill(b, p);',
        "b.value",
        "unknown",
    ),
    "changed_through_a_list": (
        "",
        'Box b = new Box(); b.value = "ok"; List l = new ArrayList(); l.add(b); ((Box) l.get(0)).value = p;',
        "b.value",
        "unknown",
    ),
    "text_of_an_object": ("", "Box b = new Box(); b.value = p;", "b", "unknown"),
    "other_field_of_an_unknown_object": ("", "Dto d = dao.load(1); d.comment = p;", "d.id", "unknown"),
    "own_field_changed_by_a_method": (
        "private String mine; void set(String v) { this.mine = v; }",
        'this.mine = "ok"; set(p);',
        "this.mine",
        "confirmed",
    ),
    "own_field": ("private String mine;", "this.mine = p;", "this.mine", "confirmed"),
    "library_constant": ("", "", "File.separator", "refuted"),
}


@pytest.mark.parametrize(("fields", "body", "sink", "expected"), CASES.values(), ids=CASES)
def test_verdict(tmp_path: Path, fields, body, sink, expected):
    (tmp_path / "Box.java").write_text(BOX)
    (tmp_path / "Sub.java").write_text("public class Sub extends Box {\n}\n")
    source = SERVLET.format(fields=fields, body=body, sink=sink)
    (tmp_path / "T.java").write_text(source)
    line = next(n for n, text in enumerate(source.splitlines(), 1) if "SINK" in text)
    project = ProjectIndex.build(tmp_path)
    assert verify_file(str(tmp_path / "T.java"), line, "injection.sql", project=project).status == expected


def test_a_static_field_carries_data_into_another_class(tmp_path: Path):
    (tmp_path / "Box.java").write_text(BOX)
    (tmp_path / "Dao.java").write_text(
        'public class Dao {\n  public void run() throws Exception { stmt.executeQuery("x" + Box.shared); }\n}\n'
    )
    (tmp_path / "T.java").write_text(
        "public class T extends HttpServlet {\n"
        "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        '    Box.shared = request.getParameter("a");\n    (new Dao()).run();\n  }\n'
        "  public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        "    (new Other()).run();\n  }\n}\n"
    )
    assert [Path(f["file_path"]).name for f in scan_java(tmp_path)] == ["Dao.java"]


@pytest.mark.parametrize(
    ("setup", "expected"),
    [("", "refuted"), ('b.setFilter("(uid=" + p + ")");', "unknown")],
)
def test_a_search_object_that_was_given_data_is_not_a_plain_connection(tmp_path: Path, setup, expected):
    lines = SERVLET.format(fields="", body=f"Search b = factory.create(); {setup}", sink="").splitlines()
    lines[5] = '    b.search("ou=x", "(objectClass=*)", null); // SINK'
    (tmp_path / "T.java").write_text("\n".join(lines))
    assert verify_file(str(tmp_path / "T.java"), 6, "injection.ldap").status == expected
