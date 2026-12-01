"""Dataflow verifier: precision patterns AND soundness regressions.

Every ``refuted`` verdict hides a finding from users, so each modelled
pattern is tested both ways, and every soundness bug found while measuring
on OWASP Benchmark has a regression test here.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from engines.triage.dataflow import verify_java
from engines.triage.dataflow_gate import apply_dataflow_verification

HEAD = "public class T extends HttpServlet {\n  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
TAIL = "\n  }\n}\n"


def _verdict(body: str, family: str = "injection.sql", marker: str = "SINK", extra: str = "") -> str:
    src = HEAD + body + TAIL + extra
    line = next(i for i, ln in enumerate(src.splitlines(), 1) if marker in ln)
    return verify_java(src.encode(), line, family).status


def test_should_confirm_when_request_param_reaches_sql_sink():
    assert _verdict('String p = request.getParameter("a");\nst.execute("x" + p); // SINK') == "confirmed"


def test_should_refute_when_tainted_branch_is_constant_false():
    body = (
        'String p = request.getParameter("a");\nint num = 86;\nString bar;\n'
        'if ((7 * 42) - num > 200) bar = "safe"; else bar = p;\n'
        'st.execute("x" + bar); // SINK'
    )
    assert _verdict(body) == "refuted"


def test_should_confirm_when_constant_condition_selects_tainted_branch():
    body = (
        'String p = request.getParameter("a");\nint num = 196;\nString bar;\n'
        'if ((7 * 42) - num > 200) bar = "safe"; else bar = p;\n'
        'st.execute("x" + bar); // SINK'
    )
    assert _verdict(body) == "confirmed"


@pytest.mark.parametrize("pick,expected", [(1, "refuted"), (0, "confirmed")])
def test_should_follow_constant_switch_target(pick, expected):
    body = (
        f'String p = request.getParameter("a");\nString bar;\nchar t = "ABC".charAt({pick});\n'
        "switch (t) { case 'A': bar = p; break; case 'B': bar = \"bob\"; break; default: bar = p; }\n"
        'st.execute(bar); // SINK'
    )
    assert _verdict(body) == expected


@pytest.mark.parametrize("key,expected", [("keyA", "refuted"), ("keyB", "confirmed")])
def test_should_track_map_values_per_constant_key(key, expected):
    body = (
        'String p = request.getParameter("a");\njava.util.HashMap<String,Object> m = new java.util.HashMap<String,Object>();\n'
        f'm.put("keyA", "safe");\nm.put("keyB", p);\nString bar = (String) m.get("{key}");\n'
        'st.execute(bar); // SINK'
    )
    assert _verdict(body) == expected


@pytest.mark.parametrize("index,expected", [(1, "refuted"), (0, "confirmed")])
def test_should_track_list_slots_through_remove(index, expected):
    body = (
        'String p = request.getParameter("a");\njava.util.List<String> l = new java.util.ArrayList<String>();\n'
        f'l.add("safe");\nl.add(p);\nl.add("moresafe");\nl.remove(0);\nString bar = l.get({index});\n'
        'st.execute(bar); // SINK'
    )
    assert _verdict(body) == expected


def test_should_only_sanitize_for_the_matching_family():
    body = 'String p = request.getParameter("a");\nString e = ESAPI.encoder().encodeForHTML(p);\nout.println(e); // SINK'
    assert _verdict(body, family="xss") == "refuted"
    sql = 'String p = request.getParameter("a");\nString e = ESAPI.encoder().encodeForHTML(p);\nst.execute(e); // SINK'
    assert _verdict(sql, family="injection.sql") == "confirmed"


def test_should_confirm_when_request_is_wrapped_in_helper_object():
    # Regression: wrapping the request used to look CLEAN -> real SQLi refuted.
    body = 'Wrapper w = new Wrapper(request);\nString p = w.getTheParameter("a");\nst.execute(p); // SINK'
    assert _verdict(body) == "confirmed"


def test_should_follow_same_file_helper_methods():
    helper = (
        "class Helper { public String doSomething(HttpServletRequest r, String v) {"
        ' int n = 86; String b; if ((7*42) - n > 200) b = "safe"; else b = v; return b; } }\n'
    )
    body = 'String p = request.getParameter("a");\nString bar = new Helper().doSomething(request, p);\nst.execute(bar); // SINK'
    assert _verdict(body, extra=helper) == "refuted"


def test_should_keep_finding_when_value_comes_from_unmodelled_field():
    body = "st.execute(this.query); // SINK"
    assert _verdict(body) == "unknown"


def test_should_record_sink_inside_if_condition():
    body = 'String p = request.getParameter("a");\nif (st.execute(p)) { // SINK\n  x = 1;\n}'
    assert _verdict(body) == "confirmed"


def test_should_record_sink_in_try_with_resources_header():
    # Regression: resource line shared with "{" made the sink look unreachable.
    body = 'String p = request.getParameter("a");\ntry (java.io.FileInputStream f = new java.io.FileInputStream(p)) { // SINK\n  x = 1;\n}'
    assert _verdict(body, family="path_traversal") == "confirmed"


def test_should_use_whole_reported_range_for_multiline_findings():
    # Regression: Semgrep reports start..end; sink sat on the last line.
    src = (HEAD + 'String p = request.getParameter("a");\njava.sql.Statement st =\n  Db.get();\nst.execute(p);' + TAIL).encode()
    lines = src.decode().splitlines()
    start = next(i for i, ln in enumerate(lines, 1) if "java.sql.Statement st" in ln)
    end = next(i for i, ln in enumerate(lines, 1) if "st.execute(p)" in ln)
    assert verify_java(src, start, "injection.sql", end).status == "confirmed"


def test_should_never_refute_operator_controlled_inputs():
    # Env vars / system properties: safe for remote-only threat models,
    # tainted for local ones (Juliet). Verifier keeps the finding either way.
    for src in ('System.getProperty("os.name")', 'System.getenv("ADD")'):
        body = f"String c = {src};\nRuntime.getRuntime().exec(c); // SINK"
        assert _verdict(body, family="injection.command") == "unknown"


def test_should_ignore_operator_input_used_only_in_a_condition():
    body = (
        'String os = System.getProperty("os.name");\nString cmd = "ls";\n'
        'if (os.indexOf("Windows") != -1) cmd = "dir";\nRuntime.getRuntime().exec(cmd); // SINK'
    )
    assert _verdict(body, family="injection.command") == "refuted"


def test_should_treat_socket_reads_as_tainted():
    body = (
        'java.net.Socket sock = new java.net.Socket("host", 39543);\n'
        "java.io.BufferedReader r = new java.io.BufferedReader(new java.io.InputStreamReader(sock.getInputStream()));\n"
        "String c = r.readLine();\nRuntime.getRuntime().exec(c); // SINK"
    )
    assert _verdict(body, family="injection.command") == "confirmed"


def test_should_keep_but_not_confirm_console_or_file_reads():
    body = (
        "java.io.BufferedReader r = new java.io.BufferedReader(new java.io.InputStreamReader(System.in));\n"
        "String c = r.readLine();\nRuntime.getRuntime().exec(c); // SINK"
    )
    assert _verdict(body, family="injection.command") == "unknown"


def test_should_not_judge_families_without_a_model():
    assert _verdict('String p = request.getParameter("a");\nmd.digest(p); // SINK', family="crypto.weak_hash") == "unsupported"


def test_gate_should_move_refuted_findings_to_suppressed(tmp_path: Path):
    src = HEAD + 'String bar = "constant";\nst.execute(bar);' + TAIL
    f = tmp_path / "T.java"
    f.write_text(src)
    line = src.splitlines().index("st.execute(bar);") + 1
    finding = {"file_path": "T.java", "line_start": line, "line_end": line, "cwe": "CWE-89", "severity": "high"}
    kept, suppressed, counts = apply_dataflow_verification([finding], str(tmp_path))
    assert kept == [] and len(suppressed) == 1
    assert suppressed[0]["dataflow"]["status"] == "refuted"
    assert counts == {"refuted": 1}


def test_gate_should_never_read_outside_the_repo(tmp_path: Path):
    outside = tmp_path / "outside.java"
    outside.write_text(HEAD + 'st.execute("x");' + TAIL)
    repo = tmp_path / "repo"
    repo.mkdir()
    finding = {"file_path": "../outside.java", "line_start": 3, "cwe": "CWE-89"}
    kept, suppressed, _ = apply_dataflow_verification([finding], str(repo))
    assert kept == [finding] and suppressed == []
    assert "dataflow" not in finding


def test_gate_should_pass_through_non_java_findings():
    finding = {"file_path": "app.py", "line_start": 3, "cwe": "CWE-89"}
    kept, suppressed, _ = apply_dataflow_verification([finding], None)
    assert kept == [finding] and suppressed == []


def test_should_keep_taint_through_branches_and_loops():
    # Regression: deepcopy at each branch cloned the NO_CONST sentinel, so the
    # tainted value was constant-folded away and real SQLi got refuted.
    body = (
        'String data = "";\njava.util.StringTokenizer tk = new java.util.StringTokenizer(request.getQueryString(), "&");\n'
        'while (tk.hasMoreTokens()) { String t = tk.nextToken(); if (t.startsWith("id=")) { data = t.substring(3); break; } }\n'
        "st.executeQuery(\"select * from u where n='\" + data + \"'\"); // SINK"
    )
    assert _verdict(body) == "confirmed"


def test_no_const_sentinel_survives_deepcopy():
    import copy

    from engines.triage.dataflow.values import NO_CONST, Val

    assert copy.deepcopy(Val()).const is NO_CONST


@pytest.mark.parametrize(
    "field,guard,expected",
    [
        ("private static final boolean FLAG = false;", "FLAG", "refuted"),
        ("private int five = 5;", "five == 5", "confirmed"),
        ("private int five = 5;", "five != 5", "refuted"),
    ],
)
def test_should_fold_constant_fields_in_guards(field, guard, expected):
    src = (
        "public class T extends HttpServlet {\n  " + field + "\n"
        "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        '    String data = "safe";\n    if (' + guard + ') { data = request.getParameter("a"); }\n'
        "    st.execute(data); // SINK\n  }\n}\n"
    )
    line = next(i for i, ln in enumerate(src.splitlines(), 1) if "SINK" in ln)
    assert verify_java(src.encode(), line, "injection.sql").status == expected


def test_should_not_fold_fields_that_are_reassigned():
    src = (
        "public class T extends HttpServlet {\n  private boolean flag = false;\n"
        "  public void setFlag() { flag = true; }\n"
        "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        '    String data = "safe";\n    if (flag) { data = request.getParameter("a"); }\n'
        "    st.execute(data); // SINK\n  }\n}\n"
    )
    line = next(i for i, ln in enumerate(src.splitlines(), 1) if "SINK" in ln)
    assert verify_java(src.encode(), line, "injection.sql").status == "confirmed"


def test_should_follow_callers_across_files_with_project_index(tmp_path: Path):
    """goodG2BSink lives in B.java and is only ever called from A.java with a
    constant -> refuted; badSink gets request data from A.java -> confirmed."""
    from engines.triage.dataflow import verify_file
    from engines.triage.dataflow.project import ProjectIndex

    (tmp_path / "A.java").write_text(
        "public class A extends HttpServlet {\n"
        "  public void bad(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        '    (new B()).badSink(request.getParameter("x"));\n  }\n'
        "  public void good(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        '    (new B()).goodG2BSink("foo");\n  }\n}\n'
    )
    (tmp_path / "B.java").write_text(
        "public class B {\n"
        "  public void badSink(String data) throws Exception { st.execute(\"x\" + data); }\n"
        "  public void goodG2BSink(String data) throws Exception { st.execute(\"x\" + data); }\n}\n"
    )
    project = ProjectIndex.build(tmp_path)
    b = str(tmp_path / "B.java")
    assert verify_file(b, 2, "injection.sql", project=project).status == "confirmed"
    assert verify_file(b, 3, "injection.sql", project=project).status == "refuted"
    # Without the index the sink's parameter origin is unknown: kept, not refuted.
    assert verify_file(b, 3, "injection.sql").status == "unknown"


def test_detector_should_find_cross_file_flow_and_skip_constant_one(tmp_path: Path):
    from engines.triage.dataflow.detector import scan_java

    (tmp_path / "A.java").write_text(
        "public class A extends HttpServlet {\n"
        "  public void bad(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        '    (new B()).sink(request.getParameter("x"));\n  }\n'
        "  public void good(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        '    (new B()).sink("foo");\n  }\n}\n'
    )
    (tmp_path / "B.java").write_text(
        "public class B {\n"
        "  public void sink(String data) throws Exception { stmt.executeQuery(\"x\" + data); }\n}\n"
    )
    found = scan_java(tmp_path)
    assert [(f["cwe"], f["line_start"]) for f in found] == [("CWE-89", 2)]
    assert found[0]["file_path"].endswith("B.java")


def test_xpath_escape_xml_sanitizes_only_xpath():
    body = 'String p = request.getParameter("a");\nString e = StringEscapeUtils.escapeXml(p);\nxp.evaluate(e, null); // SINK'
    assert _verdict(body, family="injection.xpath") == "refuted"
    assert _verdict(body.replace("xp.evaluate(e, null)", "st.execute(e)"), family="injection.sql") == "confirmed"


def _wrapper_project(tmp_path: Path):
    (tmp_path / "Wrapper.java").write_text(
        "public class Wrapper {\n"
        "  private HttpServletRequest request;\n"
        "  public Wrapper(HttpServletRequest request) { this.request = request; }\n"
        '  public String getTheParameter(String p) { return request.getParameter(p); }\n'
        '  public String getTheValue(String p) { return "bar"; }\n}\n'
    )
    (tmp_path / "T.java").write_text(
        "public class T extends HttpServlet {\n"
        "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        "    Wrapper w = new Wrapper(request);\n"
        '    st.execute("a" + w.getTheParameter("x"));\n'
        '    st.execute("b" + w.getTheValue("x"));\n  }\n}\n'
    )


def test_should_track_fields_set_by_constructor(tmp_path: Path):
    from engines.triage.dataflow import verify_file
    from engines.triage.dataflow.project import ProjectIndex

    _wrapper_project(tmp_path)
    project = ProjectIndex.build(tmp_path)
    t = str(tmp_path / "T.java")
    assert verify_file(t, 4, "injection.sql", project=project).status == "confirmed"
    assert verify_file(t, 5, "injection.sql", project=project).status == "refuted"


def test_detector_should_report_only_the_tainted_wrapper_method(tmp_path: Path):
    from engines.triage.dataflow.detector import scan_java

    _wrapper_project(tmp_path)
    assert [f["line_start"] for f in scan_java(tmp_path)] == [4]
