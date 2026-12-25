"""Java values the verifier cannot follow must keep the finding (never "refuted")."""

from __future__ import annotations

import pytest

from engines.triage.dataflow import verify_java

SQL, CMD, PATH, XSS = "injection.sql", "injection.command", "path_traversal", "xss"


def _verdict(src: str, family: str) -> str:
    line = next(i for i, text in enumerate(src.splitlines(), 1) if "// SINK" in text)
    return verify_java(src.encode(), line, family).status


def _method(body: str, *, fields: str = "", extends: str = "", imports: str = "", params: str = "") -> str:
    return (
        f"{imports}\nclass A {extends} {{\n{fields}\n  void m({params}) throws Exception {{\n"
        f"{body}\n  }}\n}}\n"
    )


ST = "Statement st = Db.getConnection().createStatement();\n"
JDBC = "private JdbcTemplate jdbc;"

UNRESOLVED = {
    "inherited_method": (
        _method(ST + 'st.executeQuery("x" + currentSort()); // SINK', extends="extends B"),
        SQL,
    ),
    "this_inherited": (_method(ST + 'st.executeQuery("x" + this.currentSort()); // SINK'), SQL),
    "static_import": (
        _method(ST + 'st.executeQuery("x" + sortParam()); // SINK', imports="import static app.R.sortParam;"),
        SQL,
    ),
    "static_utility": (_method(ST + 'st.executeQuery("x" + RequestUtils.sortParam()); // SINK'), SQL),
    "library_static": (
        _method(
            ST + 'st.executeQuery("x" + WebContext.param("sort")); // SINK',
            imports="import com.acme.web.WebContext;",
        ),
        SQL,
    ),
    "library_static_qualified": (
        _method(ST + 'st.executeQuery("x" + com.acme.web.WebContext.param("sort")); // SINK'),
        SQL,
    ),
    "library_field": (_method(ST + 'st.executeQuery("x" + com.acme.Config.ORDER); // SINK'), SQL),
    "library_constant_short": (_method(ST + 'st.executeQuery("x" + Config.ORDER); // SINK'), SQL),
    "inherited_constant": (
        _method(ST + 'st.executeQuery("x" + ORDER_BY); // SINK', extends="extends B"),
        SQL,
    ),
    "jdbc_template_inherited": (
        _method('jdbc.queryForList("x" + currentSort()); // SINK', fields=JDBC, extends="extends B"),
        SQL,
    ),
    "exec_inherited": (_method('Runtime.getRuntime().exec("ping " + currentHost()); // SINK'), CMD),
    "file_static_util": (_method('new java.io.File("/data/" + ReqUtil.name()).delete(); // SINK'), PATH),
    "driver_manager_static_util": (
        _method(
            'Statement st = DriverManager.getConnection("jdbc:x").createStatement();\n'
            'st.executeQuery("x" + ReqUtil.sort()); // SINK'
        ),
        SQL,
    ),
    "context_holder_chain": (
        _method(
            'String s = RequestContextHolder.currentRequestAttributes().getAttribute("q", 0).toString();\n'
            "jdbc.execute(s); // SINK",
            fields=JDBC,
        ),
        SQL,
    ),
    "injected_field": (_method('jdbc.execute("x" + params.get("sort")); // SINK', fields=JDBC), SQL),
    "library_object": (
        _method('jdbc.execute("x" + new CurrentRequest().value()); // SINK', fields=JDBC),
        SQL,
    ),
    "factory_object": (
        _method('Ctx c = Ctx.current(); jdbc.execute("x" + c.toString()); // SINK', fields=JDBC),
        SQL,
    ),
    "session_attribute": (
        _method(
            'jdbc.execute("x" + session.getAttribute("q")); // SINK',
            fields=JDBC,
            params="HttpSession session",
        ),
        SQL,
    ),
    "param_type_containing_model": (
        _method('jdbc.execute("x" + filter.order); // SINK', fields=JDBC, params="UserModel filter"),
        SQL,
    ),
    "non_final_protected_field": (
        _method("jdbc.execute(order); // SINK", fields=JDBC + ' protected String order = "id";'),
        SQL,
    ),
    "injected_value_field": (
        _method("jdbc.execute(order); // SINK", fields=JDBC + ' @Value("${o}") private String order = "id";'),
        SQL,
    ),
    "chained_append": (
        _method(
            'StringBuilder sb = new StringBuilder(); sb.append("a").append(name());\n'
            "jdbc.execute(sb.toString()); // SINK",
            fields=JDBC,
        ),
        SQL,
    ),
    "builder_alias": (
        _method(
            "StringBuilder a = new StringBuilder(); StringBuilder b = a; b.append(name());\n"
            "jdbc.execute(a.toString()); // SINK",
            fields=JDBC,
        ),
        SQL,
    ),
    "array_alias": (
        _method(
            'String[] a = new String[] {"x"}; String[] b = a; b[0] = name();\njdbc.execute(a[0]); // SINK',
            fields=JDBC,
        ),
        SQL,
    ),
    "call_fills_list": (
        _method(
            "List<String> parts = new ArrayList<>(); helper.fill(parts);\n"
            'jdbc.execute(String.join(",", parts)); // SINK',
            fields=JDBC,
        ),
        SQL,
    ),
    "call_fills_array": (
        _method(
            "byte[] buf = new byte[64]; in.read(buf);\njdbc.execute(new String(buf)); // SINK", fields=JDBC
        ),
        SQL,
    ),
    "list_add_all": (
        _method(
            'List<String> parts = new ArrayList<>(); parts.add("a"); parts.addAll(names());\n'
            "jdbc.execute(parts.get(1)); // SINK",
            fields=JDBC,
        ),
        SQL,
    ),
    "lambda_appends": (
        _method(
            "StringBuilder sb = new StringBuilder(); names().forEach(x -> sb.append(x));\n"
            "jdbc.execute(sb.toString()); // SINK",
            fields=JDBC,
        ),
        SQL,
    ),
    "anonymous_class_writes": (
        _method(
            'final String[] box = {"x"}; run(new Runnable() { public void run() { box[0] = name(); } });\n'
            "jdbc.execute(box[0]); // SINK",
            fields=JDBC,
        ),
        SQL,
    ),
    "field_builder": (
        _method(
            "this.sb = new StringBuilder(); this.sb.append(name());\njdbc.execute(this.sb.toString()); // SINK",
            fields=JDBC + " private StringBuilder sb;",
        ),
        SQL,
    ),
    "no_argument_sink_on_field": (
        _method("this.builder.start(); // SINK", fields="private Object builder;"),
        CMD,
    ),
    "static_collections_add_all": (
        _method(
            'List<String> parts = new ArrayList<>(); parts.add("a"); Collections.addAll(parts, name());\n'
            "jdbc.execute(parts.get(1)); // SINK",
            fields=JDBC,
        ),
        SQL,
    ),
    "library_method_called_add": (
        _method('String[] box = {"a"}; helper.add(box);\njdbc.execute(box[0]); // SINK', fields=JDBC),
        SQL,
    ),
    "library_constructor_fills": (
        _method('String[] box = {"a"}; new Filler(box);\njdbc.execute(box[0]); // SINK', fields=JDBC),
        SQL,
    ),
    "field_array_write": (
        _method(
            'this.a = new String[] {"x"}; this.a[0] = name();\njdbc.execute(this.a[0]); // SINK',
            fields=JDBC + " private String[] a;",
        ),
        SQL,
    ),
    "inner_array_alias": (
        _method(
            'String[][] grid = {{"x"}}; String[] row = grid[0]; row[0] = name();\n'
            "jdbc.execute(grid[0][0]); // SINK",
            fields=JDBC,
        ),
        SQL,
    ),
    "loop_variable_write": (
        _method(
            'String[][] g = {{"x"}};\nfor (String[] row : g) { row[0] = name(); }\njdbc.execute(g[0][0]); // SINK',
            fields=JDBC,
        ),
        SQL,
    ),
    "item_of_a_merged_list": (
        _method(
            'List<String> a = new ArrayList<>(); a.add("x"); if (flag) a = names();\n'
            "jdbc.execute(a.get(0)); // SINK",
            fields=JDBC,
        ),
        SQL,
    ),
    "live_command_list": (
        _method(
            'ProcessBuilder pb = new ProcessBuilder("ls"); List<String> cmd = pb.command(); cmd.add(name());\n'
            "pb.start(); // SINK"
        ),
        CMD,
    ),
}


@pytest.mark.parametrize(("src", "family"), UNRESOLVED.values(), ids=UNRESOLVED.keys())
def test_should_keep_finding_when_value_cannot_be_followed(src: str, family: str) -> None:
    assert _verdict(src, family) == "unknown"


PROVABLY_SAFE = {
    "writer_after_a_header": _method(
        'response.setHeader("X-XSS-Protection", "0");\nresponse.getWriter().println("done"); // SINK',
        params="HttpServletResponse response",
    ),
    "writer_reached_through_response": _method(
        'response.getWriter().println(request.getParameter("p"));\n'
        'response.getWriter().println("done"); // SINK',
        params="HttpServletRequest request, HttpServletResponse response",
    ),
    "exec_with_local_array": _method(
        'String[] args = {"ls", "-l"}; Runtime r = Runtime.getRuntime();\nr.exec(args); // SINK'
    ),
    "exec_on_factory_chain": _method('String[] args = {"ls"};\nRuntime.getRuntime().exec(args); // SINK'),
    "literal": _method('jdbc.execute("select 1"); // SINK', fields=JDBC),
    "own_static_final": _method(
        "jdbc.execute(QUERY); // SINK",
        fields=JDBC + ' private static final String QUERY = "select " + System.getProperty("t");',
    ),
    "jdk_string_calls": _method(
        'String a = String.valueOf(7).trim().toUpperCase(); jdbc.execute("x" + a + java.io.File.separator); // SINK',
        fields=JDBC,
    ),
    "builder": _method(
        'StringBuilder sb = new StringBuilder("a"); sb.append("b").append("c");\njdbc.execute(sb.toString()); // SINK',
        fields=JDBC,
    ),
}


@pytest.mark.parametrize("src", PROVABLY_SAFE.values(), ids=PROVABLY_SAFE.keys())
def test_should_refute_values_proven_constant(src: str) -> None:
    family = CMD if "exec(args)" in src else XSS if "getWriter" in src else SQL
    assert _verdict(src, family) == "refuted"
