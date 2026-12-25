"""A second way to reach an object (array, container, field, ternary) means writes we cannot see."""

from __future__ import annotations

import pytest

from engines.triage.dataflow import verify_java

SQL, CMD, XSS = "injection.sql", "injection.command", "xss"
REQ = 'request.getParameter("c")'


def _verdict(src: str, family: str) -> str:
    line = next(i for i, text in enumerate(src.splitlines(), 1) if "// SINK" in text)
    return verify_java(src.encode(), line, family).status


def _query(body: str, *, extends: str = "") -> str:
    return (
        f"import java.util.*;\nclass A {extends} {{\n  void run(Statement st) throws Exception {{\n"
        f"{body}\n  }}\n}}\n"
    )


BUILDER = 'StringBuilder b = new StringBuilder("id");\n'
SELECT = '\nst.executeQuery("select " + b); // SINK'
STORED_BUILDER = {
    "array_initialiser": "Object[] a = {b}; Lib.fill(a);",
    "array_creation": "Object[] a = new Object[] {b}; Lib.fill(a);",
    "array_element": "Object[] a = new Object[1]; a[0] = b; Lib.fill(a);",
    "list_add": "List<Object> l = new ArrayList<>(); l.add(b); Lib.fill(l);",
    "list_add_at": "List<Object> l = new ArrayList<>(); l.add(0, b); Lib.fill(l);",
    "map_put": 'Map<String, Object> m = new HashMap<>(); m.put("k", b); Lib.fill(m);',
    "as_list": "List<Object> l = Arrays.asList(b); Lib.fill(l);",
    "copy_constructor": "List<Object> s = List.of(b); List<Object> l = new ArrayList<>(s); Lib.fill(l);",
    "ternary": "StringBuilder c = st != null ? b : null; Lib.fill(c);",
    "ternary_assigned": "StringBuilder c; c = st != null ? null : b; Lib.fill(c);",
    "field_store": "Box x = new Box(); x.sb = b; Lib.fill(x);",
    "this_field_store": "this.sb = b; Lib.fill(this);",
    "loop_over_holder": "StringBuilder[] all = {b}; for (StringBuilder s : all) Lib.fill(s);",
}


@pytest.mark.parametrize("body", STORED_BUILDER.values(), ids=STORED_BUILDER.keys())
def test_should_keep_a_query_built_from_a_stored_builder(body: str) -> None:
    assert _verdict(_query(BUILDER + body + SELECT), SQL) == "unknown"


def test_should_keep_an_array_held_by_another_array() -> None:
    body = 'String[] a = {"id"}; Object[] h = {a}; Lib.fill(h);\nst.executeQuery("select " + a[0]); // SINK'
    assert _verdict(_query(body), SQL) == "unknown"


def _servlet(body: str) -> str:
    return (
        "import java.util.*;\npublic class A extends HttpServlet {\n"
        " public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        '  List<String> parts = new ArrayList<>(); parts.add("ls");\n'
        f'{body}\n  Runtime.getRuntime().exec(String.join(" ", parts)); // SINK\n }}\n}}\n'
    )


ALIASED_COMMAND = {
    "array_initialiser": f"List[] o = {{parts}}; o[0].add({REQ});",
    "field_store": f"Box x = new Box(); x.items = parts; x.items.add({REQ});",
    "ternary": f"List<String> p = request != null ? parts : null; p.add({REQ});",
    "loop_over_list": f"List<List<String>> o = new ArrayList<>(); o.add(parts); "
    f"for (List<String> p : o) {{ p.add({REQ}); }}",
    "list_get": f"List<List<String>> o = new ArrayList<>(); o.add(parts); o.get(0).add({REQ});",
    "cast_in_array": f"Object[] o = {{(Object) parts}}; ((List<String>) o[0]).add({REQ});",
}


@pytest.mark.parametrize("body", ALIASED_COMMAND.values(), ids=ALIASED_COMMAND.keys())
def test_should_not_refute_a_command_written_through_a_container(body: str) -> None:
    assert _verdict(_servlet(body), CMD) != "refuted"


THIS_AS_TEXT = {
    "concatenation": '"select " + this',
    "value_of": "String.valueOf(this)",
    "format": 'String.format("select %s", this)',
    "join": 'String.join(" ", "select", "" + this)',
    "join_direct": 'String.join(" ", this)',
    "parenthesised": '("" + this).trim()',
    "builder": 'new StringBuilder("select ").append(this).toString()',
    "project_object_value_of": "String.valueOf(new Child())",
}


@pytest.mark.parametrize("query", THIS_AS_TEXT.values(), ids=THIS_AS_TEXT.keys())
def test_text_of_an_object_is_whatever_its_to_string_says(query: str) -> None:
    src = (
        _query(f"st.executeQuery({query}); // SINK", extends="extends Base") + "class Child extends Base {}\n"
    )
    assert _verdict(src, SQL) == "unknown"


def test_text_of_this_appended_in_place_is_not_clean() -> None:
    body = 'String s = "select "; s += this;\nst.executeQuery(s); // SINK'
    assert _verdict(_query(body, extends="extends Base"), SQL) == "unknown"


def test_this_printed_to_the_response_is_not_clean() -> None:
    src = (
        "public class A extends Base {\n"
        " public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        "  response.getWriter().println(this); // SINK\n }\n}\n"
    )
    assert _verdict(src, XSS) == "unknown"


SAFE = {
    "strings_in_an_array": 'String q = "id"; String[] a = {q}; Lib.fill(a);\nst.executeQuery("select " + q); // SINK',
    "strings_in_a_list": 'String q = "id"; List<String> l = new ArrayList<>(); l.add(q); Lib.fill(l);\n'
    'st.executeQuery("select " + q); // SINK',
    "string_ternary": 'String q = "id"; String r = st != null ? q : "x";\nst.executeQuery(r); // SINK',
    "builder_appended_to_another": 'StringBuilder b = new StringBuilder("id"); StringBuilder c = new StringBuilder();\n'
    'c.append(b); Lib.fill(c);\nst.executeQuery("select " + b); // SINK',
    "list_nothing_stores": 'List<String> l = new ArrayList<>(); l.add("id");\nst.executeQuery("select " + l.get(0)); // SINK',
}


@pytest.mark.parametrize("body", SAFE.values(), ids=SAFE.keys())
def test_values_nothing_else_can_change_are_still_refuted(body: str) -> None:
    assert _verdict(_query(body), SQL) == "refuted"


STORED_BY_A_MAP_OR_CLASS_BODY = {
    "map_merge": 'Map<String, Object> m = new HashMap<>(); m.merge("k", b, null); Lib.fill(m);',
    "compute_if_absent": 'Map<String, Object> m = new HashMap<>(); m.computeIfAbsent("k", k -> b); Lib.fill(m);',
    "compute_block": 'Map<String, Object> m = new HashMap<>(); m.compute("k", (k, v) -> { Object o = b; return o; }); '
    "Lib.fill(m);",
    "compute_if_present": 'Map<String, Object> m = new HashMap<>(); m.computeIfPresent("k", (k, v) -> b); Lib.fill(m);',
    "map_replace": 'Map<String, Object> m = new HashMap<>(); m.replace("k", b); Lib.fill(m);',
    "anonymous_field": "Object o = new Object() { Object f = b; }; Lib.fill(o);",
    "anonymous_field_wrapped": "Object o = new Object() { Object[] f = {b}; }; Lib.fill(o);",
    "anonymous_getter": "Supplier<Object> o = new Supplier<>() { public Object get() { return b; } }; Lib.fill(o);",
    "supplier_lambda": "Supplier<Object> s = () -> b; Lib.fill(s);",
}


@pytest.mark.parametrize(
    "body", STORED_BY_A_MAP_OR_CLASS_BODY.values(), ids=STORED_BY_A_MAP_OR_CLASS_BODY.keys()
)
def test_should_keep_a_query_when_a_map_or_class_body_holds_the_builder(body: str) -> None:
    assert _verdict(_query(BUILDER + body + SELECT), SQL) == "unknown"


HELD_COMMAND = {
    "map_merge": f'm.merge("k", parts, (a, c) -> a); m.get("k").add({REQ});',
    "compute_if_absent": f'm.computeIfAbsent("k", k -> parts).add({REQ});',
    "map_replace": f'm.put("k", null); m.replace("k", parts); m.get("k").add({REQ});',
    "anonymous_field": f"Object o = new Object() {{ List<String> f = parts; {{ f.add({REQ}); }} }};",
    "supplier_lambda": f"Supplier<List<String>> s = () -> parts; s.get().add({REQ});",
}


@pytest.mark.parametrize("body", HELD_COMMAND.values(), ids=HELD_COMMAND.keys())
def test_should_not_refute_a_command_written_through_a_map_or_class_body(body: str) -> None:
    src = _servlet(f"Map<String, List<String>> m = new HashMap<>(); {body}")
    assert _verdict(src, CMD) != "refuted"


ARRAY_VIEWED_AS_OBJECT = {
    "declared": f"Object o = parts; ((String[]) o)[0] = {REQ};",
    "assigned": f"Object o; o = parts; ((String[]) o)[0] = {REQ};",
    "cast_first": f"Object o = (Object) parts; String[] q = (String[]) o; q[0] = {REQ};",
}


@pytest.mark.parametrize("body", ARRAY_VIEWED_AS_OBJECT.values(), ids=ARRAY_VIEWED_AS_OBJECT.keys())
def test_should_not_refute_an_array_written_through_a_wider_type(body: str) -> None:
    src = (
        "public class A extends HttpServlet {\n"
        " public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        f'  String[] parts = {{"ls"}};\n{body}\n  Runtime.getRuntime().exec(parts); // SINK\n }}\n}}\n'
    )
    assert _verdict(src, CMD) != "refuted"


THIS_THROUGH_A_JOIN_OR_ARRAY = {
    "ternary": '"select " + (st != null ? this : "a")',
    "array_in_format": 'String.format("select %s", new Object[] {this})',
}


@pytest.mark.parametrize(
    "query", THIS_THROUGH_A_JOIN_OR_ARRAY.values(), ids=THIS_THROUGH_A_JOIN_OR_ARRAY.keys()
)
def test_this_stays_doubtful_through_a_ternary_or_array(query: str) -> None:
    src = _query(f"st.executeQuery({query}); // SINK", extends="extends Base")
    assert _verdict(src, SQL) == "unknown"


@pytest.mark.parametrize(
    "body",
    [
        "Object o = st != null ? this : null;",
        "Object[] a = {this}; Object o = a[0];",
        'Object o = "a"; if (st != null) { o = this; }',
    ],
    ids=["ternary_local", "array_element", "if_branch"],
)
def test_a_local_that_may_be_this_is_not_clean(body: str) -> None:
    src = _query(f'{body}\nst.executeQuery("select " + o); // SINK', extends="extends Base")
    assert _verdict(src, SQL) == "unknown"


def _static_query(initialiser: str) -> str:
    return (
        "class A {\n"
        f'  static final String BASE = "t";\n  static final String ORDER = {initialiser};\n'
        '  void run(Statement st) throws Exception {\n    st.executeQuery("select " + ORDER); // SINK\n  }\n}\n'
    )


@pytest.mark.parametrize("initialiser", ["Lib.load()", "new Loader().load()", '"a" + Lib.load()', "LOADED"])
def test_a_constant_loaded_by_code_we_do_not_know_is_not_clean(initialiser: str) -> None:
    src = _static_query(initialiser).replace(
        "class A {\n", "class A {\n  static final String LOADED = Lib.load();\n"
    )
    assert _verdict(src, SQL) == "unknown"


@pytest.mark.parametrize(
    "initialiser",
    ['"a" + BASE', 'System.getProperty("t")', 'System.getenv("T")', "String.valueOf(7)", '"a".trim()'],
)
def test_a_constant_made_of_literals_and_configuration_is_still_clean(initialiser: str) -> None:
    assert _verdict(_static_query(initialiser), SQL) == "refuted"
