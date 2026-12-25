"""A Java method is not harmless for its name, and a receiver is not irrelevant for its method's name."""

from __future__ import annotations

import pytest

from engines.triage.dataflow import verify_java

SQL, CMD, PATH = "injection.sql", "injection.command", "path_traversal"
RUN = "Runtime.getRuntime().exec"
# Names the JDK uses too: an inherited or project method of that name can return anything.
JDK_NAMES = ["get", "format", "join", "toString", "valueOf", "split", "trim", "replace", "concat"]


def _verdict(src: str, family: str) -> str:
    line = next(i for i, text in enumerate(src.splitlines(), 1) if "// SINK" in text)
    return verify_java(src.encode(), line, family).status


def _method(body: str, *, fields: str = "", extends: str = "", after: str = "", params: str = "") -> str:
    return (
        f"class A {extends} {{\n{fields}\n  void m({params}) throws Exception {{\n{body}\n  }}\n}}\n{after}\n"
    )


@pytest.mark.parametrize("name", JDK_NAMES)
@pytest.mark.parametrize("receiver", ["this.", "super."])
def test_should_keep_an_inherited_method_with_a_jdk_name(receiver: str, name: str) -> None:
    src = _method(f'{RUN}("ping " + {receiver}{name}("q")); // SINK', extends="extends B")
    assert _verdict(src, CMD) == "unknown"


@pytest.mark.parametrize("name", JDK_NAMES)
def test_should_keep_an_inherited_method_of_a_project_object(name: str) -> None:
    src = _method(f'{RUN}("ping " + new Child().{name}()); // SINK', after="class Child extends B {}")
    assert _verdict(src, CMD) == "unknown"


@pytest.mark.parametrize("name", JDK_NAMES)
def test_should_keep_a_static_call_on_a_project_class(name: str) -> None:
    src = _method(f'{RUN}("ping " + Child.{name}()); // SINK', after="class Child extends B {}")
    assert _verdict(src, CMD) == "unknown"


SHAPES = {
    "interface_default": (
        _method(f'{RUN}("ping " + get()); // SINK', extends="implements I", after="interface I {}"),
        CMD,
    ),
    "library_base": (
        _method(f'{RUN}("ping " + this.get()); // SINK', extends="extends com.acme.LibBase"),
        CMD,
    ),
    "file_delete": (
        _method('new java.io.File("/srv", this.get()).delete(); // SINK', extends="extends B"),
        PATH,
    ),
    "sql": (
        _method(
            'Statement st = DriverManager.getConnection("j").createStatement();\n'
            'st.executeQuery("x" + this.format("q")); // SINK',
            extends="extends B",
        ),
        SQL,
    ),
    "project_class_shadows_a_jdk_type": (
        _method(f'List l = new List(); {RUN}("ping " + l.get(0)); // SINK', after="class List extends B {}"),
        CMD,
    ),
    "imported_look_alike_type": (
        "import com.acme.File;\n" + _method(f'{RUN}("ping " + f.toString()); // SINK', params="File f"),
        CMD,
    ),
    "var_factory_executes_text": (_method('var call = repo.dynamicSql();\ncall.execute("x"); // SINK'), SQL),
    "unknown_typed_parameter_executes_text": (
        _method('db.executeUpdate("x"); // SINK', params="Repo db"),
        SQL,
    ),
}


@pytest.mark.parametrize(("src", "family"), SHAPES.values(), ids=SHAPES.keys())
def test_should_keep_finding_when_the_receiver_is_not_the_jdk(src: str, family: str) -> None:
    assert _verdict(src, family) == "unknown"


@pytest.mark.parametrize("handle", ["Statement", "PreparedStatement", "Connection", "JdbcTemplate"])
def test_a_constant_query_on_a_declared_database_handle_is_refuted(handle: str) -> None:
    method = {"Connection": "prepareStatement", "Statement": "executeQuery"}.get(handle, "execute")
    assert _verdict(_method(f'h.{method}("select 1"); // SINK', params=f"{handle} h"), SQL) == "refuted"


JDK_RECEIVERS = {
    "new_builder_chain": 'jdbc.execute(new StringBuilder("a").append("b").toString()); // SINK',
    "new_string": 'jdbc.execute(new String("a").trim()); // SINK',
    "concatenation": 'jdbc.execute(("a" + 1).trim()); // SINK',
    "cast": 'jdbc.execute(((String) "a").trim()); // SINK',
    "local": 'String a = "a";\njdbc.execute(a.trim().toUpperCase()); // SINK',
}


@pytest.mark.parametrize("body", JDK_RECEIVERS.values(), ids=JDK_RECEIVERS.keys())
def test_jdk_calls_on_jdk_values_are_still_followed(body: str) -> None:
    assert _verdict(_method(body, fields="private JdbcTemplate jdbc;"), SQL) == "refuted"


HANDED = {
    "cast": "Lib.fill((Object) b);",
    "parentheses": "Lib.fill((b));",
    "array_wrap": "Lib.fill(new Object[] {b});",
    "ternary": "Lib.fill(flag ? b : null);",
    "nested_call": "Lib.fill(Arrays.asList(b));",
    "nested_creation": "Lib.fill(new Holder(b));",
    "project_constructor": "new Filler(b);",
}
FILLER = 'class Filler { Filler(StringBuilder s) { s.append(System.getenv("X")); } }'


@pytest.mark.parametrize("call", HANDED.values(), ids=HANDED.keys())
def test_should_keep_a_builder_a_call_may_have_filled(call: str) -> None:
    body = f'StringBuilder b = new StringBuilder("h"); {call}\n{RUN}("ping " + b); // SINK'
    assert _verdict(_method(body, after=FILLER), CMD) == "unknown"


def test_a_string_handed_to_a_call_cannot_change() -> None:
    body = f'String a = "h"; Lib.log((Object) a); new Filler(a);\n{RUN}("ping " + a); // SINK'
    assert _verdict(_method(body, after="class Filler { Filler(String s) {} }"), CMD) == "refuted"


BOUND = ["@lombok.Data", "@Data", "@Setter", '@ConfigurationProperties("a")', "@AllArgsConstructor"]


@pytest.mark.parametrize("annotation", BOUND)
def test_a_private_field_a_framework_can_set_is_not_a_constant(annotation: str) -> None:
    src = f"{annotation}\n" + _method(f'{RUN}("ping " + host); // SINK', fields='private String host = "h";')
    assert _verdict(src, CMD) == "unknown"


@pytest.mark.parametrize("annotation", ["", '@WebServlet("/x")', '@SuppressWarnings("all")'])
def test_a_private_field_nothing_binds_is_still_a_constant(annotation: str) -> None:
    src = f"{annotation}\n" + _method(f'{RUN}("ping " + host); // SINK', fields='private String host = "h";')
    assert _verdict(src, CMD) == "refuted"


UTIL = 'class Util { static final String DIR = "/srv"; static final Repo REPO = null; static String cur; }'


def test_a_call_on_a_constant_string_of_another_project_class_is_the_jdks() -> None:
    body = f"String d = Util.DIR.replace('a', 'b');\n{RUN}(\"ls \" + d); // SINK"
    assert _verdict(_method(body, after=UTIL), CMD) == "refuted"


@pytest.mark.parametrize("read", ["Util.REPO.get()", "Util.cur.trim()", "Util.OTHER.trim()"])
def test_a_call_on_any_other_member_of_a_project_class_is_not(read: str) -> None:
    body = f'String d = {read};\n{RUN}("ls " + d); // SINK'
    assert _verdict(_method(body, after=UTIL), CMD) == "unknown"
