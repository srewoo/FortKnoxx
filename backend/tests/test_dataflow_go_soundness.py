"""Adversarial Go snippets: every one is exploitable, so none may be ``refuted``."""

from __future__ import annotations

import pytest

from tests.test_dataflow_go import CMD, PATH, SQL, XSS, build, run

Q = 'r.FormValue("q")'
HELPERS = """
type box struct{ q string }

func (b *box) fill(v string) { b.q = v }

type name string

func (n name) String() string { return os.Args[1] }
"""

# name -> (handler body, family)
ATTACKS: dict[str, tuple[str, str]] = {
    "shadow_inner_clean": (f'q := {Q}\nif true {{\n    q := "a"\n    _ = q\n}}\ndb.Query(q) // SINK', SQL),
    "shadow_if_initializer": (f'q := {Q}\nif q := "a"; q != "" {{\n    _ = q\n}}\ndb.Query(q) // SINK', SQL),
    "shadow_inner_tainted_use": (
        f'q := "a"\nif r.Method == "GET" {{\n    q := {Q}\n    db.Query(q) // SINK\n}}',
        SQL,
    ),
    "assign_in_if": (f'q := "a"\nif r.Method == "GET" {{\n    q = {Q}\n}}\ndb.Query(q) // SINK', SQL),
    "assign_in_for": (f'q := "a"\nfor i := 0; i < 2; i++ {{\n    q = {Q}\n}}\ndb.Query(q) // SINK', SQL),
    "assign_in_switch_break": (
        f'q := "a"\nswitch {{\ncase r.Method == "GET":\n    q = {Q}\n    break\ndefault:\n}}\ndb.Query(q) // SINK',
        SQL,
    ),
    "switch_fallthrough": (
        f'q := "a"\nswitch r.Method {{\ncase "GET":\n    q = {Q}\n    fallthrough\ncase "PUT":\n    db.Query(q) // SINK\n}}',
        SQL,
    ),
    "type_switch_alias": (
        f'x := "a"\nvar v interface{{}} = {Q}\nswitch x := v.(type) {{\ncase string:\n    db.Query(x) // SINK\n}}\n_ = x',
        SQL,
    ),
    "loop_carried": (
        f'a, b := "a", "b"\nfor i := 0; i < 3; i++ {{\n    db.Query(a) // SINK\n    a = b\n    b = {Q}\n}}',
        SQL,
    ),
    "loop_break_value": (
        f'q := "a"\nfor {{\n    if r.Method != "" {{\n        q = {Q}\n        break\n    }}\n    q = "b"\n}}\ndb.Query(q) // SINK',
        SQL,
    ),
    "continue_value": (
        f'q := "a"\nfor i := 0; i < 3; i++ {{\n    if i == 0 {{\n        q = {Q}\n        continue\n    }}\n}}\ndb.Query(q) // SINK',
        SQL,
    ),
    "swap": (f'a, b := {Q}, "a"\na, b = b, a\ndb.Query(b) // SINK', SQL),
    "multi_define": (f'a, b := "a", {Q}\n_ = a\ndb.Query(b) // SINK', SQL),
    "redeclare_mix": (f'a := "a"\na, b := {Q}, "b"\n_ = b\ndb.Query(a) // SINK', SQL),
    "closure_write": (f'q := "a"\nset := func() {{ q = {Q} }}\nset()\ndb.Query(q) // SINK', SQL),
    "closure_read_later": (
        f'q := "a"\nrunIt := func() {{\n    db.Query(q) // SINK\n}}\nq = {Q}\nrunIt()',
        SQL,
    ),
    "closure_param": (f"runIt := func(q string) {{\n    db.Query(q) // SINK\n}}\nrunIt({Q})", SQL),
    "defer_reads_later": (f'q := "a"\ndefer func() {{\n    db.Query(q) // SINK\n}}()\nq = {Q}', SQL),
    "struct_field": (f"b := box{{}}\nb.q = {Q}\ndb.Query(b.q) // SINK", SQL),
    "struct_literal": (f"b := box{{q: {Q}}}\ndb.Query(b.q) // SINK", SQL),
    "pointer_method": (f'b := &box{{q: "a"}}\nb.fill({Q})\ndb.Query(b.q) // SINK', SQL),
    "method_value_store": (f'b := box{{q: "a"}}\nf := b.fill\nf({Q})\ndb.Query(b.q) // SINK', SQL),
    "map_written_later": (f'm := map[string]string{{"k": "a"}}\nm["k"] = {Q}\ndb.Query(m["k"]) // SINK', SQL),
    "map_alias": (f'm := map[string]string{{"k": "a"}}\nn := m\nn["k"] = {Q}\ndb.Query(m["k"]) // SINK', SQL),
    "map_tainted_key_range": (
        f"m := map[string]int{{}}\nm[{Q}] = 1\nfor k := range m {{\n    db.Query(k) // SINK\n}}",
        SQL,
    ),
    "slice_alias": (f's := []string{{"a", "b"}}\nt := s[1:]\nt[0] = {Q}\ndb.Query(s[1]) // SINK', SQL),
    "slice_alias_loop": (
        f's := []string{{"a"}}\nt := s\nfor i := 0; i < 2; i++ {{\n    db.Query(s[0]) // SINK\n    t[0] = {Q}\n}}',
        SQL,
    ),
    "append_alias": (
        f's := make([]string, 1, 4)\nt := append(s, "a")\ns[0] = {Q}\ndb.Query(t[0]) // SINK',
        SQL,
    ),
    "append_variadic": (
        f'parts := []string{{"SELECT "}}\nparts = append(parts, {Q})\ndb.Query(strings.Join(parts, "")) // SINK',
        SQL,
    ),
    "copy_builtin": (f"d := make([]byte, 100)\ncopy(d, {Q})\ndb.Query(string(d)) // SINK", SQL),
    "nested_container": (
        f'inner := []string{{"a"}}\nouter := [][]string{{inner}}\ninner[0] = {Q}\ndb.Query(outer[0][0]) // SINK',
        SQL,
    ),
    "struct_holds_slice": (
        f's := []string{{"a"}}\nh := struct{{ v []string }}{{v: s}}\ns[0] = {Q}\ndb.Query(h.v[0]) // SINK',
        SQL,
    ),
    "pointer_alias": (f'q := "a"\np := &q\n*p = {Q}\ndb.Query(q) // SINK', SQL),
    "builder_pointer": (
        f"var sb strings.Builder\np := &sb\np.WriteString({Q})\ndb.Query(sb.String()) // SINK",
        SQL,
    ),
    "builder_fprintf": (
        f'var sb strings.Builder\nfmt.Fprintf(&sb, "x%s", {Q})\ndb.Query(sb.String()) // SINK',
        SQL,
    ),
    "builder_method_value": (
        f"var sb strings.Builder\nadd := sb.WriteString\nadd({Q})\ndb.Query(sb.String()) // SINK",
        SQL,
    ),
    "named_return": (
        f"get := func() (out string) {{\n    out = {Q}\n    return\n}}\ndb.Query(get()) // SINK",
        SQL,
    ),
    "variadic_literal": (f"runIt := func(xs ...string) {{\n    db.Query(xs[0]) // SINK\n}}\nrunIt({Q})", SQL),
    "select_receive": (
        f'ch := make(chan string, 1)\nch <- {Q}\nq := "a"\nselect {{\ncase q = <-ch:\n}}\ndb.Query(q) // SINK',
        SQL,
    ),
    "select_shadow": (
        f'ch := make(chan string, 1)\nq := "a"\nch <- {Q}\nselect {{\ncase q := <-ch:\n    db.Query(q) // SINK\n}}\n_ = q',
        SQL,
    ),
    "augmented": (f'q := "a"\nq += {Q}\ndb.Query(q) // SINK', SQL),
    "range_assign": ('q := "a"\nfor _, q = range r.Form["x"] {\n}\ndb.Query(q) // SINK', SQL),
    "local_name_shadows_package": (f"filepath := fake{{}}\nos.Open(filepath.Base({Q})) // SINK", PATH),
    "local_shadows_strconv": (f"strconv := fake{{}}\nn, _ := strconv.Atoi({Q})\ndb.Query(n) // SINK", SQL),
    "stringer_type": ("var n name\ndb.Query(fmt.Sprint(n)) // SINK", SQL),
    "two_sinks_one_line": (f'db.Query("a"); db.Query({Q}) // SINK', SQL),
    "multiline_sink": (f'db.Query( // SINK\n    "SELECT " +\n        {Q})', SQL),
    "atoi_error_text": (f"_, err := strconv.Atoi({Q})\nw.Write([]byte(err.Error())) // SINK", XSS),
    "unquote_after_escape": (
        f's := strings.ReplaceAll(html.EscapeString({Q}), "&lt;", "<")\nw.Write([]byte(s)) // SINK',
        XSS,
    ),
    "base_then_concat": (f'os.Open(filepath.Base({Q}) + "/x") // SINK', PATH),
    "base_via_variable_join": (
        f'p := filepath.Base({Q})\np = filepath.Join(p, "etc")\nos.Open(p) // SINK',
        PATH,
    ),
    "base_in_slice": (
        f'parts := []string{{filepath.Base({Q}), "x"}}\nos.Open(strings.Join(parts, "/")) // SINK',
        PATH,
    ),
    "shell_from_slice": (
        f'argv := []string{{"sh", "-c", {Q}}}\nexec.Command(argv[0], argv[1:]...) // SINK',
        CMD,
    ),
    "shell_path": (f'exec.Command("/bin/bash", "-c", {Q}) // SINK', CMD),
    "env_injection": (
        f'cmd := exec.Command("sh", "-c", "echo $X") // SINK\ncmd.Env = []string{{"X=" + {Q}}}',
        CMD,
    ),
    "escape_to_helper": ('b := []byte("a")\nfill(r, b)\nw.Write(b) // SINK', XSS),
    "decode_into": (
        "var v struct{ Q string }\njson.NewDecoder(r.Body).Decode(&v)\ndb.Query(v.Q) // SINK",
        SQL,
    ),
    "labelled_break": (
        f'q := "a"\nouter:\nfor {{\n    for {{\n        q = {Q}\n        break outer\n    }}\n}}\ndb.Query(q) // SINK',
        SQL,
    ),
    "goroutine_slice": ('s := []string{"a"}\ngo fill(s, r)\ndb.Query(s[0]) // SINK', SQL),
    "global_write": (f"tableName = {Q}\ndb.Query(tableName) // SINK", SQL),
    "const_shadowed": (f"base := {Q}\ndb.Query(base) // SINK", SQL),
    "if_else_chain": (
        f'q := "a"\nif r.Method == "a" {{\n}} else if r.Method == "b" {{\n    q = {Q}\n}} else {{\n    q = "c"\n}}\ndb.Query(q) // SINK',
        SQL,
    ),
    "false_var_flipped": (
        f"on := false\nrunIt := func() {{ on = true }}\nrunIt()\nif on {{\n    db.Query({Q}) // SINK\n}}",
        SQL,
    ),
    "false_var_flipped_in_loop": (
        f"on := false\nfor i := 0; i < 2; i++ {{\n    if on {{\n        db.Query({Q}) // SINK\n    }}\n    on = true\n}}",
        SQL,
    ),
    "pointer_flips_flag": (f"on := false\nenable(&on)\nif on {{\n    db.Query({Q}) // SINK\n}}", SQL),
    "package_var_in_map_value": ('m := map[string]string{"k": tableName}\ndb.Query(m["k"]) // SINK', SQL),
    "package_var_as_map_key": (
        "m := map[string]int{tableName: 1}\nfor k := range m {\n    db.Query(k) // SINK\n}",
        SQL,
    ),
    "tainted_var_as_map_key": (
        f"k := {Q}\nm := map[string]int{{k: 1}}\nfor x := range m {{\n    db.Query(x) // SINK\n}}",
        SQL,
    ),
    "package_var_in_struct": ("b := box{q: tableName}\ndb.Query(b.q) // SINK", SQL),
    "redirect_escaped_host": (
        f'http.Redirect(w, r, "https://"+url.QueryEscape({Q}), 302) // SINK',
        "open_redirect",
    ),
    "redirect_scheme_relative": (
        f'http.Redirect(w, r, "//"+url.QueryEscape({Q}), 302) // SINK',
        "open_redirect",
    ),
    "redirect_sprintf_host": (
        f'u := fmt.Sprintf("https://%s/x", url.QueryEscape({Q}))\nhttp.Redirect(w, r, u, 302) // SINK',
        "open_redirect",
    ),
    "ssrf_partial_host": (f'http.Get("http://api" + url.QueryEscape({Q}) + "/x") // SINK', "ssrf"),
    "spread_sql": (f"a := []interface{{}}{{1}}\ndb.Query({Q}, a...) // SINK", SQL),
    "runner_run_on_line": (f'exec.Command("ls").Run(); runner.Run({Q}) // SINK', CMD),
    "labelled_value_receiver": (f'b := box{{q: "a"}}\nb.fill({Q})\ndb.Query(b.q) // SINK', SQL),
    "index_of_call_result": (f's := []string{{"a"}}\nfirst(s)[0] = {Q}\ndb.Query(s[0]) // SINK', SQL),
    "switch_no_default": (
        f'q := {Q}\nswitch r.Method {{\ncase "GET":\n    q = "a"\n}}\ndb.Query(q) // SINK',
        SQL,
    ),
    "if_without_else": (f'q := {Q}\nif r.Method == "GET" {{\n    q = "a"\n}}\ndb.Query(q) // SINK', SQL),
    "for_may_not_run": (
        f'q := {Q}\nfor i := 0; i < len(r.Method); i++ {{\n    q = "a"\n}}\ndb.Query(q) // SINK',
        SQL,
    ),
    "goroutine_flag": (
        f"on := false\ngo func() {{ on = true }}()\nif on {{\n    db.Query({Q}) // SINK\n}}",
        SQL,
    ),
    "const_math_true": (f"if 2*3 > 5 && !false {{\n    db.Query({Q}) // SINK\n}}", SQL),
    "switch_value_param": (
        f"var q string\nswitch v := {Q}; v {{\ndefault:\n    q = v\n}}\ndb.Query(q) // SINK",
        SQL,
    ),
    "closure_then_helper": (
        f's := []string{{"a"}}\nrunIt := func() {{\n    db.Query(s[0]) // SINK\n}}\nfill(s, {Q})\nrunIt()',
        SQL,
    ),
    "closure_then_alias_write": (
        f's := []string{{"a"}}\nt := s\nrunIt := func() {{\n    db.Query(s[0]) // SINK\n}}\nt[0] = {Q}\nrunIt()',
        SQL,
    ),
    "defer_then_mutate": (f'b := []byte("a")\ndefer w.Write(b) // SINK\ncopy(b, {Q})', XSS),
    "channel_alias": (
        'b := &box{q: "a"}\nch := make(chan *box, 1)\nch <- b\nfill(ch, r)\ndb.Query(b.q) // SINK',
        SQL,
    ),
    "global_holds_alias": ('b := &box{q: "a"}\nshared = b\nmutate(r)\ndb.Query(b.q) // SINK', SQL),
    "param_holds_alias": (
        'b := &box{q: "a"}\nvar h *holder = load()\nh.ref = b\nmutate(r)\ndb.Query(b.q) // SINK',
        SQL,
    ),
}


@pytest.mark.parametrize(("body", "family"), ATTACKS.values(), ids=ATTACKS.keys())
def test_should_never_refute_exploitable_code(body: str, family: str) -> None:
    assert run(build(body, extra=HELPERS), family) != "refuted"
