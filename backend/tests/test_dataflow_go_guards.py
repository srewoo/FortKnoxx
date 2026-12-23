"""Go guards that prove a value harmless, and look-alikes that don't."""

from __future__ import annotations

import pytest

from engines.triage.dataflow.go_verifier import verify_go

HEAD = """package main

import (
    "fmt"
    "strconv"
    "database/sql"
    "net/http"
    "os"
    "net/url"
    "os/exec"
    "path/filepath"
    "regexp"
    "strings"
)

const root = "/srv/files"

var word = regexp.MustCompile(`^[a-z0-9]+$`)
var loose = regexp.MustCompile(`[a-z0-9]+`)
var dashed = regexp.MustCompile(`^[a-z0-9-]+$`)
var dotted = regexp.MustCompile(`^[a-z0-9.]+$`)
var lax, strict = regexp.MustCompile(".*"), regexp.MustCompile("^[a-z]+$")
var pieces = regexp.MustCompile(".*|" + "^[a-z]+$")
var db *sql.DB

const empty = ""

func h(w http.ResponseWriter, r *http.Request) {
    q := r.FormValue("q")
"""
PATH, CMD = "path_traversal", "injection.command"
JOIN = "p := filepath.Join(root, q)\n"
PREFIX = "if !strings.HasPrefix(p, root+string(os.PathSeparator)) {\n return\n}\n"
READ = "os.ReadFile(p) // SINK"
RUN = 'exec.Command("sh", "-c", "ping "+q).Run() // SINK'


def _check(name, body="return"):
    return f"if !{name}.MatchString(q) {{\n {body}\n}}\n"


def _verdict(body, family):
    source = f"{HEAD}{body}\n}}\n"
    line = next(n for n, text in enumerate(source.splitlines(), 1) if "SINK" in text)
    return verify_go(source.encode(), line, family).status


SAFE = {
    "prefix": (JOIN + PREFIX + READ, PATH),
    "allowlist": (_check("word") + RUN, CMD),
    "prefix_with_error_answer": (
        JOIN + PREFIX.replace("return", 'http.Error(w, "bad", 400)\n return') + READ,
        PATH,
    ),
    "allowlist_with_error_answer": (_check("word", 'http.Error(w, "bad", 400)\n return') + RUN, CMD),
}
EXPLOITABLE = {
    "no_guard": (JOIN + READ, PATH),
    "prefix_without_separator": (JOIN + PREFIX.replace("+string(os.PathSeparator)", "") + READ, PATH),
    "prefix_only_logged": (JOIN + PREFIX.replace("return", 'println("bad")') + READ, PATH),
    "prefix_after_use": (JOIN + READ + "\n" + PREFIX, PATH),
    "prefix_on_unclean_path": ('p := root + "/" + q\n' + PREFIX + READ, PATH),
    "path_changed_after_check": (JOIN + PREFIX + "p = filepath.Join(p, q)\n" + READ, PATH),
    "prefix_not_negated": (JOIN + PREFIX.replace("!", "") + READ, PATH),
    "guard_in_other_branch": (JOIN + 'if r.Method == "GET" {\n' + PREFIX + "}\n" + READ, PATH),
    "pattern_without_anchors": (_check("loose") + RUN, CMD),
    "dash_allows_options": (_check("dashed") + RUN, CMD),
    "dots_leave_the_folder": (_check("dotted") + "os.ReadFile(root + q) // SINK", PATH),
    "check_only_logged": (_check("word", 'println("bad")') + RUN, CMD),
    "changed_after_check": (_check("word") + 'q += r.FormValue("x")\n' + RUN, CMD),
    "second_value_unchecked": (
        _check("word") + 'z := r.FormValue("z")\nexec.Command("sh", "-c", q+z).Run() // SINK',
        CMD,
    ),
    "variable_named_like_a_package": (
        _check("word") + 'url := r.FormValue("u")\nexec.Command("sh", "-c", "curl "+q+url).Run() // SINK',
        CMD,
    ),
    "root_shadowed": ('root := r.FormValue("root")\n' + JOIN + PREFIX + READ, PATH),
    "var_shadow": (_check("word") + 'if r.Method != "" {\nvar q = r.FormValue("z")\n' + RUN + "\n}", CMD),
    "type_switch_shadow": (
        _check("word") + 'var i any = r.FormValue("z")\nswitch q := i.(type) {\ncase string:\n' + RUN + "\n}",
        CMD,
    ),
    "assigned_after_check": (
        'var z string\nif !word.MatchString(z) {\n return\n}\nz = r.FormValue("z")\n'
        + RUN.replace("+q", "+z"),
        CMD,
    ),
    "joined_only_sometimes": (
        'var p = q\nif r.Method != "" {\n p = filepath.Join(root, q)\n}\n' + PREFIX + READ,
        PATH,
    ),
    "tail_after_join": ('p := filepath.Join(root, "a") + q\n' + PREFIX + READ, PATH),
    "empty_root": ((JOIN + PREFIX).replace("root", "empty") + READ, PATH),
    "root_is_not_a_literal": ((JOIN + PREFIX).replace("root", '""+q') + READ, PATH),
    "pattern_shadowed": ('word := regexp.MustCompile(".*")\n' + _check("word") + RUN, CMD),
    "two_patterns_in_one_var": (_check("lax") + RUN, CMD),
    "pattern_in_pieces": (_check("pieces") + RUN, CMD),
    "value_is_the_program": (_check("word") + "exec.Command(q).Run() // SINK", CMD),
    "value_is_the_program_in_a_shell": (_check("word") + RUN.replace("ping ", "sudo "), CMD),
    "value_is_the_whole_path": (_check("word") + "os.RemoveAll(q) // SINK", PATH),
    "second_call_in_the_header": (
        _check("word") + 'z := r.FormValue("z")\n'
        'if err := exec.Command("sh", "-c", "ping "+q).Run(); err != nil && exec.Command("sh", "-c", z).Run() == nil { // SINK\n}',
        CMD,
    ),
    "return_is_not_last": (_check("word", 'if r.Method == "GET" {\n return\n }\n println("x")') + RUN, CMD),
    "changed_through_a_pointer": (_check("word") + 'x := &q\n*x = r.FormValue("x")\n' + RUN, CMD),
}


@pytest.mark.parametrize(("body", "family"), SAFE.values(), ids=SAFE)
def test_a_real_guard_clears_the_finding(body, family):
    assert _verdict(body, family) == "refuted"


@pytest.mark.parametrize(("body", "family"), EXPLOITABLE.values(), ids=EXPLOITABLE)
def test_a_look_alike_never_does(body, family):
    assert _verdict(body, family) in ("confirmed", "unknown")


def test_a_value_that_needs_several_loop_rounds():
    body = (
        'a, b, c := "a", "b", "c"\nfor i := 0; i < 9; i++ {\n a = b\n b = c\n c = q\n}\ndb.Query(a) // SINK'
    )
    assert _verdict(body, "injection.sql") == "confirmed"


Q = 'db.Query("SELECT 1 WHERE id = " + '
LOOPS = {
    "continue_before_else": f"if i == 0 {{\n continue\n}} else {{\n {Q}ids[i]) // SINK\n}}",
    "continue_at_the_end": f"if i > 0 {{\n {Q}ids[i]) // SINK\n}}\ncontinue",
}


@pytest.mark.parametrize("body", LOOPS.values(), ids=LOOPS)
def test_continue_still_advances_the_loop(body):
    loop = f'ids := r.Form["id"]\nfor i := 0; i < len(ids); i++ {{\n{body}\n}}'
    assert _verdict(loop, "injection.sql") == "confirmed"


def test_an_update_clause_that_carries_data():
    body = f'for x := "a"; ; x = q {{\n if len(x) > 1 {{\n  {Q}x) // SINK\n }}\n continue\n}}'
    assert _verdict(body, "injection.sql") in ("confirmed", "unknown")


NOT_JUST_A_HARMLESS_QUERY = {
    "unknown_sink_beside_it": 'ok := true; db.Find(nil, "name="+q); _ = ok // SINK',
    "element_changed": 'parts := []string{"SELECT 1"} // SINK\nparts[0] = q\nuse(parts)',
    "tainted": 'query := "SELECT " + q // SINK\nuse(query)',
}


@pytest.mark.parametrize("body", NOT_JUST_A_HARMLESS_QUERY.values(), ids=NOT_JUST_A_HARMLESS_QUERY)
def test_a_flagged_line_with_more_on_it_is_kept(body):
    assert _verdict(body, "injection.sql") != "refuted"


def test_a_query_built_from_a_number_is_cleared():
    body = 'id, _ := strconv.Atoi(q)\nquery := fmt.Sprintf("SELECT 1 WHERE id = %d", id) // SINK\nuse(query)'
    assert _verdict(body, "injection.sql") == "refuted"
