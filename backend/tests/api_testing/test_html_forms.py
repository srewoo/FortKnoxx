"""Reading forms the way a browser would submit them."""

from __future__ import annotations

import pytest

from engines.api_testing.checks.form_common import harmless, writable
from engines.api_testing.form_pages import route_of
from engines.api_testing.html_forms import Field, parse_page


def _form(inner: str, attrs: str = 'method="post" action="/x/7"'):
    return parse_page("http://app.test/page", f"<form {attrs}>{inner}</form>")[0][0]


def test_should_collect_what_a_browser_sends():
    form = _form(
        '<input name="a" value="1 &amp; 2"><input type="checkbox" name="off"><input type=checkbox name=on checked>'
        '<textarea name="t">\nhi</textarea><select name="s"><option value="x"><option value="y" selected></select>'
        '<input name="gone" disabled><input type="submit" value="Save">'
    )
    assert form.payload() == [("a", "1 & 2"), ("on", "on"), ("t", "hi"), ("s", "y")]
    assert form.label == "Save"


def test_should_post_to_the_page_itself_when_there_is_no_action():
    assert _form('<input name="a">', 'method="POST"').action == "http://app.test/page"


def test_should_skip_get_forms_and_other_origins_and_survive_a_missing_end_tag():
    page = (
        '<form action="/search"><input name="q"></form><form method="post" action="https://other.test/x"></form>'
        '<form method="post" action="/a"><input name="one"><form method="post" action="/b"><input name="two">'
    )
    forms, _ = parse_page("http://app.test/", page)
    assert [(f.path, [x.name for x in f.fields]) for f in forms] == [("/a", ["one"]), ("/b", ["two"])]


def test_should_pair_two_users_copies_and_tell_their_records_apart():
    mine = _form('<input type="hidden" name="_csrf" value="m"><input type="checkbox" name="c" checked>')
    theirs = _form(
        '<input type="hidden" name="_csrf" value="t"><input type="checkbox" name="c">',
        'method="post" action="/x/8"',
    )
    assert mine.shape == theirs.shape
    assert (mine.record, theirs.record) == (("7",), ("8",))  # a token is not a record
    assert dict(theirs.payload(mine))["_csrf"] == "m"


@pytest.mark.parametrize(
    "inner", ["<button>Delete</button>", '<input type="hidden" name="_method" value="DELETE">']
)
def test_should_recognise_a_delete_form(inner):
    assert _form(inner).is_delete


@pytest.mark.parametrize(
    "inner",
    [
        '<input name="amount">',
        '<input type="password" name="new_password" value="x">',
        '<input type="file" name="f">',
        "<button>Send invite</button>",
        '<button name="do" value="a">A</button><button name="do" value="b">B</button>',
        '<input name="pwd"><button>Change password</button>',
    ],
)
def test_should_leave_forms_with_side_effects_alone(inner):
    assert not harmless(_form(inner))


@pytest.mark.parametrize("attrs", ["/wallet/withdraw", "/donate", "/posts/7/share", "/account/deactivate"])
def test_should_leave_forms_alone_whose_address_names_an_action(attrs):
    assert not harmless(_form('<input name="note" value="x">', f'method="post" action="{attrs}"'))


@pytest.mark.parametrize("label", ["Notify support", "Deactivate account", "Approve", "Publish"])
def test_should_leave_forms_alone_whose_button_names_an_action(label):
    assert not harmless(_form(f'<input name="note" value="x"><button>{label}</button>'))


def test_should_allow_an_account_form_with_a_blank_password_box():
    form = _form(
        '<input name="first_name" value="Al"><input type="email" name="email" value="al@x.test">'
        '<input type="password" name="password"><input type="submit" value="Save">'
    )
    assert harmless(form)


def test_should_read_the_method_override_and_keep_it_out_of_the_record():
    form = _form('<input type="hidden" name="_method" value="patch"><input name="a" value="1">')
    assert form.method == "POST" and form.effective_method == "PATCH"
    assert form.record == ("7",)  # the path id, not the framework _method field
    assert dict(form.payload())["_method"] == "patch"  # still submitted, so the override takes effect


def test_should_match_the_route_by_the_overridden_method():
    form = _form('<input type="hidden" name="_method" value="patch"><input name="a">')
    assert route_of(form, [("PATCH", "/x/{id}"), ("POST", "/y/{id}")]) == "/x/{id}"


def test_should_still_match_post_forms_without_an_override():
    assert route_of(_form('<input name="a">'), [("POST", "/x/{id}")]) == "/x/{id}"


@pytest.mark.parametrize(
    ("field", "expected"),
    [
        (Field("bio", "", "text"), True),
        (Field("bio", "", "text", max_length=5), False),
        (Field("email", "", "text"), False),
        (Field("age", "", "number"), False),
        (Field("zip", "", "text", fixed=True), False),
    ],
)
def test_should_choose_only_free_text_fields(field, expected):
    assert writable(field) is expected


def test_should_name_the_known_route_or_blank_the_id():
    form = _form("")
    assert route_of(form, [("POST", "/x/{xid}"), ("GET", "/x/{other}")]) == "/x/{xid}"
    assert route_of(form, []) == "/x/{id}"


def test_should_read_a_delete_link_as_the_form_its_script_sends():
    page = (
        '<meta name="csrf-param" content="authenticity_token"><meta name="csrf-token" content="tok">'
        '<a href="/notes/7" data-turbo-method="delete"><i></i> Delete </a><a href="/notes/7">Show</a>'
    )
    (form,), links = parse_page("http://app.test/notes", page)
    assert form.payload() == [("_method", "delete"), ("authenticity_token", "tok")]
    assert form.is_delete and form.record == ("7",) and form.label == "Delete" and len(links) == 2
