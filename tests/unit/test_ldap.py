"""Users in LDAP (issue #114): no users pages, the users file is ignored, the rest works."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.apply.engine import Refused
from app.rules import access_tests
from app.users.backend import _has_ldap
from tests.unit.test_sessions import SECRET, FakeRedis
from tests.unit.test_web import UI, env  # noqa: F401  (fixture)
from tests.unit.test_web_sessions import attach, fake

LDAP = """authentication_backend:
  ldap:
    implementation: 'lldap'
    address: 'ldap://lldap.example.test:3890'
    base_dn: 'DC=example,DC=com'
    user: 'UID=authelia,OU=people,DC=example,DC=com'
    password: 'ldap-dummy-marker'
"""


@pytest.fixture
def ui(env: dict[str, Path]) -> UI:  # noqa: F811
    """LDAP in the main config, while an old users file (alice, bob) is still lying around."""
    env["main"].write_text(LDAP)
    return UI(env)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (LDAP, True),
        (LDAP.replace("'ldap-dummy-marker'", '{{ secret "/run/secrets/ldap" | msquote }}'), True),
        ("authentication_backend:\n  file:\n    path: /config/users.yml\n", False),
        ("#authentication_backend:\n#  ldap:\n#    address: x\ntheme: light\n", False),
        ("authentication_backend:\n  ldap:\n", False),
        ("not: [valid", False),
        ("", False),
    ],
)
def test_detection(text: str, expected: bool) -> None:
    assert _has_ldap(text) is expected


def test_the_menu_and_overview_have_no_users(ui: UI) -> None:
    page = ui.get("/").text
    assert 'href="/users"' not in page and 'href="/groups"' not in page
    assert "users file" not in page and "enabled administrator" not in page
    assert "ldap-dummy-marker" not in page


def test_the_pages_follow_the_main_config(ui: UI) -> None:
    assert 'href="/users"' not in ui.get("/rules").text
    ui.env["main"].write_text("theme: light\n")
    page = ui.get("/rules").text
    assert 'href="/users"' in page and 'href="/groups"' in page
    assert ui.get("/users").status_code == 200


def test_users_routes_are_closed_and_say_why(ui: UI) -> None:
    before = ui.env["users"].read_text()
    for path in ("/users", "/users/new", "/users/bob/edit", "/groups"):
        r = ui.get(path)
        assert r.status_code == 404 and "LDAP directory" in r.text and "bob" not in r.text
    assert 'id="flash"' in ui.get("/users/bob/delete", htmx=True).text
    for path in ("/users/save", "/users/bob/password", "/users/bob/delete",
                 "/groups/family/members", "/groups/family/rename"):  # fmt: skip
        assert ui.post(path).status_code == 404
    assert ui.env["users"].read_text() == before


def test_the_engine_refuses_even_a_managed_users_file(ui: UI) -> None:
    managed = ui.env["managed"] / "users.yml"
    managed.write_text(ui.env["users"].read_text())
    ui.settings.USERS_FILE = managed
    engine = ui.client.app.state.services.engine  # type: ignore[attr-defined]
    with pytest.raises(Refused, match="LDAP"):
        engine.update_users(lambda d: (d.delete("bob"), "x"), "alice", None)


def test_rules_are_not_checked_against_the_old_users_file(ui: UI) -> None:
    assert "is not in the users file" not in ui.get("/rules").text  # user:carol
    ui.env["main"].write_text("theme: light\n")
    assert "is not in the users file" in ui.get("/rules").text


def test_tester_takes_a_typed_user(ui: UI) -> None:
    dialog = ui.get("/tester", htmx=True).text
    assert '<input id="tester-user"' in dialog and "bob" not in dialog and "disabled" not in dialog
    query = {"url": "https://photos.example.com/other", "user": "dave", "groups": "family"}
    result = ui.post("/tester/run", {**query, "method": "GET"}, rev=None).text
    assert "Rule #5 matches" in result


def test_editing_an_access_test_keeps_its_user(ui: UI) -> None:
    query = {"url": "https://photos.example.com/", "user": "dave", "groups": "family"}
    case = access_tests.case_from({**query, "expect": "two_factor", "method": "GET"})
    engine = ui.client.app.state.services.engine  # type: ignore[attr-defined]
    engine.update_tests(lambda cases: ([*cases, case], "add"), "alice", engine.tests_rev())
    form = ui.get("/tests/0/edit", htmx=True).text
    assert '<input id="t-user" name="user" value="dave"' in form


def test_sign_out_all_moves_to_the_overview(ui: UI, tmp_path: Path) -> None:
    secret = tmp_path / "session-secret"
    secret.write_text(SECRET)
    server: FakeRedis = fake()
    attach(ui, server, secret)
    page = ui.get("/").text
    assert 'hx-get="/sessions/confirm-all"' in page and 'href="/users"' not in page
    r = ui.post("/sessions/revoke-all")
    assert r.status_code == 204 and r.headers["HX-Redirect"].startswith("/?signed_out=")
    assert "signed out." in ui.get(r.headers["HX-Redirect"]).text
