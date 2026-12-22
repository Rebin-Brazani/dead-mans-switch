"""Server-side allowlist validation."""
import pytest

from dms import validation as v
from dms.db import query
from conftest import csrf_from, login


@pytest.mark.parametrize("value,ok", [("alice", True), ("a_1", True), ("Alice", False), ("al", False),
                                      ("x" * 21, False), ("bob'--", False), ("<script>", False)])
def test_username_allowlist(value, ok):
    assert (v.username(value) is not None) == ok


@pytest.mark.parametrize("value,ok", [("carol@example.test", True), ("c@a.b", True), ("no-at-sign", False),
                                      ("a@b", False), ("a@b.c\nBcc: x@evil.test", False), ("<x>@a.b", False)])
def test_email_allowlist(value, ok):
    assert (v.email(value) is not None) == ok


@pytest.mark.parametrize("value,ok", [("7", True), ("30", True), ("2", False), ("-1", False), ("abc", False), ("", False)])
def test_interval_allowlist(value, ok):
    assert (v.interval(value) is not None) == ok


@pytest.mark.parametrize("value,ok", [("123456", True), ("12345", False), ("abcdef", False), ("1234567", False)])
def test_totp_allowlist(value, ok):
    assert (v.totp_code(value) is not None) == ok


def test_message_rules():
    assert v.message("hello\nworld") is not None
    assert v.message("") is None
    assert v.message("x" * 2001) is None
    assert v.message("bad\x00byte") is None


def test_contact_form_rejects_invalid_input_and_keeps_old_value(client, app):
    login(client, app, "alice")
    token = csrf_from(client, "/contact")
    r = client.post("/contact", data={"contact_name": "Eve", "contact_email": "not-an-email",
                                      "interval_days": "2", "csrf_token": token})
    assert r.status_code == 400
    with app.app_context():
        row = query("SELECT contact_email, interval_days FROM switches s JOIN users u ON u.id = s.user_id "
                    "WHERE u.username = 'alice'", one=True)
    assert row["contact_email"] == "carol@example.test" and row["interval_days"] == 7


def test_xss_in_message_is_escaped_on_output(client, app):
    login(client, app, "alice")
    token = csrf_from(client, "/message")
    client.post("/message", data={"message": "<script>alert(1)</script>", "csrf_token": token})
    html = client.get("/message").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
