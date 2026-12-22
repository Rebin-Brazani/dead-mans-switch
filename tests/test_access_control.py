"""Each user sees only their own data."""
from conftest import login


def test_dashboard_requires_login(client):
    for path in ("/dashboard", "/message", "/contact"):
        r = client.get(path)
        assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_user_sees_only_own_message_and_contact(client, app):
    login(client, app, "alice")
    pages = client.get("/message").get_data(as_text=True) + client.get("/contact").get_data(as_text=True) \
        + client.get("/dashboard").get_data(as_text=True)
    assert "blue flowerpot" in pages            # alice's own data
    assert "Dr. Example" not in pages           # bob's message
    assert "dave@example.test" not in pages     # bob's contact


def test_no_route_accepts_another_users_id(client, app):
    login(client, app, "alice")
    # Parameters an attacker might try are ignored: queries use the session's user id only.
    page = client.get("/message?user_id=3").get_data(as_text=True)
    assert "Dr. Example" not in page
