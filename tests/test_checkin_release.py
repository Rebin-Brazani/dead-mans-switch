"""Core feature: TOTP check-in and releasing overdue switches."""
from dms.db import execute, query
from dms.release import release_overdue
from conftest import csrf_from, login, next_code


def _last_checkin(app, user):
    with app.app_context():
        return query("SELECT last_checkin FROM switches s JOIN users u ON u.id = s.user_id WHERE u.username = ?",
                     (user,), one=True)[0]


def _make_overdue(app, user):
    with app.app_context():
        execute("UPDATE switches SET last_checkin = '2026-01-01T00:00:00+00:00' WHERE user_id = "
                "(SELECT id FROM users WHERE username = ?)", (user,))


def test_checkin_with_valid_code_resets_timer(client, app):
    _make_overdue(app, "alice")
    login(client, app, "alice")
    token = csrf_from(client, "/dashboard")
    client.post("/checkin", data={"code": next_code(app, "alice"), "csrf_token": token})
    assert not _last_checkin(app, "alice").startswith("2026-01-01")


def test_checkin_without_valid_code_fails(client, app):
    _make_overdue(app, "alice")
    login(client, app, "alice")
    token = csrf_from(client, "/dashboard")
    client.post("/checkin", data={"code": "000000", "csrf_token": token})
    client.post("/checkin", data={"csrf_token": token})
    assert _last_checkin(app, "alice").startswith("2026-01-01")


def test_totp_code_cannot_be_replayed(client, app):
    login(client, app, "alice")
    _make_overdue(app, "alice")
    token = csrf_from(client, "/dashboard")
    code = next_code(app, "alice")
    client.post("/checkin", data={"code": code, "csrf_token": token})
    _make_overdue(app, "alice")
    client.post("/checkin", data={"code": code, "csrf_token": token})  # same code again
    assert _last_checkin(app, "alice").startswith("2026-01-01")


def test_sweep_releases_only_overdue_switches(app):
    _make_overdue(app, "alice")
    with app.test_request_context():
        assert release_overdue() == 1
        assert release_overdue() == 0  # idempotent
        rows = {r["username"]: r["released_at"] for r in query(
            "SELECT u.username, s.released_at FROM switches s JOIN users u ON u.id = s.user_id")}
    assert rows["alice"] and not rows["bob"]
    outbox = open(app.config["OUTBOX_FILE"]).read()
    assert "carol@example.test" in outbox and "/release/" in outbox


def test_contact_can_open_release_link(app):
    _make_overdue(app, "alice")
    with app.test_request_context():
        release_overdue()
    link = open(app.config["OUTBOX_FILE"]).read().split("message: ")[1].split()[0]
    path = "/release/" + link.split("/release/", 1)[1]
    r = app.test_client().get(path)
    assert r.status_code == 200 and b"blue flowerpot" in r.data
    assert r.headers["Cache-Control"] == "no-store"


def test_released_switch_cannot_be_edited(client, app):
    _make_overdue(app, "alice")
    with app.test_request_context():
        release_overdue()
    login(client, app, "alice")
    token = csrf_from(client, "/dashboard")
    client.post("/message", data={"message": "changed", "csrf_token": token})
    with app.app_context():
        from dms.crypto import decrypt
        raw = query("SELECT message_enc FROM switches WHERE user_id = (SELECT id FROM users WHERE username='alice')", one=True)[0]
        assert "blue flowerpot" in decrypt(raw)
