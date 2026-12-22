"""Debug off, one error page, safe logging."""
import logging

from conftest import csrf_from, login


def test_debug_is_off(app):
    assert app.debug is False


def test_404_uses_generic_error_page(client):
    r = client.get("/does-not-exist")
    assert r.status_code == 404
    assert b"Error 404" in r.data and b"Traceback" not in r.data


def test_500_hides_internals(make_app):
    app = make_app()
    app.config["PROPAGATE_EXCEPTIONS"] = False

    @app.route("/boom")
    def boom():
        raise ValueError("secret internal detail")

    r = app.test_client().get("/boom")
    assert r.status_code == 500
    assert b"secret internal detail" not in r.data and b"Traceback" not in r.data
    assert b"Something went wrong" in r.data


def test_logs_never_contain_password_code_or_message(client, app, caplog):
    caplog.set_level(logging.INFO)
    login(client, app, "alice")
    token = csrf_from(client, "/message")
    client.post("/message", data={"message": "Invented secret words zebra", "csrf_token": token})
    text = caplog.text
    assert "event=login_ok_2fa" in text and "event=message_saved" in text
    assert "Alice!Pass2026" not in text and "zebra" not in text


def test_log_injection_is_neutralised(client, app, caplog):
    caplog.set_level(logging.INFO)
    login(client, app, "nobody", password="wrong-password-1")
    token = csrf_from(client, "/login")
    client.post("/login", data={"username": "x\nevent=login_ok user=admin", "password": "p", "csrf_token": token})
    assert "\nevent=login_ok user=admin" not in caplog.text
