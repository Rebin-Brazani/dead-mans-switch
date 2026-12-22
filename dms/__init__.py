"""Dead Man's Switch: a Flask app for a secure software development course."""
import os

from dotenv import load_dotenv
from flask import Flask, render_template
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

from . import db
from .config import build_config
from .security import csrf, limiter, load_user, set_security_headers, setup_logging

ERROR_TEXT = {
    400: "The request could not be processed.",
    403: "You do not have access to this page.",
    404: "This page does not exist.",
    405: "This action is not allowed here.",
    413: "The request was too large.",
    429: "Too many attempts. Please wait a minute and try again.",
    500: "Something went wrong on our side.",
}


def create_app(overrides=None):
    load_dotenv()  # .env -> environment (does not override variables already set)
    app = Flask(__name__)
    app.config.update(build_config())
    if overrides:
        app.config.update(overrides)

    if not app.config.get("SECRET_KEY") or not app.config.get("FERNET_KEY"):
        raise RuntimeError("SECRET_KEY and FERNET_KEY must be set in .env (see .env.example)")

    for key in ("DATABASE", "LOG_FILE", "OUTBOX_FILE"):
        folder = os.path.dirname(app.config[key])
        if folder:
            os.makedirs(folder, exist_ok=True)

    setup_logging(app)
    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    app.before_request(load_user)
    app.after_request(set_security_headers)

    from . import admin, auth, release, switch

    app.register_blueprint(auth.bp)
    app.register_blueprint(switch.bp)
    app.register_blueprint(admin.bp)
    app.register_blueprint(release.bp)
    app.cli.add_command(release.sweep_command)

    # One error page for everything. No stack traces, no internals.
    @app.errorhandler(CSRFError)
    def csrf_error(e):
        app.logger.warning("event=csrf_rejected reason=%s", e.description)
        return render_template("error.html", code=400, text=ERROR_TEXT[400]), 400

    @app.errorhandler(HTTPException)
    def http_error(e):
        code = e.code if e.code in ERROR_TEXT else 400
        return render_template("error.html", code=code, text=ERROR_TEXT[code]), code

    @app.errorhandler(Exception)
    def unhandled(e):
        app.logger.exception("event=unhandled_error")
        return render_template("error.html", code=500, text=ERROR_TEXT[500]), 500

    @app.route("/")
    def index():
        return render_template("index.html")

    return app
