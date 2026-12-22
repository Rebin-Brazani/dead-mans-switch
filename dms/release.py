"""Releasing overdue switches and the trusted contact's view of a released message."""
import click
from flask import Blueprint, abort, current_app, render_template, url_for
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from .crypto import decrypt
from .db import execute, iso, query, utcnow
from .security import audit

bp = Blueprint("release", __name__)
SALT = "dms-release-link-v1"


def _serializer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt=SALT)


def make_release_token(switch_id):
    if current_app.config["DEFENCE_SIGNED_LINKS"]:
        return _serializer().dumps({"sid": switch_id})
    # DEFENCE OFF: the link is just the database id (guessable, never expires).
    return str(switch_id)


def read_release_token(token):
    """Return the switch id for a token, or None if it is invalid/tampered/expired."""
    if current_app.config["DEFENCE_SIGNED_LINKS"]:
        try:
            data = _serializer().loads(token, max_age=current_app.config["RELEASE_LINK_MAX_AGE"])
        except SignatureExpired:
            audit("release_link_expired")
            return None
        except BadSignature:
            audit("release_link_bad_signature")
            return None
        sid = data.get("sid") if isinstance(data, dict) else None
        return sid if isinstance(sid, int) else None
    # isascii(): str.isdigit() also accepts digits like "²", which int() rejects (crash -> 500).
    return int(token) if token.isascii() and token.isdigit() else None


def release_overdue():
    """Release every armed switch whose deadline has passed. Returns how many were released.

    'Sending' is simulated: the link for the trusted contact is appended to the outbox file,
    because the app only runs on localhost and must not email real people.
    """
    now = utcnow()
    rows = query(
        "SELECT s.id, s.contact_name, s.contact_email, s.last_checkin, s.interval_days, u.username "
        "FROM switches s JOIN users u ON u.id = s.user_id "
        "WHERE s.released_at IS NULL AND s.message_enc IS NOT NULL AND s.contact_email IS NOT NULL "
        "AND datetime(s.last_checkin, '+' || s.interval_days || ' days') < datetime(?)",
        (iso(now),),
    )
    for r in rows:
        execute("UPDATE switches SET released_at = ? WHERE id = ?", (iso(now), r["id"]))
        # Built from configured PUBLIC_BASE_URL, never from the request's Host header
        # (a forged Host header would otherwise put an attacker's domain into the email).
        link = current_app.config["PUBLIC_BASE_URL"].rstrip("/") + url_for("release.view", token=make_release_token(r["id"]))
        with open(current_app.config["OUTBOX_FILE"], "a", encoding="utf-8") as out:
            out.write(f"[{iso(now)}] To: {r['contact_name']} <{r['contact_email']}>\n"
                      f"  {r['username']} did not check in. Their sealed message: {link}\n")
        audit("switch_released", user=r["username"])
    return len(rows)


@bp.route("/release/<token>")
def view(token):
    if len(token) > 512:
        abort(404)
    sid = read_release_token(token)
    if sid is None:
        abort(404)
    sw = query(
        "SELECT s.message_enc, s.contact_name, s.released_at, u.username FROM switches s "
        "JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.released_at IS NOT NULL",
        (sid,), one=True,
    )
    if sw is None:
        abort(404)  # same answer for 'not released' and 'does not exist'
    audit("release_viewed", switch=sid)
    return render_template("release.html", sw=sw, message=decrypt(sw["message_enc"]))


@click.command("sweep")
def sweep_command():
    """Release overdue switches (run from cron in a real deployment)."""
    with current_app.test_request_context():
        click.echo(f"Released {release_overdue()} switch(es). See the outbox file.")
