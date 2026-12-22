"""The user's own switch: dashboard, sealed message, trusted contact, TOTP check-in.

Every query is scoped with WHERE user_id = g.user['id'] (taken from the server-side
session), so a user can only ever read or change their own switch. No route takes a
switch id from the client.
"""
from datetime import datetime, timedelta

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from . import validation
from .auth import check_totp_for
from .crypto import decrypt, encrypt
from .db import execute, iso, query, utcnow
from .security import audit, limiter, login_required

bp = Blueprint("switch", __name__)


def my_switch():
    return query("SELECT * FROM switches WHERE user_id = ?", (g.user["id"],), one=True)


def arm_if_ready(before):
    """Start the timer when the switch first becomes ready (message + contact both set).

    Without this, last_checkin is the registration time, so a user who sets their contact
    after the interval has passed would be released at the very next sweep, without warning.
    """
    after = my_switch()
    was_ready = bool(before["message_enc"] and before["contact_email"])
    if not was_ready and after["message_enc"] and after["contact_email"]:
        execute("UPDATE switches SET last_checkin = ? WHERE user_id = ?", (iso(utcnow()), g.user["id"]))


def deadline_of(sw):
    return datetime.fromisoformat(sw["last_checkin"]) + timedelta(days=sw["interval_days"])


@bp.route("/dashboard")
@login_required
def dashboard():
    sw = my_switch()
    deadline = deadline_of(sw)
    ready = bool(sw["message_enc"] and sw["contact_email"])
    return render_template(
        "dashboard.html", sw=sw, deadline=deadline, ready=ready,
        overdue=utcnow() > deadline, intervals=validation.ALLOWED_INTERVALS,
    )


@bp.route("/message", methods=["GET", "POST"])
@login_required
def message():
    sw = my_switch()
    if sw["released_at"]:
        flash("This switch has already been released and can no longer be edited.")
        return redirect(url_for("switch.dashboard"))
    if request.method == "POST":
        text = validation.message(request.form.get("message"))
        if text is None:
            flash(f"The message must be 1-{validation.MESSAGE_MAX} characters of plain text.")
            return render_template("message.html", current=request.form.get("message", "")), 400
        execute("UPDATE switches SET message_enc = ? WHERE user_id = ?", (encrypt(text), g.user["id"]))
        arm_if_ready(sw)
        audit("message_saved", user=g.user["username"], length=len(text))  # length only, never content
        flash("Your sealed message is saved (encrypted).")
        return redirect(url_for("switch.dashboard"))
    current = decrypt(sw["message_enc"]) if sw["message_enc"] else ""
    return render_template("message.html", current=current)


@bp.route("/contact", methods=["GET", "POST"])
@login_required
@limiter.limit(lambda: "5 per minute", methods=["POST"])
def contact():
    sw = my_switch()
    if request.method == "POST":
        if sw["released_at"]:
            flash("This switch has already been released and can no longer be edited.")
            return redirect(url_for("switch.dashboard"))
        name = validation.contact_name(request.form.get("contact_name"))
        email = validation.email(request.form.get("contact_email"))
        interval = validation.interval(request.form.get("interval_days"))
        if None in (name, email, interval):
            flash("Enter a name (letters, spaces, . ' -), a valid email, and an allowed interval.")
            return render_template("contact.html", sw=sw, intervals=validation.ALLOWED_INTERVALS), 400
        # Step-up check: changing WHO receives the message, or shortening the timer, needs a fresh
        # TOTP code. Otherwise a stolen session cookie could set interval=1 and contact=attacker
        # and have the message delivered to the attacker the next day.
        if not check_totp_for(g.user["id"], validation.totp_code(request.form.get("code"))):
            audit("contact_change_bad_code", user=g.user["username"])
            flash("Enter a valid code from your authenticator app to change your contact or interval.")
            return render_template("contact.html", sw=sw, intervals=validation.ALLOWED_INTERVALS), 401
        execute(
            "UPDATE switches SET contact_name = ?, contact_email = ?, interval_days = ? WHERE user_id = ?",
            (name, email, interval, g.user["id"]),
        )
        arm_if_ready(sw)
        audit("contact_changed", user=g.user["username"], interval=interval)
        flash("Trusted contact saved.")
        return redirect(url_for("switch.dashboard"))
    return render_template("contact.html", sw=sw, intervals=validation.ALLOWED_INTERVALS)


@bp.route("/checkin", methods=["POST"])
@login_required
@limiter.limit(lambda: "5 per minute", methods=["POST"])
def checkin():
    sw = my_switch()
    if sw["released_at"]:
        flash("This switch has already been released.")
        return redirect(url_for("switch.dashboard"))
    # A check-in needs a fresh TOTP code, not just a session cookie: a stolen cookie
    # alone cannot keep someone else's switch alive or prove the owner is present.
    if not check_totp_for(g.user["id"], validation.totp_code(request.form.get("code"))):
        audit("checkin_failed", user=g.user["username"])
        flash("Check-in failed: that code is not valid (or was already used).")
        return redirect(url_for("switch.dashboard"))
    execute("UPDATE switches SET last_checkin = ? WHERE user_id = ?", (iso(utcnow()), g.user["id"]))
    audit("checkin_ok", user=g.user["username"])
    flash("Checked in. Your timer has been reset.")
    return redirect(url_for("switch.dashboard"))
