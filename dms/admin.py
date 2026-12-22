"""Admin area (role-based access control). Admins see switch status, never message content."""
from datetime import datetime, timedelta

from flask import Blueprint, flash, g, redirect, render_template, url_for

from .db import query, utcnow
from .release import release_overdue
from .security import admin_required, audit

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/")
@admin_required
def overview():
    rows = query(
        "SELECT u.username, u.role, s.interval_days, s.last_checkin, s.released_at, "
        "s.message_enc IS NOT NULL AS has_message, s.contact_email IS NOT NULL AS has_contact "
        "FROM users u JOIN switches s ON s.user_id = u.id ORDER BY u.username"
    )
    now = utcnow()
    users = []
    for r in rows:
        deadline = datetime.fromisoformat(r["last_checkin"]) + timedelta(days=r["interval_days"])
        status = "released" if r["released_at"] else ("overdue" if now > deadline else "armed")
        users.append(dict(r, deadline=deadline, status=status))
    return render_template("admin.html", users=users)


@bp.route("/sweep", methods=["POST"])
@admin_required
def sweep():
    count = release_overdue()
    audit("sweep", admin=g.user["username"], released=count)
    flash(f"Sweep finished: {count} switch(es) released. Links were written to the outbox.")
    return redirect(url_for("admin.overview"))
