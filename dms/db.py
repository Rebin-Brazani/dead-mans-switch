"""SQLite helpers. Every query in the app uses ? placeholders (parameterized)."""
import sqlite3
from datetime import datetime, timezone

import click
from flask import current_app, g


def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt):
    return dt.isoformat()


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"], detect_types=0)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rows = cur.fetchall()
    cur.close()
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()):
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur.lastrowid


def init_db():
    db = get_db()
    with current_app.open_resource("schema.sql") as f:
        db.executescript(f.read().decode("utf-8"))


# Invented test accounts. Fixed TOTP secrets so a marker can add them to an
# authenticator app (or run tools/totp_now.py). Never use these outside localhost.
SEED_USERS = [
    # username, password, role, totp secret
    ("admin", "Admin!Pass2026", "admin", "JBSWY3DPEHPK3PXPADMINAAAAAAAAAAA"),
    ("alice", "Alice!Pass2026", "user", "JBSWY3DPEHPK3PXPALICEAAAAAAAAAAA"),
    ("bob", "Bob!Pass2026xx", "user", "JBSWY3DPEHPK3PXPBOBAAAAAAAAAAAAA"),
]


def seed_db():
    from .auth import create_user
    from .crypto import encrypt

    now = iso(utcnow())
    for username, password, role, secret in SEED_USERS:
        uid = create_user(username, password, role=role, totp_secret=secret, confirmed=True)
        if username == "alice":
            execute(
                "UPDATE switches SET message_enc = ?, contact_name = ?, contact_email = ?, "
                "interval_days = ?, last_checkin = ? WHERE user_id = ?",
                (encrypt("Alice's sealed note: the spare key is under the blue flowerpot (invented data)."),
                 "Carol Contact", "carol@example.test", 7, now, uid),
            )
        if username == "bob":
            execute(
                "UPDATE switches SET message_enc = ?, contact_name = ?, contact_email = ?, "
                "interval_days = ?, last_checkin = ? WHERE user_id = ?",
                (encrypt("Bob's sealed note: the cat's vet is Dr. Example (invented data)."),
                 "Dave Contact", "dave@example.test", 3, now, uid),
            )


@click.command("init-db")
def init_db_command():
    """Drop and recreate the tables, then add the invented test accounts."""
    init_db()
    seed_db()
    click.echo("Initialised the database with test accounts: admin, alice, bob.")


def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
    app.cli.add_command(demo_overdue_command)


@click.command("demo-overdue")
@click.argument("username")
def demo_overdue_command(username):
    """Demo helper: move a user's last check-in 60 days back so the next sweep releases it."""
    execute("UPDATE switches SET last_checkin = ? WHERE user_id = (SELECT id FROM users WHERE username = ?)",
            ("2026-01-01T00:00:00+00:00", username))
    click.echo(f"{username}'s switch is now overdue. Run `flask --app run sweep` or use the admin page.")
