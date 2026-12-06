import sqlite3
from datetime import datetime, timezone

from parsing.database import connect
from api.passwords import hash_password

"""
The users of the API (not the users in the logs!). Saved in the table "users" in database.db

Roles:
  viewer  can read logs and alerts
  admin   can do the same and also read /rejected
"""

ROLES = ["viewer", "admin"]


# Returns True if the user was created, False if the username is already taken
def add_user(username, password, role):
    connection = connect()
    try:
        with connection:
            connection.execute(
                "INSERT INTO users (username, password_hash, role, created) VALUES (?, ?, ?, ?)",
                (username, hash_password(password), role, datetime.now(timezone.utc).isoformat()))
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        connection.close()


# Returns the user as a dict, or None if there is no user with that name
def get_user(username):
    connection = connect()
    try:
        row = connection.execute("SELECT username, password_hash, role FROM users WHERE username = ?",
                                 (username,)).fetchone()
    finally:
        connection.close()
    return dict(row) if row else None
