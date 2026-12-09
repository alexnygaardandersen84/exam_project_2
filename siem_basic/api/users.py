import sqlite3                                      # for sqlite3.IntegrityError (see add_user)
from datetime import datetime, timezone             # for the time the user was created

from parsing.database import connect                # opens the database (and makes the users table)
from api.passwords import hash_password             # turns a password into a hash

"""
The users of the API (not the users in the logs!). Saved in the table "users" in database.db

Roles:
  viewer  can read logs and alerts
  admin   can do the same. No endpoint is for admin only at the moment (see admin_access in auth.py)
"""

# The roles a user can have. The role is saved in the table and in the login token.
ROLES = ["viewer", "admin"]


# Returns True if the user was created, False if the username is already taken
def add_user(username, password, role):
    connection = connect()
    try:
        # "with connection" saves the change if everything went well, and undoes it if there is an error
        with connection:
            # We save the HASH of the password, never the password itself.
            # The ? are filled with the values, so the values are never pasted into the SQL (SQL injection).
            # created = the time now in UTC, written as text
            connection.execute(
                "INSERT INTO users (username, password_hash, role, created) VALUES (?, ?, ?, ?)",
                (username, hash_password(password), role, datetime.now(timezone.utc).isoformat()))
        return True
    except sqlite3.IntegrityError:
        # The username column is UNIQUE, so SQLite refuses a second user with the same name
        return False
    finally:
        # finally runs both after return and after an error, so the connection is always closed
        connection.close()


# Returns the user as a dict, or None if there is no user with that name
def get_user(username):
    connection = connect()
    try:
        # fetchone() gives one row, or None if no row matches
        row = connection.execute("SELECT username, password_hash, role FROM users WHERE username = ?",
                                 (username,)).fetchone()
    finally:
        connection.close()
    # dict(row) turns the row into a dictionary, so we can use user["role"]. No row = None.
    return dict(row) if row else None