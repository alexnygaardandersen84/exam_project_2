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

# Allowed roles for API users (stored in the database and inside the JWT token)
ROLES = ["viewer", "admin"]


# Create a new user in the SQLite users table
# Returns True if the user was created, or False if the username is already taken
def add_user(username, password, role):
    # Open a connection to database.db
    connection = connect()

    try:
        # Hash the password before saving (never store plain-text passwords)
        password_hash = hash_password(password)
        created_at = datetime.now(timezone.utc).isoformat()

        # Use ? placeholders instead of f-strings to prevent SQL injection
        with connection:
            connection.execute(
                "INSERT INTO users (username, password_hash, role, created) VALUES (?, ?, ?, ?)",
                (username, password_hash, role, created_at),
            )
        return True
    except sqlite3.IntegrityError:
        # The username column is UNIQUE, so SQLite raises an error if the name exists
        return False
    finally:
        # Always close the database connection when finished
        connection.close()


# Look up a user by username and return a dictionary (or None if not found)
def get_user(username):
    # Open a connection to database.db
    connection = connect()

    try:
        # fetchone() returns a single matching database row, or None if not found
        row = connection.execute(
            "SELECT username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    finally:
        # Always close the database connection when finished
        connection.close()

    # Convert the SQLite row into a regular Python dictionary so we can use user["role"]
    if row is None:
        return None
    return dict(row)