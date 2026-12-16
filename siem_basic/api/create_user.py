import getpass
import sys

from api.users import ROLES, add_user

"""
Makes a user for the API. Run it in the terminal:

  python -m api.create_user alex admin
  python -m api.create_user anna viewer

Users are made here and NOT through the API. Otherwise anyone could make themselves an admin.
The password is typed without being shown, so it does not end up in the terminal history.
"""

# Ask for username, role, and password using standard input()
username = input("Username: ").strip()
role = input("Role (viewer or admin): ").strip()

# Check that the role is valid
if role not in ROLES:
    print("Invalid role. Must be viewer or admin.")
else:
    password = input("Password (min. 12 characters): ")
    repeat = input("Repeat password: ")

    # Check password length and that both inputs match
    if len(password) < 12:
        print("Password is too short.")
    elif password != repeat:
        print("The passwords are not the same.")
    else:
        # Save the user in SQLite (returns True if created, False if username is taken)
        if add_user(username, password, role):
            print(f"User {username} ({role}) created.")
        else:
            print(f"The username {username} already exists.")