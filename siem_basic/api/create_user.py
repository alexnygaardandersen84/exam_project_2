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

if len(sys.argv) != 3 or sys.argv[2] not in ROLES:
    sys.exit("Use:  python -m api.create_user <username> <viewer|admin>")

username, role = sys.argv[1], sys.argv[2]
password = getpass.getpass("Password (min. 12 characters): ")

if len(password) < 12:
    sys.exit("Password is too short.")
if password != getpass.getpass("Repeat password: "):
    sys.exit("The passwords are not the same.")

if add_user(username, password, role):
    print(f"User {username} ({role}) created.")
else:
    print(f"The username {username} already exists.")
