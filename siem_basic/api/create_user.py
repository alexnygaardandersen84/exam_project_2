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

# sys.argv is the list of words we wrote in the terminal:
#   [0] the name of the file   [1] the username   [2] the role
# So there must be exactly 3, and the role must be one of the roles in users.py.
# sys.exit("text") writes the text as an error and stops the program.
if len(sys.argv) != 3 or sys.argv[2] not in ROLES:
    sys.exit("Use:  python -m api.create_user <username> <viewer|admin>")

username, role = sys.argv[1], sys.argv[2]
# getpass does not show what is typed
password = getpass.getpass("Password (min. 12 characters): ")

# Check the password before we save anything
if len(password) < 12:
    sys.exit("Password is too short.")
# The password has to be typed twice, so a typing mistake does not lock the user out
if password != getpass.getpass("Repeat password: "):
    sys.exit("The passwords are not the same.")

# add_user gives True if the user was made, False if the username is already taken
if add_user(username, password, role):
    print(f"User {username} ({role}) created.")
else:
    print(f"The username {username} already exists.")