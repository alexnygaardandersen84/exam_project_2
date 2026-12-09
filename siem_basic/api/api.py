import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from pydantic import BaseModel

from api.auth import make_token, viewer_access
from parsing.database import get_logs, get_log, save_logs
from parsing.schema import empty_row
from api.passwords import verify_password
from api.users import get_user

"""
This file makes the logdata and the alerts available through FastAPI-API

  GET  /            health check                                    (open)
  POST /login       username + password -> token                    (open)
                    (every attempt is saved as a row in the database, see save_login below)
  GET  /logs        the normalized logs (with filters)              (viewer or admin)
  GET  /logs/{id}   one log (the alerts point to logs with these ids) (viewer or admin)
  GET  /alerts      the alerts that monitor.sh found (alerts.jsonl)  (viewer or admin)

Access control: every endpoint except / and /login needs a token (see auth.py).

The API only SHOWS data that is already in the database. It does not convert anything.
The conversion (normalization) happens before, in parser.py.
"""

# The file where monitor.sh writes the alerts
ALERT_FILE = Path(__file__).parent.parent / "alerts.jsonl"   # .parent.parent = siem_basic/

#An instance of the FastAPI class.
#The variable app references our API application.
#It also create these routes: /docs - Swagger UI, /redoc - Alternativ API-documentation, /openapi.json - API specification in JSON
app = FastAPI(title="Log API")


# @app.get("/") = when someone sends a GET request to /, FastAPI runs the function below
@app.get("/")
def home():
    return {"message": "Log API"}


# The data we expect in the body of a login request
# FastAPI (pydantic) checks that both fields are there and are text, otherwise it answers 422
class Login(BaseModel):
    username: str
    password: str


# Saves ONE login attempt as a row in the database, so the rules can see it.
# The row is our schema (empty_row from schema.py) with the values of the login.
# outcome is "success" or "failure"
def save_login(ip, username, outcome):
    username = username[:100]                   # never more than 100 characters (just against huge input)
    now = datetime.now(timezone.utc)
    message = f"API login {outcome} for user {username}"
    # The text that is hashed. The time has microseconds, so two logins do not get the same hash.
    raw_log = f"{now.isoformat()} api login {outcome} ip={ip} user={username}"

    # Fill in the fields of the row. The ones we do not set keep the empty value from empty_row().
    row = empty_row()
    row["timestamp"] = now.strftime("%Y-%m-%d %H:%M:%S")
    row["timezone"] = "+00:00"
    row["time_source"] = "line"                 # the API knows the exact time itself
    row["ingest_time"] = row["timestamp"]
    row["source"] = "api"
    row["log_type"] = "authentication"
    row["ip"] = ip
    row["username"] = username
    row["host"] = "api"
    row["event"] = "api_login"                  # api_failed_logins.sql looks for this event
    row["outcome"] = outcome
    row["message"] = message
    row["extra"] = {"service": "api"}
    row["source_file"] = "api"                  # not a file - the row comes straight from the API
    row["line_number"] = 0
    row["line_hash"] = hashlib.sha256(raw_log.encode("utf-8")).hexdigest()
    row["raw_log"] = raw_log

    try:
        save_logs([row])
    except sqlite3.Error as error:
        # A problem with the database must not stop people from logging in
        print(f"WARNING: could not save the login attempt: {error}")


# Every API call can only be called from a stored file. 

# POST /login: username and password in the body, the token comes back if they are right
# request gives us information about the call, for example the IP address
@app.post("/login")
def login(data: Login, request: Request):
    # The IP address of the one who calls the API (127.0.0.1 if it is this computer)
    ip = request.client.host if request.client else ""
    user = get_user(data.username)
    # The same answer for "no such user" and "wrong password".
    # Then an attacker cannot use the answer to find out which usernames exist.
    if user is None or not verify_password(data.password, user["password_hash"]):
        save_login(ip, data.username, "failure")       # saved in the database, so the