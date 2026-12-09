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
        save_login(ip, data.username, "failure")       # saved in the database, so the rules can see it
        # 401 = Unauthorized. FastAPI sends this answer and stops the function here
        raise HTTPException(status_code=401, detail="Wrong username or password")
    # If we get here, the username and the password were right
    save_login(ip, data.username, "success")
    # The token is made from the username and the role. "bearer" is the type of token.
    return {"access_token": make_token(user["username"], user["role"]), "token_type": "bearer"}


# GET /logs: the logs, with filters. Only a user with a token (viewer or admin) can call it.
# limit and offset = pagination. We never send all logs at once.
# Query(100, ge=1, le=1000) = default 100, FastAPI refuses values under 1 or over 1000
# str = "" and int = 0 mean "no filter". They become query parameters, for example /logs?status=404
# user=Depends(viewer_access) runs viewer_access first. No token or a wrong token stops the call before this function starts.
@app.get("/logs")
def logs(source: str = "", log_type: str = "", username: str = "", ip: str = "",
         event: str = "", outcome: str = "", severity: str = "", search: str = "",
         method: str = "", path: str = "", program: str = "",
         status: int = 0, port: int = 0, pid: int = 0,
         since: str = "", until: str = "",
         limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
         user=Depends(viewer_access)):
    # Collect the filters in one dictionary. .strip() removes spaces at the start and the end.
    # The numbers (status, port, pid) are not text, so they have no .strip()
    filters = {"source": source.strip(), "log_type": log_type.strip(),
               "username": username.strip(), "ip": ip.strip(), "event": event.strip(),
               "outcome": outcome.strip(), "severity": severity.strip(), "search": search.strip(),
               "method": method.strip(), "path": path.strip(), "program": program.strip(),
               "status": status, "port": port, "pid": pid,
               "since": since.strip(), "until": until.strip()}
    try:
        # get_logs (database.py) gives back the list of logs and how many match in total
        found, total = get_logs(filters, limit, offset)
    except sqlite3.Error:
        # HTTPException - FastAPI's HTTP exception class
        # 503 - Service Unavailable
        raise HTTPException(status_code=503, detail="Database unavailable. Run parser.py first.")
    return {"total": total, "limit": limit, "offset": offset, "logs": found}


# GET /logs/{log_id}: ONE log. The alerts point to logs with these ids.
# log_id: int - FastAPI turns the text in the URL into a number, and answers 422 if it is not a number
@app.get("/logs/{log_id}")
def one_log(log_id: int, user=Depends(viewer_access)):
    try:
        log = get_log(log_id)
    except sqlite3.Error:
        raise HTTPException(status_code=503, detail="Database unavailable. Run parser.py first.")
    # get_log gives None when no log has that id. 404 = Not Found
    if log is None:
        raise HTTPException(status_code=404, detail="Log not found")
    return log


# GET /alerts: the alerts that monitor.sh found.
# Alerts are written by monitor.sh, one JSON alert on every line in alerts.jsonl
@app.get("/alerts")
def alerts(severity: str = "", rule: str = "", ip: str = "",
           limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
           user=Depends(viewer_access)):
    found = []
    # No file yet just means monitor.sh has not run yet - that is not an error
    if ALERT_FILE.exists():
        with open(ALERT_FILE, encoding="utf-8") as file:
            # One alert per line
            for line in file:
                try:
                    alert = json.loads(line)
                except ValueError:
                    continue                    # skip a broken line instead of crashing
                # An alert must be a dictionary (a JSON object), otherwise skip the line
                if not isinstance(alert, dict):
                    continue
                # Only keep the alerts that match the filters we got. A filter that is "" is not used.
                if severity and alert.get("severity", "").lower() != severity.lower():
                    continue
                if rule and alert.get("rule") != rule:
                    continue
                if ip and alert.get("ip") != ip:
                    continue
                found.append(alert)

    # Newest first. Alerts without last_seen get "" and end up last.
    found.sort(key=lambda alert: alert.get("last_seen", ""), reverse=True)
    # [offset:offset + limit] = only the part of the list that was asked for (pagination)
    return {"total": len(found), "limit": limit, "offset": offset,
            "alerts": found[offset:offset + limit]}