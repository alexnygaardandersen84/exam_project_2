import json
import sqlite3
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel

from api.auth import admin_access, make_token, viewer_access
from parsing.database import get_logs, get_log, get_rejected
from api.passwords import verify_password
from api.users import get_user

"""
This file makes the logdata and the alerts available through FastAPI-API

  GET  /            health check                                    (open)
  POST /login       username + password -> token                    (open)
  GET  /logs        the normalized logs (with filters)              (viewer or admin)
  GET  /logs/{id}   one log (the alerts point to logs with these ids) (viewer or admin)
  GET  /alerts      the alerts that monitor.sh found (alerts.jsonl)  (viewer or admin)
  GET  /rejected    lines that did not fit the format               (admin only)

Access control: every endpoint except / and /login needs a token (see auth.py).

The API only SHOWS data that is already in the database. It does not convert anything.
The conversion (normalization) happens before, in parser.py.
"""

ALERT_FILE = Path(__file__).parent.parent / "alerts.jsonl"   # .parent.parent = siem_basic/

#An instance of the FastAPI class.
#The variable app references our API application.
#It also create these routes: /docs - Swagger UI, /redoc - Alternativ API-documentation, /openapi.json - API specification in JSON
app = FastAPI(title="Log API")


@app.get("/")
def home():
    return {"message": "Log API"}


# The data we expect in the body of a login request
class Login(BaseModel):
    username: str
    password: str


@app.post("/login")
def login(data: Login):
    user = get_user(data.username)
    # The same answer for "no such user" and "wrong password".
    # Then an attacker cannot use the answer to find out which usernames exist.
    if user is None or not verify_password(data.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Wrong username or password")
    return {"access_token": make_token(user["username"], user["role"]), "token_type": "bearer"}


# limit and offset = pagination. We never send all logs at once.
# Query(100, ge=1, le=1000) = default 100, FastAPI refuses values under 1 or over 1000
@app.get("/logs")
def logs(source: str = "", log_type: str = "", username: str = "", ip: str = "",
         event: str = "", outcome: str = "", search: str = "",
         since: str = "", until: str = "",
         limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
         user=Depends(viewer_access)):
    filters = {"source": source.strip(), "log_type": log_type.strip(),
               "username": username.strip(), "ip": ip.strip(), "event": event.strip(),
               "outcome": outcome.strip(), "search": search.strip(),
               "since": since.strip(), "until": until.strip()}
    try:
        found, total = get_logs(filters, limit, offset)
    except sqlite3.Error:
        #HTTPException - FastAPI's HTTP exception class
        #503 - Service Unavailable
        raise HTTPException(status_code=503, detail="Database unavailable. Run parser.py first.")
    return {"total": total, "limit": limit, "offset": offset, "logs": found}


@app.get("/logs/{log_id}")
def one_log(log_id: int, user=Depends(viewer_access)):
    try:
        log = get_log(log_id)
    except sqlite3.Error:
        raise HTTPException(status_code=503, detail="Database unavailable. Run parser.py first.")
    if log is None:
        raise HTTPException(status_code=404, detail="Log not found")
    return log


@app.get("/rejected")
def rejected(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
             user=Depends(admin_access)):
    try:
        found, total = get_rejected(limit, offset)
    except sqlite3.Error:
        raise HTTPException(status_code=503, detail="Database unavailable. Run parser.py first.")
    return {"total": total, "limit": limit, "offset": offset, "rejected": found}


# Alerts are written by monitor.sh, one JSON alert on every line in alerts.jsonl
@app.get("/alerts")
def alerts(severity: str = "", rule: str = "", ip: str = "",
           limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
           user=Depends(viewer_access)):
    found = []
    # No file yet just means monitor.sh has not run yet - that is not an error
    if ALERT_FILE.exists():
        with open(ALERT_FILE, encoding="utf-8") as file:
            for line in file:
                try:
                    alert = json.loads(line)
                except ValueError:
                    continue                    # skip a broken line instead of crashing
                if not isinstance(alert, dict):
                    continue
                if severity and alert.get("severity", "").lower() != severity.lower():
                    continue
                if rule and alert.get("rule") != rule:
                    continue
                if ip and alert.get("ip") != ip:
                    continue
                found.append(alert)

    found.sort(key=lambda alert: alert.get("last_seen", ""), reverse=True)    # newest first
    return {"total": len(found), "limit": limit, "offset": offset,
            "alerts": found[offset:offset + limit]}
