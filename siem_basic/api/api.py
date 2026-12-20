import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel

from api.auth import make_token, viewer_access, admin_access
from api.passwords import verify_password
from api.users import get_user
from parsing.database import get_logs, save_logs
from parsing.schema import empty_row

# Path to alerts.jsonl in the main project folder
ALERT_FILE = Path(__file__).parent.parent / "alerts.jsonl"

# Create the FastAPI application
app = FastAPI(title="Log API")


# Defines the JSON fields required when someone sends a POST /login request
class Login(BaseModel):
    username: str
    password: str


# Saves each API login attempt in the logs table so detection rules can check it
def save_login(ip, username, outcome):
    # Get the current UTC time and build a raw log text line
    now = datetime.now(timezone.utc)
    raw_log = f"{now.isoformat()} api login {outcome} ip={ip} user={username}"

    # Start with a blank 17-field log dictionary and fill in the login details
    row = empty_row()
    row["timestamp"] = now.strftime("%Y-%m-%d %H:%M:%S")
    row["ingest_time"] = row["timestamp"]
    row["source"] = "api"
    row["log_type"] = "authentication"
    row["ip"] = ip
    row["username"] = username
    row["host"] = "api"
    row["event"] = "api_login"
    row["outcome"] = outcome
    row["message"] = f"API login {outcome} for user {username}"
    row["source_file"] = "api"
    row["line_number"] = 0
    row["line_hash"] = hashlib.sha256(raw_log.encode("utf-8")).hexdigest()
    row["raw_log"] = raw_log

    # Save the login event in SQLite
    save_logs([row])


# GET / : simple check that the API is running (no token needed)
@app.get("/")
def home():
    return {"message": "Log API"}


# POST /login : checks username and password, logs the attempt, and returns a JWT token
@app.post("/login")
def login(data: Login, request: Request):
    # Read the client's IP address from the HTTP request
    ip = ""
    if request.client:
        ip = request.client.host

    # Look up the user in the SQLite users table
    user = get_user(data.username)

    # Stop with 401 if the user does not exist or the password does not match
    if user is None or not verify_password(data.password, user["password_hash"]):
        save_login(ip, data.username, "failure")
        raise HTTPException(status_code=401, detail="Wrong username or password")

    # Save the successful login and return a signed JWT token
    save_login(ip, data.username, "success")
    token = make_token(user["username"], user["role"])
    return {"access_token": token, "token_type": "bearer"}


# GET /logs : returns normalized logs from SQLite (requires a valid token)
# Admin only
@app.get("/logs")
def logs(username: str = "", outcome: str = "", ip: str = "",
         limit: int = 100, user=Depends(admin_access)):
    # Convert empty filter strings to None so get_logs() ignores them
    if username == "":
        username = None
    if outcome == "":
        outcome = None
    if ip == "":
        ip = None

    found = get_logs(username=username, outcome=outcome, ip=ip, limit=limit)
    return {"count": len(found), "logs": found}


# GET /alerts : reads alerts written by monitor.sh from alerts.jsonl (requires a valid token)
@app.get("/alerts")
def alerts(severity: str = "", rule: str = "", ip: str = "",
           limit: int = 100, user=Depends(viewer_access)):
    found = []

    # Read alerts.jsonl line by line if the file exists
    if ALERT_FILE.exists():
        with open(ALERT_FILE, encoding="utf-8") as file:
            for line in file:
                alert = json.loads(line)

                # Skip alerts that do not match the optional URL filters
                if severity != "" and alert.get("severity", "").lower() != severity.lower():
                    continue
                if rule != "" and alert.get("rule") != rule:
                    continue
                if ip != "" and alert.get("ip") != ip:
                    continue

                found.append(alert)

    # Reverse the list so the newest alerts come first, then apply the limit
    found.reverse()
    newest = found[:limit]
    return {"count": len(newest), "alerts": newest}