import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent.parent / "database/database.db"   # .parent.parent = siem_basic/

"""
Saves logs in SQlite3 and reads them back

Two tables:
  logs            one row for every log line that was parsed
  rejected_lines  lines that did not fit the format
"""

# connect() - Opens a connection to our database and creates the tables if they do not exist
# row_factory decides how SQLite returns the data. Normally it is tuples, now we tell it to be rows.
# COLLATE NOCASE = ignore upper/lower case when comparing (Alex = alex)
def connect():
    DB_PATH.parent.mkdir(exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.executescript("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY,
            timestamp TEXT,                          -- when it happened (UTC)
            timezone TEXT,                           -- the zone the log was written in
            time_source TEXT,                        -- line / assumed_zone / assumed_year ...
            ingest_time TEXT,                        -- when WE read the line
            source TEXT COLLATE NOCASE,              -- the log format
            log_type TEXT COLLATE NOCASE,
            ip TEXT,
            username TEXT COLLATE NOCASE,
            host TEXT,
            event TEXT COLLATE NOCASE,
            outcome TEXT COLLATE NOCASE,             -- success / failure / error / info
            severity TEXT,
            message TEXT,
            extra TEXT,                              -- other fields, saved as JSON text
            source_file TEXT,
            line_number INTEGER,
            line_hash TEXT,                          -- SHA-256 of raw_log
            raw_log TEXT,
            schema_version INTEGER
        );

        CREATE TABLE IF NOT EXISTS rejected_lines (
            id INTEGER PRIMARY KEY,
            ingest_time TEXT,
            source_file TEXT,
            line_number INTEGER,
            line_hash TEXT,
            reason TEXT,
            raw_line TEXT
        );

        -- The users of the API (see users.py). We save the HASH of the password, never the password.
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE COLLATE NOCASE,
            password_hash TEXT,
            role TEXT,                               -- viewer / admin
            created TEXT
        );

        -- The same line can only be saved once. That is what stops duplicates
        -- when the parser reads the same file again.
        CREATE UNIQUE INDEX IF NOT EXISTS ux_logs ON logs(source_file, line_number, line_hash);
        CREATE UNIQUE INDEX IF NOT EXISTS ux_rejected ON rejected_lines(source_file, line_number, line_hash);

        -- Indexes make searching fast, also when there are millions of rows
        CREATE INDEX IF NOT EXISTS ix_timestamp ON logs(timestamp);
        CREATE INDEX IF NOT EXISTS ix_ip ON logs(ip);
        CREATE INDEX IF NOT EXISTS ix_username ON logs(username);
        CREATE INDEX IF NOT EXISTS ix_event ON logs(event);
        CREATE INDEX IF NOT EXISTS ix_outcome ON logs(outcome);
    """)
    return connection


# Saving our logs to our database
# INSERT OR IGNORE = skip lines that are already in the database (see the unique index)
def save_logs(logs):
    rows = []
    for log in logs:
        row = dict(log)
        row["extra"] = json.dumps(log["extra"])         # dictionary -> JSON text
        row["schema_version"] = 1
        rows.append(row)

    connection = connect()
    try:
        connection.executemany("""
            INSERT OR IGNORE INTO logs (timestamp, timezone, time_source, ingest_time, source,
                                        log_type, ip, username, host, event, outcome, severity,
                                        message, extra, source_file, line_number, line_hash,
                                        raw_log, schema_version)
            VALUES (:timestamp, :timezone, :time_source, :ingest_time, :source,
                    :log_type, :ip, :username, :host, :event, :outcome, :severity,
                    :message, :extra, :source_file, :line_number, :line_hash,
                    :raw_log, :schema_version)
        """, rows)
        connection.commit()
    finally:
        connection.close()


def save_rejected(rejected):
    connection = connect()
    try:
        connection.executemany("""
            INSERT OR IGNORE INTO rejected_lines (ingest_time, source_file, line_number,
                                                  line_hash, reason, raw_line)
            VALUES (:ingest_time, :source_file, :line_number, :line_hash, :reason, :raw_line)
        """, rejected)
        connection.commit()
    finally:
        connection.close()


# Getting the logs
# The filters are turned into a WHERE part of the SQL, so SQLite does the filtering.
# The values are NEVER pasted into the SQL text. They are given with ? placeholders.
# That is what prevents SQL injection.
# (The column names in the list below are ours, not from the user, so that is safe.)
def get_logs(filters, limit=100, offset=0):
    conditions = []
    values = []

    for column in ["source", "log_type", "ip", "username", "event", "outcome"]:
        if filters.get(column):
            conditions.append(f"{column} = ?")
            values.append(filters[column])
    if filters.get("since"):
        conditions.append("timestamp >= ?")
        values.append(filters["since"])
    if filters.get("until"):
        conditions.append("timestamp <= ?")
        values.append(filters["until"])
    if filters.get("search"):
        conditions.append("raw_log LIKE ?")
        values.append("%" + filters["search"] + "%")

    where = ""
    if conditions:
        where = " WHERE " + " AND ".join(conditions)

    connection = connect()
    try:
        # How many logs match in total (so the client can use limit and offset to page through)
        total = connection.execute("SELECT COUNT(*) FROM logs" + where, values).fetchone()[0]

        # Newest first. LIMIT/OFFSET = pagination, we never send everything at once.
        rows = connection.execute(
            "SELECT * FROM logs" + where + " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?",
            values + [limit, offset]).fetchall()

        logs = []
        for row in rows:
            log = dict(row)                             # Convert to dictionaries
            log["extra"] = json.loads(log["extra"])     # JSON text -> dictionary again
            logs.append(log)
        return logs, total
    finally:
        connection.close()


def get_log(log_id):
    connection = connect()
    try:
        row = connection.execute("SELECT * FROM logs WHERE id = ?", (log_id,)).fetchone()
        if row is None:
            return None
        log = dict(row)
        log["extra"] = json.loads(log["extra"])
        return log
    finally:
        connection.close()


def get_rejected(limit=100, offset=0):
    connection = connect()
    try:
        total = connection.execute("SELECT COUNT(*) FROM rejected_lines").fetchone()[0]
        rows = connection.execute(
            "SELECT * FROM rejected_lines ORDER BY id DESC LIMIT ? OFFSET ?",
            (limit, offset)).fetchall()
        return [dict(row) for row in rows], total
    finally:
        connection.close()
