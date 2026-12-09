# json turns dictionaries into text and back, sqlite3 is the database, Path works with file paths
import json
import sqlite3
from pathlib import Path

# FIELDS = the list of all the fields (schema.py), empty_row() = a row with an empty value in every field
from parsing.schema import FIELDS, empty_row

# The database file is database/database.db in the siem_basic folder
# __file__ is the path of this file (database.py). .parent is its folder (parsing/),
# .parent.parent is the folder above (siem_basic/). The / joins the path together.
DB_PATH = Path(__file__).parent.parent / "database/database.db"   # .parent.parent = siem_basic/

"""
Saves logs in SQlite3 and reads them back

Two tables:
  logs            one row for every log line that was parsed (the fields come from schema.py)
  users           the users of the API
"""

# connect() - Opens a connection to our database and creates the tables if they do not exist
# row_factory decides how SQLite returns the data. Normally it is tuples, now we tell it to be rows.
# COLLATE NOCASE = ignore upper/lower case when comparing (Alex = alex)
def connect():
    # Make the database folder if it does not exist
    # exist_ok=True = no error if the folder is already there
    DB_PATH.parent.mkdir(exist_ok=True)
    # Opens the database file. SQLite makes the file if it does not exist.
    connection = sqlite3.connect(DB_PATH)
    # Rows can now be read by column name (row["ip"]) and not only by number
    connection.row_factory = sqlite3.Row

    # The columns of the logs table come from the schema in schema.py
    # Two empty lists. We fill them in the loop below.
    columns = []
    indexes = []
    # Every entry in FIELDS has 5 values. We give them a name each, and _ for the one we do not use.
    for name, sql_type, ignore_case, index, _ in FIELDS:
        # For example "username TEXT COLLATE NOCASE"
        # The f in front of the text lets us write the variables inside { }
        # COLLATE NOCASE is only added when ignore_case is True
        columns.append(f"{name} {sql_type}" + (" COLLATE NOCASE" if ignore_case else ""))
        # The fields that are marked with index in schema.py get an index
        if index:
            # For example "CREATE INDEX IF NOT EXISTS ix_ip ON logs(ip);"
            indexes.append(f"CREATE INDEX IF NOT EXISTS ix_{name} ON logs({name});")
    # Join the pieces into text that can be pasted into the SQL below
    # The pieces are joined with a comma and a new line, so the SQL is easy to read
    columns = ",\n            ".join(columns)
    indexes = "\n        ".join(indexes)
    # IF NOT EXISTS = does nothing if the table is already there. That is why we have to delete
    # database.db when the schema changes, the old table is not changed.
    # executescript runs several SQL commands in one go. The text between the """ is the SQL.
    connection.executescript(f"""
        -- The logs table. id = a number that SQLite gives every row by itself (1, 2, 3 ...)
        -- The other columns are the ones we made in the loop above
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY,
            {columns}
        );

        -- The users of the API (see users.py). We save the HASH of the password, never the password.
        -- UNIQUE = two users cannot have the same username
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE COLLATE NOCASE,
            password_hash TEXT,
            role TEXT,                               -- viewer / admin
            created TEXT
        );

        -- The same line can only be saved once. That is what stops duplicates
        -- when the parser reads the same file again.
        -- Two rows can not have the same file, the same line number and the same hash.
        CREATE UNIQUE INDEX IF NOT EXISTS ux_logs ON logs(source_file, line_number, line_hash);

        -- Indexes make searching fast, also when there are millions of rows
        {indexes}
    """)
    # Give the open connection to the one who called connect()
    return connection


# Saving our logs to our database
# INSERT OR IGNORE = skip lines that are already in the database (see the unique index)
def save_logs(logs):
    # One finished row for every log. The database gets all of them in one go below.
    rows = []
    for log in logs:
        row = empty_row()                               # all the fields from schema.py
        row.update(log)                                 # then the values of this log
        row["extra"] = json.dumps(row["extra"])         # dictionary -> JSON text
        rows.append(row)

    # The names of all the fields, in the same order as in schema.py
    # field[0] is the first value of every entry in FIELDS = the name
    names = [field[0] for field in FIELDS]
    connection = connect()
    try:
        # :name is a placeholder that SQLite fills with the value of the same name in each row.
        # executemany saves all the rows in one go.
        # ', '.join(names) = "timestamp, timezone, ..."   and the second join gives ":timestamp, :timezone, ..."
        connection.executemany(
            f"INSERT OR IGNORE INTO logs ({', '.join(names)}) "
            f"VALUES ({', '.join(':' + name for name in names)})", rows)
        # commit = make the changes permanent in the file
        connection.commit()
    finally:
        # finally runs even if there is an error, so the connection is always closed
        connection.close()


# Getting the logs
# The filters are turned into a WHERE part of the SQL, so SQLite does the filtering.
# The values are NEVER pasted into the SQL text. They are given with ? placeholders.
# That is what prevents SQL injection.
# (The column names in the list below are ours, not from the user, so that is safe.)
# filters = a dictionary from the API, limit = how many logs to give back, offset = how many to skip
def get_logs(filters, limit=100, offset=0):
    conditions = []     # the pieces of the WHERE, for example "ip = ?"
    values = []         # the values for the ? in the same order

    # A filter is only used if it has a value. "" and 0 mean "no filter".
    # .get(column) gives None if the filter is not in the dictionary, and None also means "no filter"
    for column in ["source", "log_type", "ip", "username", "event", "outcome", "severity",
                   "method", "path", "status", "program", "port", "pid"]:
        if filters.get(column):
            # The column name goes into the SQL text. The value does NOT, it only gets a ?
            conditions.append(f"{column} = ?")
            values.append(filters[column])
    # since and until: only logs from, and up to, a time
    if filters.get("since"):
        conditions.append("timestamp >= ?")
        values.append(filters["since"])
    if filters.get("until"):
        conditions.append("timestamp <= ?")
        values.append(filters["until"])
    # search: the text can be anywhere in the original log line. % means "anything".
    # LIKE compares text. "%admin%" matches every line that has the word admin somewhere in it.
    if filters.get("search"):
        conditions.append("raw_log LIKE ?")
        values.append("%" + filters["search"] + "%")

    # No filters = no WHERE. Otherwise all the pieces are joined with AND.
    # For example " WHERE ip = ? AND status = ?"
    where = ""
    if conditions:
        where = " WHERE " + " AND ".join(conditions)

    connection = connect()
    try:
        # How many logs match in total (so the client can use limit and offset to page through)
        # fetchone() gives the one row, and [0] is the first value in it = the number
        total = connection.execute("SELECT COUNT(*) FROM logs" + where, values).fetchone()[0]

        # Newest first. LIMIT/OFFSET = pagination, we never send everything at once.
        # ORDER BY timestamp DESC = newest first. id DESC = the highest id first if the time is the same.
        # The ? at the end are filled with limit and offset, after the values of the filters.
        # fetchall() gives all the rows as a list
        rows = connection.execute(
            "SELECT * FROM logs" + where + " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?",
            values + [limit, offset]).fetchall()

        logs = []
        for row in rows:
            log = dict(row)                             # Convert to dictionaries
            log["extra"] = json.loads(log["extra"])     # JSON text -> dictionary again
            logs.append(log)
        # Gives back two things: the list of logs, and the total number
        return logs, total
    finally:
        # Always close the connection, also if there was an error
        connection.close()


# Getting ONE log by its id. Returns None if there is no log with that id.
def get_log(log_id):
    connection = connect()
    try:
        # The ? is filled with log_id. (log_id,) with a comma is a tuple with one value.
        row = connection.execute("SELECT * FROM logs WHERE id = ?", (log_id,)).fetchone()
        # fetchone() gives None when no row has that id
        if row is None:
            return None
        log = dict(row)                                 # Convert to a dictionary
        log["extra"] = json.loads(log["extra"])         # JSON text -> dictionary again
        return log
    finally:
        connection.close()