import sqlite3
from pathlib import Path
from parsing.schema import FIELDS, empty_row

# Path to our SQLite database file: siem_basic/database/database.db
DB_PATH = Path(__file__).parent.parent / "database/database.db"


# Opens the database and creates the two tables if they do not exist yet
def connect():
    DB_PATH.parent.mkdir(exist_ok=True) #if the folder exist, don not give an error
    connection = sqlite3.connect(DB_PATH) #Connecting to the database.db file
    connection.row_factory = sqlite3.Row # Lets us look up columns by name (row["ip"]) like a dictionary, instead of by number (row[5])

    # Create the logs table 
    # Connetion.execute sends an SQL command to SQLite database
    # CREATE TABLE IF NOT EXIST logs - Creates the table if it does not exist
    #id INTEGER PRIMARY KEY - gives each log line a number
    connection.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY,

            -- The 12 normalized log fields (same order as normalize() in schema.py)
            timestamp TEXT,
            source TEXT,
            log_type TEXT,
            ip TEXT,
            username TEXT,
            host TEXT,
            event TEXT,
            outcome TEXT,
            method TEXT,
            path TEXT,
            status INTEGER,
            message TEXT,

            -- The 5 metadata fields added by parser.py
            ingest_time TEXT,
            source_file TEXT,
            line_number INTEGER,
            line_hash TEXT,
            raw_log TEXT
        )
    """)



    # Create the users table for API login
    # username TEXT UNIQUE - means that we cant have two users with the same username
    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password_hash TEXT,
            role TEXT,
            created TEXT
        )
    """)



    # Stop the exact same log line from being saved twice
    # Prevents duplicate rows if parser.py runs twice on the same log file.
    # Two rows cannot share the exact same source_file, line_number, and line_hash
    # ux_ - Unique indeX (just a naming convention for unique names)
    connection.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS ux_logs
        ON logs(source_file, line_number, line_hash)
    """)

    #Saving the 3 tables to our database.db file
    connection.commit()

    # Hand the open database connection back to whichever function called connect() - this means it opens the database.db for the function calling it
    return connection




# Saves a list of log dictionaries into the logs table
def save_logs(logs):
    connection = connect() #connecting to the database.db file

    for log in logs:
        # Start with an empty template row from schema.py where the value is either 0 or "", then fill in the values from this log
        row = empty_row()
        row.update(log)

        # Save one row at a time using :name placeholders
        #Ignore if the file as the same file, line number or line hash as a previous line
        connection.execute("""
            INSERT OR IGNORE INTO logs (
                timestamp, 
                source, 
                log_type, 
                ip, 
                username, 
                host, 
                event, 
                outcome,
                method, 
                path, 
                status, 
                message, 
                ingest_time, 
                source_file, 
                line_number, 
                line_hash, 
                raw_log
            ) VALUES (
                :timestamp, 
                :source, 
                :log_type,
                :ip, 
                :username, 
                :host, 
                :event, 
                :outcome,
                :method, 
                :path, 
                :status, 
                :message,
                :ingest_time, 
                :source_file, 
                :line_number, 
                :line_hash, 
                :raw_log
            )
        """, row)

    # Saves the new rows in database.db
    connection.commit()

    # Closes the connection to the database
    connection.close()




# FILTERS - Used by the API
# Gets logs from the database with simple optional filters (username, outcome, ip)
def get_logs(username=None, outcome=None, ip=None, limit=100):
    connection = connect() #opens database

    # SQL query that always works (1=1 is always true)
    # 1=1 is always true. This lets us add every active filter with "AND ..." without needing extra code to check if it is the first filter or not.
    #because WHERE can only be written one time
    sql = "SELECT * FROM logs WHERE 1=1"
    search_terms = []

    # Example: if username is "root", we add "AND username = ?" to the SQL query and append "root" to our search_terms list, so SQLite later replaces the "?" with "root"
    # Now SQL knows that it should return all the usernames with root
    if username:
        sql = sql + " AND username = ?"
        search_terms.append(username)

    if outcome:
        sql = sql + " AND outcome = ?"
        search_terms.append(outcome)

    if ip:
        sql = sql + " AND ip = ?"
        search_terms.append(ip)

    # Always show newest logs first (DESC - descending), and stop at limit - ? = 100
    sql = sql + " ORDER BY timestamp DESC LIMIT ?"
    search_terms.append(limit)

    #connection.execute(sql, search_terms) sends the SQL request and replaces ? with the values from search_terms
    #.fetchall() gets all the matching rows from our database and saves them in the variable rows - .fetchall() also returns a list
    rows = connection.execute(sql, search_terms).fetchall()
    connection.close() #closes the database

    # Convert each sqlite3.Row object into a standard Python dictionary
    # so the API can easily return the logs as JSON
    logs = []
    for row in rows:
        logs.append(dict(row))

    # Return the list of log dictionaries to the caller (api.py)
    return logs
