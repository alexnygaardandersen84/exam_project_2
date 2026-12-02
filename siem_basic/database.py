import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "database/database.db"

"""
Saves logs in SQlite3 and reads them back

"""

# Saving our logs to our database
# connect() - Open a connection to our dabase and creates the database file if it does not exist
# cursor() - is so we can use SQL commands
def save_logs(logs):
    connection = sqlite3.connect(DB_PATH)
    try:
        cursor = connection.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY,
                timestamp TEXT,
                source TEXT,
                ip TEXT,
                username TEXT,
                event TEXT,
                result TEXT,
                message TEXT,
                raw_log TEXT
            )
        """)

        # Deletes the existing logs - safety measure for avoiding dubblicates
        cursor.execute("DELETE FROM logs")
        
        #Iterating over our logs of dictionaries and inputs every line in the database
        for log in logs:
            cursor.execute("""
                INSERT INTO logs (timestamp, source, ip, username,
                                  event, result, message, raw_log)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (log["timestamp"], log["source"], log["ip"],
                  log["username"], log["event"], log["result"],
                  log["message"], log["raw_log"]))

        #commit() - Saves the database changes
        connection.commit()
    #finally makes sure the connection closes, even if there is an exception
    finally:
        connection.close()

#Getting the logs 
#row_factory decides how SQLite should return the data from our database. Normally, it is tuples but now we tell it to be rows.
def get_logs():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    try:
        #Get all collons from the table logs and order by timestamp, DESC (newest first), id DESC (newest id first).
        # fetchall() - Get all the rows from the asked result 
        rows = connection.execute("SELECT * FROM logs ORDER BY timestamp DESC, id DESC").fetchall()
        logs = []
        for row in rows:
            #Convert to dictionaries
            logs.append(dict(row))
        return logs
    #Making sure to close the connection fully
    finally:
        connection.close()

