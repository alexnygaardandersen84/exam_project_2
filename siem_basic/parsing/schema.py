"""
schema.py - OUR schema, written once, and the mapping from a format's own fields to it

Schema = the one set of fields that every row has, with the same names and the same words
for every log. Our field names follow the ECS schema (Elastic Common Schema).
The column "ECS name" below shows which ECS field each of our fields matches.
database.py builds the table from this list, and api.py uses empty_row() for its own rows,
so the schema is not written out anywhere else.

Mapping = turning what a format found into our schema (normalize() at the bottom).
Normalization = the whole process: format -> mapping -> a row in the schema.

formats.py       finds the fields in a line      (every format has its own words)
schema.py        our schema + the mapping        (one set of words for everything)

parser.py adds the file-related fields: ingest_time, source_file, line_number, line_hash, raw_log
"""

# convert_time turns the time text of a line into a real time in UTC (see log_time.py)
from parsing.log_time import convert_time

# Every field of a row:  (name, SQL type, ignore case?, index?, ECS name)
# name        = the name of the field (and the name of the column in the database)
# SQL type    = TEXT (text) or INTEGER (a whole number)
# ignore case = COLLATE NOCASE (Alex = alex when searching)
# index       = makes searching on this field fast
# ECS name    = the field in ECS that matches. An empty ECS name means that ECS has no field for it
# https://www.elastic.co/docs/reference/ecs
FIELDS = [
    ("timestamp",      "TEXT",    False, True,  "@timestamp"),             # when it happened (UTC)
    ("timezone",       "TEXT",    False, False, "event.timezone"),         # the zone the log was written in
    ("time_source",    "TEXT",    False, False, ""),                       # line / assumed_zone / assumed_year ...
    ("ingest_time",    "TEXT",    False, False, "event.ingested"),         # when WE read the line
    ("source",         "TEXT",    True,  False, "event.dataset"),          # the log format
    ("log_type",       "TEXT",    True,  False, "event.category"),         # the kind of log (authentication, web_access ...), from LOG_TYPES
    ("ip",             "TEXT",    False, True,  "source.ip"),              # the IP address the line is about
    ("username",       "TEXT",    True,  True,  "user.name"),              # the user in the line
    ("host",           "TEXT",    False, False, "host.name"),              # the computer that wrote the line
    ("event",          "TEXT",    True,  True,  "event.action"),           # what happened (login, sudo, http_request ...)
    ("outcome",        "TEXT",    True,  True,  "event.outcome"),          # success / failure / unknown
    ("severity",       "TEXT",    False, False, "log.level"),              # the level the log itself had
    ("port",           "INTEGER", False, False, "source.port"),            # the port that goes with the ip
    ("method",         "TEXT",    True,  False, "http.request.method"),    # GET, POST ...
    ("path",           "TEXT",    False, True,  "url.path"),               # the path of the request (/index.html)
    ("protocol",       "TEXT",    False, False, "http.version"),           # HTTP/1.1
    ("status",         "INTEGER", False, True,  "http.response.status_code"),   # the HTTP status code (200, 404 ...)
    ("referer",        "TEXT",    False, False, "http.request.referrer"),  # the page the request came from
    ("user_agent",     "TEXT",    False, False, "user_agent.original"),    # the browser or program that made the request
    ("program",        "TEXT",    True,  False, "process.name"),           # sshd, sudo ...
    ("pid",            "INTEGER", False, False, "process.pid"),            # the process id of the program
    ("command",        "TEXT",    False, False, "process.command_line"),   # the command that was run (sudo)
    ("message",        "TEXT",    False, False, "message"),                # a readable summary of the line
    ("extra",          "TEXT",    False, False, ""),                       # other fields, saved as JSON text
    ("source_file",    "TEXT",    False, False, "log.file.path"),          # the file the line came from
    ("line_number",    "INTEGER", False, False, "log.origin.file.line"),   # the line number in that file
    ("line_hash",      "TEXT",    False, False, "event.hash"),             # SHA-256 of raw_log
    ("raw_log",        "TEXT",    False, False, "event.original"),         # the line exactly as it was in the file
    ("schema_version", "INTEGER", False, False, ""),                       # the version of this schema
]


# An empty row with all the fields. Other files fill in their own values.
# Text fields are "", numbers are 0, extra is an empty dictionary
def empty_row():
    row = {}
    # Every entry in FIELDS has 5 values. We only need the name and the SQL type,
    # so _ is used for the three we do not use.
    for name, sql_type, _, _, _ in FIELDS:
        # 0 for a number field, "" for a text field
        row[name] = 0 if sql_type == "INTEGER" else ""
    # extra is saved as JSON text in the database, but in the row it is a dictionary
    row["extra"] = {}
    # The version of the schema. Change it if the fields in FIELDS change.
    row["schema_version"] = 1
    return row


# The result as written in a line  ->  our outcome word (the ECS words)
# Anything not in the list becomes "unknown"
OUTCOME_WORDS = {
    "Accepted": "success",      # SSH: login accepted
    "Failed": "failure",        # SSH: login failed
    "error": "failure",         # Apache error log levels
    "crit": "failure",
    "alert": "failure",
    "emerg": "failure",
}

# The event  ->  the log type (the categories from the log types table)
# Anything not in the list becomes "other"
LOG_TYPES = {
    "login": "authentication",
    "session": "authentication",
    "ssh_connection": "authentication",
    "sudo": "privileged_activity",
    "cron_session": "scheduled_tasks",
    "http_request": "web_access",
    "file_not_found": "web_access",
    "access_denied": "authorization",
    "service_event": "service_lifecycle",
    "apache_message": "application",
}


# Turns the result of a line into success, failure or unknown
def create_outcome(result):
    # A web log gives a status code like 200 or 404
    # The five classes are from https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status
    # outcome can only be success, failure or unknown (the ECS words for event.outcome)
    # isdigit() = the result is only digits, so it is a status code and not a word
    if result.isdigit():
        status = int(result)            # the text "404" becomes the number 404
        if 100 <= status <= 199:        # 1. Informational responses
            return "unknown"
        if 200 <= status <= 299:        # 2. Successful responses
            return "success"
        if 300 <= status <= 399:        # 3. Redirection messages
            return "unknown"
        if 400 <= status <= 499:        # 4. Client error responses
            return "failure"
        if 500 <= status <= 599:        # 5. Server error responses
            return "failure"
        return "unknown"                # a number that is not a status code (for example 600 or 999)
    # Words like Accepted, Failed or error. .get gives "unknown" if the word is not in the list.
    return OUTCOME_WORDS.get(result, "unknown")


# format_name = the name of the format function, for example "common_log_format"
# parsed      = the dictionary that the format function returned
def normalize(format_name, parsed):
    # The time text and the pattern are turned into a real time in UTC (log_time.py)
    # when is a dictionary with timestamp, timezone and time_source
    when = convert_time(parsed["time_text"], parsed["time_pattern"])

    # parsed["..."] = a key EVERY format function must give (a missing key is an error)
    # parsed.get("...", default) = a key that is only there if the line has the value.
    # If the format function did not give it, we use the empty value (an empty text or 0).
    return {
        # The three time fields come from log_time.py
        "timestamp": when["timestamp"],
        "timezone": when["timezone"],
        "time_source": when["time_source"],
        # source = the name of the format function that read the line
        "source": format_name,
        # The event gives the log type. An event that is not in LOG_TYPES becomes "other".
        "log_type": LOG_TYPES.get(parsed["event"], "other"),
        # These four are in every format function, so we can use [ ] without a default
        "ip": parsed["ip"],
        "username": parsed["username"],
        "host": parsed["host"],
        "event": parsed["event"],
        # The result as written in the line gives success, failure or unknown
        "outcome": create_outcome(parsed["result"]),
        # These are only given by the formats that have them (for example method only by common_log_format)
        "severity": parsed.get("severity", ""),
        "port": parsed.get("port", 0),
        "method": parsed.get("method", ""),
        "path": parsed.get("path", ""),
        "protocol": parsed.get("protocol", ""),
        "status": parsed.get("status", 0),
        "referer": parsed.get("referer", ""),
        "user_agent": parsed.get("user_agent", ""),
        "program": parsed.get("program", ""),
        "pid": parsed.get("pid", 0),
        "command": parsed.get("command", ""),
        # message is in every format function
        "message": parsed["message"],
        # Everything else a format function wants to keep (a dictionary, saved as JSON text later)
        "extra": parsed.get("extra", {}),
    }