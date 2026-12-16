from datetime import datetime, timezone

"""
schema.py - defines our minimal ECS-inspired database schema and normalizes logs.

Turns the dictionary returned by a format function in formats.py into a standardized
row with the exact same field names for every log type.

Reference: https://www.elastic.co/docs/reference/ecs
"""

# Minimal subset of ECS fields tailored to Apache access, Apache error, and Debian auth:
#https://www.elastic.co/docs/reference/ecs/ecs-field-reference
# (column_name, sql_type, create_index)          # Official ECS field name
FIELDS = [
    ("timestamp",   "TEXT",    True),            # @timestamp
    ("ingest_time", "TEXT",    False),           # event.ingested
    ("source",      "TEXT",    False),           # event.dataset
    ("log_type",    "TEXT",    False),           # event.category
    ("ip",          "TEXT",    True),            # source.ip
    ("username",    "TEXT",    True),            # user.name
    ("host",        "TEXT",    False),           # host.name
    ("event",       "TEXT",    True),            # event.action
    ("outcome",     "TEXT",    True),            # event.outcome
    ("method",      "TEXT",    False),           # http.request.method
    ("path",        "TEXT",    True),            # url.path
    ("status",      "INTEGER", True),            # http.response.status_code
    ("message",     "TEXT",    False),           # message
    ("source_file", "TEXT",    False),           # log.file.path
    ("line_number", "INTEGER", False),           # log.origin.file.line
    ("line_hash",   "TEXT",    False),           # event.hash
    ("raw_log",     "TEXT",    False),           # event.original
]


# Creates an empty row with default values (0 for numbers, "" for text)
# This function is called by database.py or api.py first to make sure that all the fields value are empty
def empty_row():
    row = {}
    for field in FIELDS:
        name = field[0]
        sql_type = field[1]
        if sql_type == "INTEGER":
            row[name] = 0
        else:
            row[name] = ""
    return row

# Maps our event names to official ECS event.category values
# left side: our own names
# right side: https://www.elastic.co/docs/reference/ecs/ecs-allowed-values-event-category which are specific categories from ECS 
LOG_TYPES = {
    "login": "authentication",          # Login events
    "http_request": "web",              # Web traffic / HTTP requests
    "file_not_found": "web",            # Web traffic (404)
    "access_denied": "iam",             # Identity and Access Management (permissions / denied access)
    "apache_message": "process",        # Application/server process messages (or "web")
    "syslog_message": "host",           # Operating system / host-level messages
}



# Converts a log's timestamp into UTC standard format: YYYY-MM-DD HH:MM:SS
def format_timestamp(time_text, time_pattern):
    # Debian auth logs have no year ("Jan 02 02:11:47"), so we add the current year
    if "%Y" not in time_pattern:
        current_year = str(datetime.now().year)  #we are saving the computers year in current_year
        time_text = current_year + " " + time_text
        time_pattern = "%Y " + time_pattern

    #Read the text into a datetime object
    parsed_time = datetime.strptime(time_text, time_pattern)    #strptime means string parse time (read text as time)

    #If the log has a timezone offset (like +0100), convert it to UTC. If it has no timezone (like Debian auth or Apache error), assume it is already in UTC.
    if parsed_time.tzinfo is not None:                          #tzinfo means timezone info
        parsed_time = parsed_time.astimezone(timezone.utc)      #attach the local computer's timezone automatically

    return parsed_time.strftime("%Y-%m-%d %H:%M:%S")            ##strftime means string format time (write time as text)



#Used for Debian and Apache error because they log the error messages
# Maps raw log words to ECS outcome values ("success", "failure", or "unknown")
# left side: https://httpd.apache.org/docs/current/mod/core.html#loglevel - LogLevel Directive
# right side: https://www.elastic.co/docs/reference/ecs/ecs-allowed-values-event-outcome - event.outcome only have 3 outputs from ECS
OUTCOME_WORDS = {
    "Accepted": "success",
    "Failed": "failure",
    "error": "failure",
    "crit": "failure",
    "alert": "failure",
    "emerg": "failure",
}


# Used for Apache access logs because they give an interger value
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
    
    # If it is not a digit we should return from OUTCOME_WORDS - .get gives "unknown" if the word is not in the list.
    return OUTCOME_WORDS.get(result, "unknown")


# Normalizes a parsed log dictionary into our common schema
# format_name = name of the function from formats.py, parsed = dictionary returned by that format
def normalize(format_name, parsed):
    return {
        "timestamp": format_timestamp(parsed["time_text"], parsed["time_pattern"]),  # Converts raw time text into standard YYYY-MM-DD HH:MM:SS
        "source": format_name,                                                       # Name of the format function that parsed the line
        "log_type": LOG_TYPES.get(parsed["event"], "other"),                         # Maps the specific event to an ECS category (or "other")
        "ip": parsed["ip"],                                                          # Client or source IP address
        "username": parsed["username"],                                              # Username involved in the event 
        "host": parsed["host"],                                                      # Hostname of the machine/server
        "event": parsed["event"],                                                    # Specific action that occurred, "login" or "http_request"
        "outcome": create_outcome(parsed["result"]),                                 # Translates status code or result word into success/failure/unknown
        "method": parsed.get("method", ""),                                          # HTTP method (GET/POST) - defaults to "" if not a web log
        "path": parsed.get("path", ""),                                              # Requested URL path - defaults to "" if not a web log
        "status": parsed.get("status", 0),                                           # HTTP status code - defaults to 0 if not a web log
        "message": parsed["message"],                                                # raw message string
    }