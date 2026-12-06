"""
normalized.py - turns what the format functions found into OUR schema

Normalization = every log format is converted into the same structure with the same
field names and the same words. Then the database, the API and the rules do not have to
know which format a log came from.

formats.py       finds the fields in a line      (every format has its own words)
normalized.py    converts them to our schema     (one set of words for everything)

Our schema (what normalize() returns):
  timestamp, timezone, time_source   from log_time.py
  source       which format the line had (the name of the function in formats.py)
  log_type     what kind of event: authentication, web_access, privileged_activity ...
  ip, username, host
  event        what happened
  outcome      success / failure / error / info  (same four words for every format)
  severity     the original level in the log, if it had one
  message, extra

parser.py adds the file-related fields: ingest_time, source_file, line_number, line_hash, raw_log
"""

from parsing.log_time import convert_time

# The result as written in a line  ->  our outcome word
# Anything not in the list becomes "info"
OUTCOME_WORDS = {
    "Accepted": "success",
    "Failed": "failure",
    "error": "error",
    "crit": "error",
    "alert": "error",
    "emerg": "error",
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


def make_outcome(result):
    # A web log gives a status code like 200 or 404
    # https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status
    if result.isdigit():
        status = int(result)
        if status >= 500:
            return "error"
        if status >= 400:
            return "failure"
        if status >= 200:
            return "success"
        return "info"
    return OUTCOME_WORDS.get(result, "info")


# format_name = the name of the format function, for example "common_log_format"
# parsed      = the dictionary that the format function returned
def normalize(format_name, parsed):
    when = convert_time(parsed["time_text"], parsed["time_pattern"])

    return {
        "timestamp": when["timestamp"],
        "timezone": when["timezone"],
        "time_source": when["time_source"],
        "source": format_name,
        "log_type": LOG_TYPES.get(parsed["event"], "other"),
        "ip": parsed["ip"],
        "username": parsed["username"],
        "host": parsed["host"],
        "event": parsed["event"],
        "outcome": make_outcome(parsed["result"]),
        "severity": parsed.get("severity", ""),
        "message": parsed["message"],
        "extra": parsed["extra"],
    }
