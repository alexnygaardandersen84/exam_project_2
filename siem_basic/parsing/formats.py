"""
formats.py - ONLY log formats live in this file

One function per log format. The function is named after the format.
Each function gets ONE line (a string) and finds the fields in it. That is all it does.
It does NOT convert the time and does NOT decide what is a success or a failure.
That is the job of log_time.py and normalized.py.

What a format function does:
  - The line fits the format  -> returns a dictionary with the fields it found
  - The line does NOT fit     -> raises ValueError (or IndexError)

That is also how we detect the format: if a function does not crash on a line,
the line has that format. (parser.py does this check.)

Every function returns a dictionary with these keys:
  time_text     the time exactly as written in the line
  time_pattern  how that time is written (used by log_time.py to read it)
  ip, username, host
  event         what happened (login, sudo, http_request ...)
  result        how it went, exactly as written in the line (Accepted, 404, error ...)
  message       readable summary
  extra         a dictionary with other useful fields from the line
"""

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


# Apache access log - Common Log Format (CLF)
def common_log_format(line):
    # Example: 192.0.2.15 - - [01/Jan/2026:07:16:01 +0100] "GET / HTTP/1.1" 200 5123
    # Splitting on " gives exactly 3 parts. If it does not, the line is not CLF (ValueError).
    before, request, after = line.split('"')

    ip, _, user, time_part = before.split(maxsplit=3)
    time_part = time_part.strip()
    if not (time_part.startswith("[") and time_part.endswith("]")):
        raise ValueError("time is not inside [ ]")

    method, path, protocol = request.split()
    status, size = after.split()
    int(status)                                     # must be a number, otherwise ValueError

    return {
        "time_text": time_part[1:-1],               # 01/Jan/2026:07:16:01 +0100
        "time_pattern": "%d/%b/%Y:%H:%M:%S %z",
        "ip": ip,
        "username": "" if user == "-" else user,    # "-" means no user
        "host": "",
        "event": "http_request",
        "result": status,
        "message": f"{method} {path} {protocol} - HTTP {status} {size}",
        "extra": {"method": method, "path": path, "status": int(status)},
    }


# Apache error log - Apache's own format (not a standard)
def apache_error(line):
    # Example: [Wed Jan 01 12:04:51.225311 2026] [mpm_prefork:notice] [pid 731] AH00163: Apache/2.4.62 configured
    # Splitting on "] " 3 times gives 4 parts
    time_part, level_part, pid_part, message = line.split("] ", 3)
    if not time_part.startswith("[") or not level_part.startswith("["):
        raise ValueError("not the Apache error format")

    component, level = level_part[1:].split(":", 1)         # mpm_prefork, notice
    pid = pid_part.split()[1]

    # Some error lines do not contain a client IP
    ip = ""
    if message.startswith("[client "):
        client, message = message.split("] ", 1)
        ip = client.split()[1].rsplit(":", 1)[0]            # remove the port

    # Give the line a more useful event name
    event = "apache_message"
    if "client denied" in message:
        event = "access_denied"
    elif "File does not exist" in message:
        event = "file_not_found"
    elif "mpm_" in component:
        event = "service_event"                             # Apache started or restarted

    return {
        "time_text": time_part[1:],                         # Wed Jan 01 12:04:51.225311 2026
        "time_pattern": "%a %b %d %H:%M:%S.%f %Y",
        "ip": ip,
        "username": "",
        "host": "",
        "event": event,
        "result": level,
        "severity": level,
        "message": f"{component}: {message}",
        "extra": {"component": component, "pid": pid},
    }


# Debian auth log - traditional syslog (RFC 3164 style)
def syslog_rfc3164(line):
    # Example: Jan 01 07:15:22 web01 sshd[1042]: Accepted publickey for admin from 192.0.2.15 port 51922 ssh2
    # The first three words are the time, then the host, then the rest.
    month, day, clock, host, rest = line.split(maxsplit=4)
    if month not in MONTHS or clock.count(":") != 2:
        raise ValueError("the line does not start with a syslog time")

    service, message = rest.split(": ", 1)                  # sshd[1042]  and  the message
    program = service.split("[")[0]                         # sshd
    pid = service.split("[")[1].rstrip("]") if "[" in service else ""

    ip = ""
    username = ""
    event = "syslog_message"
    result = ""
    extra = {"program": program, "pid": pid}

    if message.startswith("Accepted ") or message.startswith("Failed "):
        # Accepted publickey for admin from 192.0.2.15 port 51922 ssh2
        # Failed password for invalid user test from 198.51.100.44 port 34712 ssh2
        user_text, address_text = message.split(" for ", 1)[1].split(" from ", 1)
        username = user_text.split()[-1]
        ip = address_text.split()[0]
        event = "login"
        result = message.split()[0]                         # Accepted or Failed
        extra["auth_method"] = message.split()[1]           # publickey, password
        extra["port"] = address_text.split()[2]

    elif service == "sudo":
        # admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/apt update
        username = message.split(":", 1)[0].strip()
        event = "sudo"
        if "COMMAND=" in message:
            extra["command"] = message.split("COMMAND=", 1)[1]

    elif "session opened" in message or "session closed" in message:
        # pam_unix(sshd:session): session opened for user admin(uid=1001)
        username = message.split("for user ", 1)[1].split()[0].split("(")[0]
        event = "cron_session" if program == "CRON" else "session"

    elif "Connection closed" in message and "user " in message:
        # Connection closed by authenticating user root 203.0.113.56 port 41325
        words = message.split("user ", 1)[1].split()
        username = words[0]
        ip = words[1]
        event = "ssh_connection"

    return {
        "time_text": f"{month} {day} {clock}",              # Jan 01 07:15:22  (no year, no time zone!)
        "time_pattern": "%b %d %H:%M:%S",
        "ip": ip,
        "username": username,
        "host": host,
        "event": event,
        "result": result,
        "message": message,
        "extra": extra,
    }


# ---------------------------------------------------------------------------
# ADD MORE FORMATS HERE (this is how the program scales)
#
# 1. Write a new function above, named after the format (for example json_lines).
#    It must return a dictionary with the same keys as the functions above,
#    and raise ValueError if the line does not fit.
# 2. Add the function name to the list below.
#
# Nothing else has to change. parser.py loops over this list.
# Put the most specific formats first and the most general last.
# ---------------------------------------------------------------------------
FORMATS = [
    common_log_format,
    apache_error,
    syslog_rfc3164,
]
