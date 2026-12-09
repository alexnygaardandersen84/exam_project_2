"""
formats.py - ONLY log formats live in this file

One function per log format. The function is named after the format.
Each function gets ONE line (a string) and finds the fields in it. That is all it does.
It does NOT convert the time and does NOT decide what is a success or a failure.
That is the job of log_time.py and schema.py.

What a format function does:
  - The line fits the format  -> returns a dictionary with the fields it found
  - The line does NOT fit     -> raises ValueError (or IndexError)

That is also how we find the format: parser.py sends every line through every function in
FORMATS. If a function does not crash on a line, the line fits that format.

Every function returns a dictionary with these keys:
  time_text     the time exactly as written in the line
  time_pattern  how that time is written (used by log_time.py to read it)
  ip, username, host
  event         what happened (login, sudo, http_request ...)
  result        how it went, exactly as written in the line (Accepted, 404, error ...)
  message       readable summary
These keys are optional. Leave them out when the line does not have the value:
  severity, port, method, path, protocol, status, referer, user_agent, program, pid, command
  extra         a dictionary with other useful fields from the line
"""


# ==============================================================
# FORMAT - common_log_format (CLF)
# ==============================================================
def common_log_format(line):
    # https://httpd.apache.org/docs/2.4/logs.html
    # Example Common:   127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326
    # Example Combined: 127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)"
    
    # A marker that stands in for \" while we split. The character \x00 almost never appears in a real log.
    QUOTE = "\x00"

    # A client can put a " in the path, the referer or the user agent. Apache then writes it as \"
    # Example: "GET /search?name=\"admin\" HTTP/1.1"
    # split('"') would cut at those quotes too, and the line would get too many parts.
    # So we first replace every \" with QUOTE (a hidden marker), then split, and put \" back later.
    parts = line.replace('\\"', QUOTE).split('"')

    # Splitting on " gives 3 parts (Common) or 7 parts (Combined). Anything else is not CLF (ValueError).
    if len(parts) == 3:
        before, mid, after = parts
        referer = user_agent = ""
    elif len(parts) == 7:
        before, mid, after = parts[0], parts[1], parts[2]
        referer, user_agent = parts[3], parts[5]
    else:
        raise ValueError("not 3 or 7 parts when splitting on a quote")

    #We split before into 4 parts on spaces.
    ip, identd, user, time_part = before.split(maxsplit=3)
    #We check that we get all time code
    time_part = time_part.strip()
    if not (time_part.startswith("[") and time_part.endswith("]")):
        raise ValueError("time is not inside [ ]")

    #The mid part is the request, from " ", and we put the \" back. Normally it is 3 words: method, path, protocol.
    #The path can contain spaces, so it is everything between the first and the last word.
    #A request like "-" or "" (a timeout or a probe) has no words to split, so all three stay empty.
    #Example: GET /apache_pb.gif HTTP/1.0
    mid = mid.replace(QUOTE, '\\"')             # No marker in it, so mid stays GET /apache_pb.gif HTTP/1.0.
    words = mid.split()                         # ["GET", "/apache_pb.gif", "HTTP/1.0"]
    if len(words) >= 3:                         # There are 3 words, so it is true and the if runs.
        method, protocol = words[0], words[-1]  # method = "GET", protocol = "HTTP/1.0"
        path = " ".join(words[1:-1])            # words[1:-1] is only ["/apache_pb.gif"]. Joined, it is "/apache_pb.gif".
    else:
        method = path = protocol = ""           # else - skipped

    #After is the last two entries, which we split on space
    status, size = after.split()
    int(status)   #checks that status is a number, otherwise ValueError, we still need status to be text

    #Here we are returning each field of the log
    return {
        #time_part[1:-1] cuts off the first and last character, which are [ and ].
        "time_text": time_part[1:-1],               # result: 01/Jan/2026:07:16:01 +0100
        #It describes how time_text is written, so the time conversion can turn the text into a real time: %d day, %b month name (Jan), %Y year, %H:%M:%S clock, %z the offset (+0100).
        "time_pattern": "%d/%b/%Y:%H:%M:%S %z",
        "ip": ip,
        #if the user is -, there is no user, so it saves an empty text. Otherwise it saves the user name.
        "username": "" if user == "-" else user,    # "-" means no user
        #A Common Log Format line has no host name, so it is always empty here.
        "host": "",
        #A fixed text. Every Common Log Format line is an HTTP request.
        "event": "http_request",
        #The status as text. create_outcome in schema turns it into success, failure or unknown.
        "result": status,
        #A readable summary of the line, built with an f-string (the {} are replaced by the values).
        "message": f"{mid} - HTTP {status} {size}",
        #These have their own fields in the schema now. status is a number because of int(status).
        "method": method,
        "path": path,
        "protocol": protocol,
        "status": int(status),
        #Combined lines have a referer and a user agent. Common lines get an empty text. We put the \" back.
        "referer": referer.replace(QUOTE, '\\"'),
        "user_agent": user_agent.replace(QUOTE, '\\"'),
    }




# ==============================================================
# FORMAT - apache_error (Apache's own format (not a standard))
# ==============================================================
def apache_error(line):
    # https://httpd.apache.org/docs/2.4/logs.html - (Error Log) Describes the line
    # https://httpd.apache.org/docs/2.4/mod/core.html#errorlogformat  (ErrorLogFormat) Describes the format (ErrorLogFormat Directive)
    # Example:  [Wed Jan 01 12:04:51.225311 2026] [mpm_prefork:notice] [pid 731] AH00163: Apache/2.4.62 configured
    # Threaded: [Fri Sep 09 10:42:29.902022 2011] [core:error] [pid 35708:tid 4328636416] [client 72.15.99.187:51234] AH00124: Request exceeded the limit
    # Splitting on "] " 3 times gives 4 parts
    time_part, level_part, pid_part, message = line.split("] ", 3)
    if not time_part.startswith("[") or not level_part.startswith("["):
        raise ValueError("not the Apache error format")

    #We are removing the first [ and then splitting level_part by : 1 time 
    component, level = level_part[1:].split(":", 1)         # mpm_prefork, notice

    #pid_part is "[pid 731" or, when Apache uses threads, "[pid 732:tid 140234"
    #Splitting by space: index 1 is "731" or "732:tid", so we cut it on : and take the first part.
    #int() makes sure it is a number, otherwise ValueError.
    pid_words = pid_part.split()
    pid = int(pid_words[1].split(":")[0])
    extra = {"component": component}                        #creating a extra dictionary
    if len(pid_words) == 3:
        extra["tid"] = pid_words[2]                         # the thread id, only with threads and adding an entry to the extra dictionary

    # Some error lines do not contain a client IP
    #For example: [Wed Jan 01 12:10:03.123456 2026] [authz_core:error] [pid 732] [client 203.0.113.7:51234] AH01630: client denied by server configuration: /var/www/html/admin
    ip = ""
    port = 0
    if message.startswith("[client "):
        client, message = message.split("] ", 1)
        address = client.split()[1]                         # 203.0.113.7:51234  or  ::1:58619
        if ":" in address:
            ip, port_text = address.rsplit(":", 1)          # cut from the right, so only the port is removed
            port = int(port_text)
        else:
            ip = address                                    # an address without a port


    # A threaded Apache adds the referer at the end of the message: "..., referer: http://example.com/"
    # rsplit cuts from the right, so only the last ", referer" is used. lstrip removes the ": " in front of the url.
    referer = ""
    if ", referer" in message:
        message, referer = message.rsplit(", referer", 1)
        referer = referer.lstrip(": ")


    # Give the line a more useful event name
    # This just gives event a more useful message
    event = "apache_message"
    if "client denied" in message:
        event = "access_denied"
    elif "File does not exist" in message:
        event = "file_not_found"
    elif "mpm_" in component:
        event = "service_event"                             # Apache started or restarted

    #Returning the log fields
    return {
        #here we only need to remove the first [ 
        "time_text": time_part[1:],                         # Wed Jan 01 12:04:51.225311 2026
        "time_pattern": "%a %b %d %H:%M:%S.%f %Y",
        "ip": ip,
        "username": "",
        "host": "",
        "event": event,
        "result": level,
        "severity": level,
        "message": f"{component}: {message}",
        "port": port,
        "pid": pid,
        "referer": referer,
        "extra": extra,
    }



# ==============================================================
# FORMAT - rsyslog_file_format
# ==============================================================
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

def rsyslog_file_format(line):
    # https://docs.rsyslog.com/doc/reference/templates/templates-examples.html#ref-templates-examples
    # https://rsyslog.readthedocs.io/en/latest/reference/templates/templates-reserved-names.html
    # rsyslog file template:  %TIMESTAMP% %HOSTNAME% %syslogtag%%msg%
    # %TIMESTAMP% is written in one of two ways:
    #   traditional (RSYSLOG_TraditionalFileFormat):  Dec  9 15:48:01
    #   rfc3339     (RSYSLOG_FileFormat):             2026-12-09T15:48:01.123456+01:00

    # The first word of the log line shows which of the two ways the time is written
    first_word = line.split(maxsplit=1)[0]

    # rfc3339: starts with a year and has a "T" between the date and the clock
    if first_word[:4].isdigit() and "T" in first_word:
        # The time is one word, so 2 cuts give: time, host, and the rest of the line
        timestamp, host, rest = line.split(maxsplit=2)
        # Only the time pattern tells Python how to read the time later,
        # and it depends on whether the time has fractions of a second
        if "." in timestamp:
            time_pattern = "%Y-%m-%dT%H:%M:%S.%f%z"
        else:
            time_pattern = "%Y-%m-%dT%H:%M:%S%z"
    # traditional: the time is three words (month, day, clock)
    else:
        # 4 cuts give: month, day, clock, host, and the rest of the line
        month, day, clock, host, rest = line.split(maxsplit=4)
        # If the first word is not a month or the clock does not have 2 ":",
        # the line is not in this format, so we reject it
        if month not in MONTHS or clock.count(":") != 2:
            raise ValueError("the line does not start with a syslog time")
        # Put the three words back together as one time
        timestamp = f"{month} {day} {clock}"
        time_pattern = "%b %d %H:%M:%S"

    # rest = %syslogtag%%msg%   (for example  sshd[123]: Failed password ...)
    # Cut at the first ": ". Before it is the tag (service), after it is the message
    # We use _ for the things we dont use
    service, _, message = rest.partition(": ")
    # A tag never contains a space. If it does, or there is no message,
    # the line has no tag, so the whole rest is the message
    if " " in service or not message:
        service, message = "", rest
    # sshd[123] -> program is the part before "["
    program = service.split("[")[0]
    # sshd[123] -> the pid is the part between "[" and "]"
    pid_text = ""
    if "[" in service:
        pid_text = service.split("[")[1].rstrip("]")
    # Only digits can be a pid. If there is no pid, or it is not a number, it stays 0
    pid = 0
    if pid_text.isdigit():
        pid = int(pid_text)

    # Start values for the fields that only some messages have
    ip = ""
    username = ""
    port = 0
    command = ""
    event = "syslog_message"
    result = ""
    extra = {}

    # Text after " for " (for example "root from 10.0.0.5 port 22 ssh2"), empty if there is none
    after_for = ""
    if " for " in message:
        after_for = message.split(" for ", 1)[1]

    # SSH login: "Accepted password for root from 10.0.0.5 port 22 ssh2"
    #            "Failed password for root from 10.0.0.5 port 22 ssh2"
    if message.startswith(("Accepted ", "Failed ")) and " from " in after_for:
        event = "login"

        # Cut at " from ": the left side has the user, the right side has the address
        user_text, address_text = after_for.split(" from ", 1)
        user_words = user_text.split()
        address_words = address_text.split()

        # The user is the last word before "from" (skips "invalid user")
        if user_words:
            username = user_words[-1]
        # The ip is the first word after "from"
        if address_words:
            ip = address_words[0]

        # The port is the third word after "from" ("10.0.0.5 port 22"), if it is a number
        if len(address_words) >= 3 and address_words[2].isdigit():
            port = int(address_words[2])

        # The first word of the message is Accepted or Failed
        result = message.split()[0]
        # The second word is how the user logged in (password, publickey) - we add the login method to our extra dictionary
        extra["auth_method"] = message.split()[1]

    # sudo: "alex : TTY=pts/0 ; PWD=/home/alex ; USER=root ; COMMAND=/bin/ls"
    elif program == "sudo" and "TTY=" in message:
        # The user is the text before the first ":"
        username = message.split(":", 1)[0].strip() 
        event = "sudo"

        # The command is everything after "COMMAND="
        if "COMMAND=" in message:
            command = message.split("COMMAND=", 1)[1]

    # Session: "pam_unix(cron:session): session opened for user root(uid=0)"
    elif ("session opened" in message or "session closed" in message) and "for user " in message:
        # The user is the first word after "for user ", without "(uid=0)"
        username = message.split("for user ", 1)[1].split()[0].split("(")[0]
        # Sessions made by cron get their own event
        event = "session"
        if program == "CRON":
            event = "cron_session"

    # "Connection closed by authenticating user root 10.0.0.5 port 22 [preauth]"
    elif "Connection closed" in message and "user " in message:
        # The two words after "user " are the user and the ip
        words = message.split("user ", 1)[1].split()
        if len(words) >= 2:
            username = words[0] 
            ip = words[1]
        event = "ssh_connection"


    return {"time_text": timestamp, 
            "time_pattern": time_pattern,
            "ip": ip, "username": username, 
            "host": host, 
            "event": event, 
            "result": result,
            "message": message, 
            "port": port, 
            "program": program, 
            "pid": pid,
            "command": command, 
            "extra": extra}







# ---------------------------------------------------------------------------
# ADD MORE FORMATS HERE
#
# 1. Write a new function above, named after the format (for example json_lines).
#    It must return a dictionary with the same keys as the functions above,
#    and raise ValueError if the line does not fit.
# 2. Add the function name to the list below.
#
# parser.py checks every line against every format in this list.
# ---------------------------------------------------------------------------








# ==============================================================
# List of all formats
# ==============================================================
FORMATS = [
    common_log_format,
    apache_error,
    rsyslog_file_format,
]