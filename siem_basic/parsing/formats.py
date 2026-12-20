"""
common_log_format - parses a single Apache access log line (Common Log Format).

Splits the line by quotation marks (") and spaces to extract the IP address,
timestamp, HTTP request (method, path, protocol), status code, and response size.
Returns a dictionary of extracted fields, or raises ValueError/IndexError if the
line does not match the expected format.

Reference: https://httpd.apache.org/docs/2.4/logs.html#common

Time: [day/month/year:hour:minute:second zone]
day = 2*digit
month = 3*letter
year = 4*digit
hour = 2*digit
minute = 2*digit
second = 2*digit
zone = (`+' | `-') 4*digit
"""
#Apache Access (Common Log Format): 192.0.2.15 - - [01/Jan/2026...] "GET / HTTP/1.1" 200 5123 (starter med en IP-adresse og bruger ")
def common_log_format(line):
    # Example line:
    # 192.0.2.15 - - [01/Jan/2026:07:16:01 +0100] "GET / HTTP/1.1" 200 5123

    # Split the line by quotation marks (")
    parts = line.split('"')
    if len(parts) < 3:
        raise ValueError("Not an Apache access log")

    before = parts[0]   # '192.0.2.15 - - [01/Jan/2026:07:16:01 +0100] '
    mid = parts[1]      # 'GET / HTTP/1.1'
    after = parts[2]    # ' 200 5123'

    # Extract IP, user, and timestamp from the first part
    before_words = before.split()
    ip = before_words[0]
    user = before_words[2]
    if user == "-":
        user = ""

    # The timestamp is split into two words because of the space before +0100
    time_text = before_words[3] + " " + before_words[4]
    if not (time_text.startswith("[") and time_text.endswith("]")):
        raise ValueError("Time is not inside [ ]")
    time_text = time_text[1:-1]  # Remove [ and ]

    # Extract method, path, and protocol from the middle part ('GET / HTTP/1.1')
    request_words = mid.split()
    method = request_words[0]
    path = request_words[1]
    protocol = request_words[2]

    # Extract status code and size from the last part ('200 5123')
    after_words = after.split()
    status = int(after_words[0])
    size = after_words[1]

    # Return as a dictionary matching schema.py
    return {
        "time_text": time_text,
        "time_pattern": "%d/%b/%Y:%H:%M:%S %z",
        "ip": ip,
        "username": user,
        "host": "",
        "event": "http_request",
        "result": str(status),
        "message": f"{mid} - HTTP {status} {size}",
        "method": method,
        "path": path,
        "protocol": protocol,
        "status": status,
        "referer": "",
        "user_agent": "",
    }


"""
apache_error - parses a single Apache error log line.

Splits the line by "] " to separate timestamp, error level, process ID (pid),
and the message. Also extracts the client IP and port if "[client ...]" is present.
Returns a dictionary of extracted fields, or raises ValueError/IndexError if the
line does not match the expected format.

Reference: https://httpd.apache.org/docs/2.4/logs.html#errorlog
"""
#Apache Error (Error Log Format): [Fri Jan 03...] [core:error] [pid 901] File does not exist (starter med [ og bruger ] )
def apache_error_format(line):
    # Example line:
    # [Fri Jan 03 03:42:03.778845 2026] [core:error] [pid 901] [client 203.0.113.42:41422] File does not exist...

    # Split the line by "] " into 4 parts: time, level, pid, and message
    parts = line.split("] ", 3)
    if len(parts) < 4:
        raise ValueError("Not an Apache error log")

    time_part = parts[0]    # '[Fri Jan 03 03:42:03.778845 2026'
    level_part = parts[1]   # '[core:error'
    pid_part = parts[2]     # '[pid 901'
    message = parts[3]      # '[client 203.0.113.42:41422] File does not exist...'

    if not time_part.startswith("[") or not level_part.startswith("["):
        raise ValueError("Not an Apache error log")

    # Extract time, level, and pid
    time_text = time_part[1:]                       # Remove '['
    component, level = level_part[1:].split(":")    # e.g. 'core' and 'error'
    pid = int(pid_part.split()[1])                  # '[pid 901' -> 901

    # Check if the message starts with '[client IP:port] '
    ip = ""
    port = 0
    if message.startswith("[client "):
        client_part, message = message.split("] ", 1)
        address = client_part.split()[1]            # '203.0.113.42:41422'
        ip, port_text = address.split(":")
        port = int(port_text)

    # Give common security errors a clear event name
    event = "apache_message"
    if "client denied" in message:
        event = "access_denied"
    elif "File does not exist" in message:
        event = "file_not_found"

    # Return as a dictionary matching schema.py
    return {
        "time_text": time_text,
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
        "referer": "",
        "extra": {"component": component},
    }



"""
rsyslog_file_format - parses a single Debian auth.log (syslog) line.

Splits the line by spaces and ": " to extract timestamp, hostname, program name,
process ID (pid), and the log message. Also extracts username, IP address, port,
and commands for SSH logins and sudo events.

Reference: https://datatracker.ietf.org/doc/html/rfc3164
"""
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

def syslog_debian_format(line):
    # Example line:
    # Jan 02 02:11:47 web01 sshd[2120]: Failed password for invalid user test from 198.51.100.44 port 34712 ssh2

    # Splitting by spaces to get month, day, clock, and host
    words = line.split()
    if len(words) < 5:
        raise ValueError("Not a Debian auth log")

    month = words[0]    # 'Jan'
    day = words[1]      # '02'
    clock = words[2]    # '02:11:47'
    host = words[3]     # 'web01'

    if month not in MONTHS or clock.count(":") != 2:
        raise ValueError("Not a Debian auth log")

    # Splitting at ": " to separate the program from the message
    rest = line.split(host + " ", 1)[1]
    if ": " not in rest:
        raise ValueError("Missing ': ' in syslog line")

    service, message = rest.split(": ", 1)
    program = service.split("[")[0]     # 'sshd' (or 'sudo')

    # Extracting user and IP if it is an SSH login attempt
    ip = ""
    username = ""
    event = "syslog_message"
    result = ""

    if (message.startswith("Accepted ") or message.startswith("Failed ")) and " from " in message:
        event = "login"
        result = message.split()[0]                             # 'Failed' or 'Accepted'
        after_for = message.split(" for ", 1)[1]                # 'invalid user test from 198.51.100.44 ...'
        user_part, address_part = after_for.split(" from ", 1)  # user_part = 'invalid user test', address_part = '198.51.100.44 port 34712 ssh2'
        username = user_part.split()[-1]                        # 'test'
        ip = address_part.split()[0]                            # '198.51.100.44'

    # 4. Return as a dictionary matching schema.py
    return {
        "time_text": f"{month} {day} {clock}",
        "time_pattern": "%b %d %H:%M:%S",
        "ip": ip,
        "username": username,
        "host": host,
        "event": event,
        "result": result,
        "message": message,
        "port": 0,
        "program": program,
        "pid": 0,
        "command": "",
        "extra": {},
    }




# ------------------------------------------------------------------------------------
# ADD MORE FORMATS HERE
# ------------------------------------------------------------------------------------






# List of (format_name, format_function)
FORMATS = [
    ("apache_access", common_log_format),
    ("apache_error", apache_error_format),
    ("debian_auth", syslog_debian_format),
]