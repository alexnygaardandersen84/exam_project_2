#import liberies
from datetime import datetime  #formats time
from pathlib import Path       #used for finding paths
from database import save_logs #import function from database.py

# Paths
LOG_DIR = Path(__file__).parent / "logs"


"""
This .py file reads the individual log files and filters them

1. Opens our log files
2. Reads them line by line 
3. Makes a combined datastructure
5. Sends the result back to our database

"""

# Log filters:

"""
#Our Schema for all files
- PID
- Timestamp
- Source
- IP
- Username
- Host
- Event
- Result
- Message
- Raw_log
"""

# Apache access
def parse_access(line):
    # Example: 192.0.2.15 - - [01/Jan/2026:07:16:01 +0100] "GET / HTTP/1.1" 200 5123
    # Splits each line in 3 sections
    before, mid, after = line.split('"', 2)                 #Only allowed to split by " - 2 times

    # Saves log data in variables - Field extraction
    ip = before.split()[0]                                      #Takes index 0 in before
    timestamp = before.split("[")[1].split("]")[0]              #Takes index 1 in before and removes ]
    method, path, protocol = mid.split()                        #Splits on whitespace in mid
    status = int(after.split()[0])                              #Takes index 0 in after
    size = int(after.split()[1])                                #Takes index 1 in after

    #If statement that checks status
    #https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status
    if 100 <= status < 200:
        result = "Informational responses"
    elif 200 <= status < 300:
        result = "Successful responses"
    elif 300 <= status < 400:
        result = "Redirection messages"
    elif 400 <= status < 500:
        result = "Client error responses"
    elif 500 <= status < 600:
        result = "Server error responses"
    else:
        result = "other"

    return {
        # Returns normalized directory log data - Data normalization
        # It is normalized because we convert different log formats into one consistent data structure
        # This allows us to store, search and compare different log types consistently
        #strptime() — String Parse Time: converts a string into a datetime object.(Input format)
        #strftime() — String Format Time: converts a datetime object into a formatted string. (Output format)
        "timestamp": datetime.strptime(timestamp, "%d/%b/%Y:%H:%M:%S %z").strftime("%Y-%m-%d %H:%M:%S"),
        "source": "apache_access",
        "ip": ip,
        "username": "",
        "host": "",
        "event": "http_request",
        "result": result,
        "message": f"{method} {path} {protocol} - HTTP {status} {size}"
    }


#Apache error
def parse_error(line):
    # Example: [Wed Jan 01 12:04:51.225311 2026] [mpm_prefork:notice] [pid 731] AH00163: Apache/2.4.62 configured -- resuming normal operations
    # Splitting based on ], doing this 3 times which splits it in 4 brackets
    timestamp, level_text, pid_text, message = line.split("] ", 3)
    
    timestamp = timestamp.lstrip("[")                           # Removing [ 
    pid_text = pid_text.lstrip("[")                             # Removing [
    component, level = level_text.lstrip("[").split(":", 1)

    ip = ""
    # Some error logs do not contain a client IP.
    if message.startswith("[client "):
        client, message = message.split("] ", 1)
        ip = client.split()[1].rsplit(":", 1)[0]

    return {
        "timestamp": datetime.strptime(timestamp, "%a %b %d %H:%M:%S.%f %Y").strftime("%Y-%m-%d %H:%M:%S"),
        "source": "apache_error",
        "ip": ip,
        "username": "",
        "host": "",
        "event": "apache_message",
        "result": level,
        "message": f"{component}: {message}"
    }

#Debian auth
def parse_auth(line):
    # Example: Jan 01 07:15:22 web01 sshd[1042]: Accepted publickey for admin from 192.0.2.15 port 51922 ssh2
    # The first three words are the timestamp, followed by the host.
    month, day, clock, host, rest = line.split(maxsplit=4)
    timestamp = month + " " + day + " " + clock
    service, message = rest.split(": ", 1)                  #Splitting 1 time by : 
    ip = ""
    username = ""
    event = "auth_activity"
    result = "info"

    # Classify authentication events and extract relevant fields
    if message.startswith("Accepted ") or message.startswith("Failed "):
       
        login = message.split(" for ", 1)[1]
        user_text, address_text = login.split(" from ", 1)
        username = user_text.split()[-1]
        ip = address_text.split()[0]
        event = "login"

        if message.startswith("Accepted "):
            result = "success"
        else:
            result = "failure"

    elif service == "sudo":
        username = message.split(":", 1)[0].strip()
        event = "sudo"

    elif "session opened" in message or "session closed" in message:
        user_text = message.split("for user ", 1)[1]
        username = user_text.split()[0].split("(")[0]
        event = "session"

    elif "Connection closed" in message and "user " in message:
        words = message.split("user ", 1)[1].split()
        username = words[0]
        ip = words[1]
        event = "ssh_connection"

    return {
        "timestamp": datetime.strptime("2026 " + timestamp, "%Y %b %d %H:%M:%S").strftime("%Y-%m-%d %H:%M:%S"),
        "source": "debian_auth",
        "ip": ip,
        "username": username,
        "host": host,
        "event": event,
        "result": result,
        "message": message
    }


# Reading files - line by line
def read_file(filename, parser):
    logs = []
    with open(LOG_DIR / filename, encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue

            try:
             #   #Parser får sine argumenter fra main()
                log = parser(line) 
            #except (ValueError, IndexError):
             #   log = None

            except (ValueError, IndexError) as e:
                print(f"Error: {e}")
                log = None
            
            if log is None:
                print(f"Skipped invalid line: {line}")
                continue
            
            log["raw_log"] = line

            #Append lines to log
            logs.append(log)

    return logs


def main():
    #/TODO: This is going to save it in ram, which is not good, we need to change this
    logs = []
    logs.extend(read_file("Apache access.log.txt", parse_access))
    logs.extend(read_file("Apache error.log.txt", parse_error))
    logs.extend(read_file("Debian auth.log.txt", parse_auth))
    save_logs(logs)
    print(f"Saved {len(logs)} logs to database.db")


#We are making sure that main only runs one time - main guard
if __name__ == "__main__":
    main()
