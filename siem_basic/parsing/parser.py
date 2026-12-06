#import liberies
import hashlib                  #makes the hash (fingerprint) of every line
from datetime import datetime, timezone
from pathlib import Path        #used for finding paths

from parsing.formats import FORMATS     #the list of log formats
from parsing.normalized import normalize
from parsing.database import connect, save_logs, save_rejected

# Paths
LOG_DIR = Path(__file__).parent.parent / "logs"   # .parent = parsing/   .parent.parent = siem_basic/

"""
This .py file is our main file. It reads the log files and saves them in the database

For every file in the logs folder:
1. Find out which format the file has (look at the first lines)
2. Read the file line by line
3. Every line is sent through:
      formats.py      finds the fields in the line
      normalized.py   converts them to our schema (it uses log_time.py for the time)
4. A line that does not fit is NOT thrown away. It is saved in the table rejected_lines
5. Save in the database

Run (from the siem_basic folder):  python -m parsing.parser
Running it again does not make duplicates.
"""

SAMPLE_SIZE = 20        # how many lines we look at to find the format
MATCH_RATIO = 0.8       # 80% of them must fit, so one odd line does not confuse us
BATCH_SIZE = 1000       # save every 1000 lines, so we do not keep everything in RAM


# A hash is a fingerprint of the line. If the line is changed, the hash is different.
def make_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# Sends ONE line through the format function and then normalize
# Raises ValueError/IndexError if the line does not fit the format
def parse_line(line, format_function):
    parsed = format_function(line)                          # formats.py
    return normalize(format_function.__name__, parsed)      # normalized.py


# Format detection: tries every format on the first lines of the file
# The first format that fits (at least 80% of the lines) wins
def detect_format(path):
    sample = []
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            line = line.strip()
            if line:
                sample.append(line)
            if len(sample) == SAMPLE_SIZE:
                break

    if not sample:
        return None

    for format_function in FORMATS:
        fits = 0
        for line in sample:
            try:
                parse_line(line, format_function)
                fits += 1
            except (ValueError, IndexError):
                pass
        if fits / len(sample) >= MATCH_RATIO:
            return format_function

    return None     # Unknown format is a valid answer


# Reading one file - line by line
# Returns (number of lines parsed, number of lines rejected)
def read_file(path, format_function, ingest_time):
    logs = []
    rejected = []
    parsed_count = 0

    with open(path, encoding="utf-8", errors="replace") as file:
        for line_number, line in enumerate(file, start=1):
            line = line.strip()
            if not line:
                continue

            try:
                log = parse_line(line, format_function)
            except (ValueError, IndexError) as error:
                # Saved as evidence - never silently thrown away
                rejected.append({
                    "ingest_time": ingest_time,
                    "source_file": path.name,
                    "line_number": line_number,
                    "line_hash": make_hash(line),
                    "reason": f"{format_function.__name__}: {error}",
                    "raw_line": line[:2000],            #cut very long lines
                })
                continue

            # The fields that come from the file and not from the line itself
            log["ingest_time"] = ingest_time
            log["source_file"] = path.name
            log["line_number"] = line_number
            log["line_hash"] = make_hash(line)
            log["raw_log"] = line

            logs.append(log)
            parsed_count += 1

            if len(logs) == BATCH_SIZE:
                save_logs(logs)
                logs = []

    save_logs(logs)             #the rest
    save_rejected(rejected)
    return parsed_count, len(rejected)


def main():
    if not LOG_DIR.is_dir():
        print(f"Log folder not found: {LOG_DIR}")
        return

    # Makes sure the database and the tables exist, even if there are no log files yet
    connect().close()

    # The time WE read the logs (not the time the events happened)
    ingest_time = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    print(f"Reading logs from: {LOG_DIR}")

    total_parsed = 0
    total_rejected = 0
    files_found = 0

    for path in sorted(LOG_DIR.iterdir()):
        if not path.is_file() or path.name.startswith("."):
            continue
        files_found += 1

        format_function = detect_format(path)
        if format_function is None:
            print(f"{path.name}: unknown format - skipped")
            save_rejected([{
                "ingest_time": ingest_time,
                "source_file": path.name,
                "line_number": 0,
                "line_hash": make_hash(path.name),
                "reason": "unknown format - no format in formats.py fits this file",
                "raw_line": "",
            }])
            continue

        parsed, rejected = read_file(path, format_function, ingest_time)
        total_parsed += parsed
        total_rejected += rejected
        print(f"{path.name}: {format_function.__name__} - {parsed} parsed, {rejected} rejected")

    if files_found == 0:
        print("No log files found in that folder. Put your log files in it and run again.")
    print(f"Done: {total_parsed} lines parsed, {total_rejected} rejected")


#We are making sure that main only runs one time - main guard
if __name__ == "__main__":
    main()
