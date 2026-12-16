import hashlib                                    # creates a SHA-256 hash (fingerprint) for each log line
import sys                                        # reads extra arguments typed in the terminal
from datetime import datetime, timezone           # gets the current UTC time for ingest_time
from pathlib import Path                          # builds file and folder paths safely across operating systems

from parsing.formats import FORMATS               # list of (format_name, format_function) pairs from formats.py
from parsing.schema import normalize              # converts parsed fields into our standard 12-field dictionary
from parsing.database import connect, save_logs   # database functions from database.py

# Path to the logs/ folder (two levels up from parsing/parser.py, then into logs/)
LOG_DIR = Path(__file__).parent.parent / "logs"


def create_hash(text):
    """Return a SHA-256 fingerprint for one log line so duplicates can be detected later."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_line(line, format_name, format_function):
    """Run one format function on a line and normalize the fields into our standard schema."""
    parsed = format_function(line)
    return normalize(format_name, parsed)


def read_file(path, ingest_time):
    """Read a log file and accept it only if all lines share the same format."""
    logs = []            # stores all normalized log dictionaries for this file
    file_format = None   # remembers the format of the first valid line in this file
    line_number = 0      # keeps track of which line we are currently reading

    # Open the file and read it one line at a time (without loading the whole file into RAM)
    # Open the file using UTF-8 so special characters are read correctly.
    # errors="replace" swaps broken bytes with '?' so malformed log lines do not crash the program.
    with open(path, encoding="utf-8", errors="replace") as file:
        for raw_line in file:
            line_number += 1
            line = raw_line.strip()   # remove leading/trailing whitespace and line breaks
            if not line:
                continue              # skip blank lines

            # Test every format in FORMATS until one succeeds on this line
            matched_log = None
            matched_format = None
            for format_name, format_function in FORMATS:
                try:
                    matched_log = parse_line(line, format_name, format_function)
                    matched_format = format_name
                    break   # stop testing once a matching format is found
                except (ValueError, IndexError):
                    pass    # this format did not fit the line, so try the next one

            # If no format worked at all, stop immediately and reject the whole file
            if matched_format is None:
                return None, f"line {line_number} fits no format"

            # If this line has a different format than earlier lines, reject the whole file
            if file_format is not None and matched_format != file_format:
                return None, f"line {line_number} is {matched_format}, expected {file_format}"

            # Remember this format so the remaining lines can be checked against it
            file_format = matched_format

            # Add the 5 metadata fields about the file itself to the log dictionary
            matched_log["ingest_time"] = ingest_time
            matched_log["source_file"] = path.name
            matched_log["line_number"] = line_number
            matched_log["line_hash"] = create_hash(line)
            matched_log["raw_log"] = line
            logs.append(matched_log)

    # Reject the file if it contained no non-empty lines
    if not logs:
        return None, "empty file"

    # All lines matched the same format, so save the whole list to the database at once
    save_logs(logs)
    return file_format, len(logs)


def main():
    """Find log files and process them one by one."""
    # Check if you give one specific file path in the terminal (python -m parsing.parser path/to/file)
    if len(sys.argv) == 2:
        one_file = Path(sys.argv[1])
        if not one_file.is_file():
            sys.exit(f"File not found: {one_file}")
        paths = [one_file]
    else:
        # Else collect all normal files inside the logs/ folder (ignoring hidden files like .DS_Store)
        paths = []
        for path in sorted(LOG_DIR.iterdir()):
            #just making sure there are no hidding files being run
            if path.is_file() and not path.name.startswith("."):
                paths.append(path)

    # Make sure the database file and logs table exist before saving anything
    connect().close()

    # Create one shared local timestamp (with timezone offset, +0100) for when this parser run started
    ingest_time = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")

    # Process each log file and print whether it was accepted or rejected
    for path in paths:
        file_format, result = read_file(path, ingest_time)
        if file_format is None:
            print(f"{path.name}: REJECTED ({result})")
        else:
            print(f"{path.name}: {file_format} - {result} lines saved")


# Only run main() when this file is executed directly (not when imported by another file)
if __name__ == "__main__":
    main()