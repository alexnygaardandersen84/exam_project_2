#import liberies
import hashlib                  #makes the hash (fingerprint) of every line
import sys                      #sys.argv = what we write after the command
from datetime import datetime, timezone
from pathlib import Path        #used for finding paths

from parsing.formats import FORMATS     #the list of log formats
from parsing.schema import normalize
from parsing.database import connect, save_logs

# Paths
LOG_DIR = Path(__file__).parent.parent / "logs"   # .parent = parsing/   .parent.parent = siem_basic/

"""
This .py file is our main file. It reads the log files and saves them in the database

Run (from the siem_basic folder):
  python -m parsing.parser                            all files in logs/
  python -m parsing.parser logs/auth.log.txt          only that file
Running it again does not make duplicates.
"""

# ==============================================================
# make_hash - makes the fingerprint (SHA-256) of a text
# ==============================================================
"""
A hash is a fingerprint of the line. If the line is changed, the hash is different.
It takes a text and gives back its fingerprint, a hash. It does this in three steps, from the inside out:
text.encode("utf-8"): Turns the text into bytes. A hash function works on bytes and not on text, so the text must be converted first
hashlib.sha256(...): Runs the SHA-256 hash function on those bytes
.hexdigest(): Gives the result as a text of 64 characters (numbers and the letters a to f), so it is easy to save and print

The same text always gives the same hash, and if one letter in the text changes, the whole hash looks completely different. 
You cannot get the text back from the hash.

Where it is used. 
In the last loop of read_file, log["line_hash"] = make_hash(line) saves the fingerprint of every line. 
Together with the file name and the line number, it makes each row unique, so reading the same file twice does not create duplicates. 
It also shows if a line was changed afterwards, because the hash would no longer match.
"""
def create_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()




# ==============================================================
# parse_line - checks ONE line against ONE format and converts it to our schema
# ==============================================================
"""
Sends ONE line through the format function and then normalize
Raises ValueError/IndexError if the line does not fit the format
"""
def parse_line(line, format_function):
    #format_function, becomes a function because we pass a funciton from format.py to it
    parsed = format_function(line)                          # formats.py
    return normalize(format_function.__name__, parsed)      # schema.py



# ==============================================================
# read_file - reads ONE file and decides if it is accepted
# ==============================================================
"""
ingest_time - so every line gets the time of when we read the log
Reading one file - once, line by line
Returns (name of the file's format, number of lines saved, None)
or (None, 0, problem) if the file was rejected.
problem = (the reason, a list of (line_number, note, line) that show why)
"""
def read_file(path, ingest_time):
    rows = []                   # one entry per line: (line_number, line, parsed row)
    rejected_lines = []                  # the lines that show why the file is rejected
    previous_format = None      # the format of the line before line_format

    with open(path, encoding="utf-8", errors="replace") as file:
        for line_number, line in enumerate(file, start=1):
            line = line.strip()
            if not line:
                continue

            # Which format is THIS line? 
            line_format = None
            for format_function in FORMATS:
                try:
                    #we are running each line and each format function call together
                    log = parse_line(line, format_function)

                    #Getting the name of the format of the line
                    line_format = format_function.__name__

                    #if the format does not match it raises and ValueError, so it pass and the loop starts again with a new format
                    #if the format is found, line_format gets its name and break means it does not check the last formats. 
                    break
                except (ValueError, IndexError):
                    pass

            #If the line does not get a format, which means its been rejected, we append it to the list called rejected_lines
            if line_format is None:
                rejected_lines.append((line_number, "fits no format", line))
                continue

            #Here we are making comparing the previous line format with the "new" line format to check if they are the same
            if previous_format is not None and line_format != previous_format:
                rejected_lines.append((line_number, f"{line_format}, the line before was {previous_format}", line))

            #Saving each line in previous format
            previous_format = line_format

            #appending each line to rows 
            rows.append((line_number, line, log))

    #Just a safe check to see if there is anything in a file
    if not rows and not rejected_lines:
        return None, 0, ("empty file - no lines to read", [])

    # All the rejected lines are checked. The file must only have ONE format
    if rejected_lines:
        return None, 0, ("not every line is the same format", rejected_lines)

    # If each line has the same format, we add this extra information and save it in logs
    logs = []
    for line_number, line, log in rows:
        # This is data about the file and not what each fields of the log contains
        log["ingest_time"] = ingest_time
        log["source_file"] = path.name
        log["line_number"] = line_number
        log["line_hash"] = create_hash(line)
        log["raw_log"] = line
        logs.append(log)

    #Saving logs to database
    save_logs(logs)

    #If everything is accepted, this is what it returns
    return previous_format, len(logs), None





# ==============================================================
# Main - Calls the functions and starts the program
# ==============================================================
def main():
    # No argument = every file in logs/.  One argument = only that file.
    # sys.argv is the list of arguments you typed in the command line
    if len(sys.argv) > 2:
        sys.exit("Use:  python -m parsing.parser [path to one log file]")

    if len(sys.argv) == 2:
        one_file = Path(sys.argv[1])
        #Checks that the path really is a file. A typing mistake, or a folder name, fails here
        if not one_file.is_file():
            #If it is not a file, stop and say which one
            sys.exit(f"File not found: {one_file}")
        #Make a list with just that one file - this is what we check in our for loop below
        paths = [one_file]
        print(f"Reading: {one_file}")

    else:
        #LOG_DIR is the path to the logs folder. .is_dir() is True if that folder exists. 
        # so, if this folder does not exist print message and LOG_DIR path
        if not LOG_DIR.is_dir():
            print(f"Log folder not found: {LOG_DIR}")
            #Leaves main, which means it stops the program without doing anything
            return

        #This section is where we check files in /log folder. 
        #We are making sure, that it is not another folder or that it starts with . (hidden file)
        #We could put more checks here, to avoid other types of files to be read
        paths = []
        #iterdir() gives everything in the folder, one by one, files and subfolders. 
        # sorted puts them in alphabetical order, so the files are always read in the same order
        for path in sorted(LOG_DIR.iterdir()):
            if path.is_file() and not path.name.startswith("."):
                paths.append(path)
        print(f"Reading logs from: {LOG_DIR}")

    
    # Makes sure the database and the tables exist, even if there are no log files yet
    connect().close()

    # The time WE read the logs (not the time the events happened)
    ingest_time = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    #Counters for output message
    total_saved = 0
    rejected_files = 0

    #This is where we loop and start everything
    for path in paths:
        #We get a returned result that differs depending on the return statement from read_file and save it in 3 variables
        #file_format, saved_lines which checks if the lines was accepted, problem_message is error message if a line was not accepted
        file_format, saved_lines, problem_message = read_file(path, ingest_time)

        #If the file_format is None, which it will be if the file is rejected and returned 
        #We add 1 to our rejected_files counter
        #We also divide the problem_message variable in two and print the messsage
        if file_format is None:
            rejected_files += 1
            reason, rejected_lines = problem_message
            print(f"{path.name}: REJECTED - {reason}")

            #We are making sure, that if a very large file, where every line could be rejected, we only see a max of 20 lines
            for line_number, note, line in rejected_lines[:20]:         # at most 20 lines
                # {line!r} shows hidden characters as text, so a line can never mess with the screen
                # !r makes sure that the lines is being read in clear text and not executed to make sure nothing malicious will be read
                print(f"    line {line_number} ({note}): {line[:200]!r}")
            #Here we are just telling how many more lines that was rejected without showing them
            if len(rejected_lines) > 20:
                print(f"    ... and {len(rejected_lines) - 20} more")
            continue

        #Here we are counting the saved_lines if all the lines was accepted
        total_saved += saved_lines
        print(f"{path.name}: {file_format} - {saved_lines} lines saved")

    #If there are no files this will run
    if not paths:
        print("No log files found in that folder. Put your log files in it and run again.")

    #Message in the terminal if a line is saved or rejected
    print(f"Done: {total_saved} lines saved, {rejected_files} files rejected")


#We are making sure that main only runs one time - main guard
if __name__ == "__main__":
    main()
