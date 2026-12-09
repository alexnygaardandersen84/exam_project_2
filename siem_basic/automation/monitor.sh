#!/usr/bin/env bash
#
# monitor.sh - runs by itself (no user input) and watches the log files
#
# Every INTERVAL seconds it:
#   1. checks if the log files have changed
#   2. if they have: runs parser.py (logs -> database)
#   3. ALWAYS runs every rule in automation/rules/ against the database (this flags suspicious
#      activity). The API also saves rows in the database (login attempts), and they do not
#      change logs/, so the rules cannot wait for a change in logs/
#   4. saves the alerts in alerts.jsonl (the API shows them on /alerts)
#   5. prints the alerts when they are new or changed: severity, why, where and what to do
#
# Run it:   ./automation/monitor.sh            keeps running (stop with Ctrl+C - NOT Ctrl+Z, that only pauses it)
#           ./automation/monitor.sh --once     checks one time and stops
#
# It needs sqlite3 and jq:   sudo apt install sqlite3 jq

# Go to the project folder (one level up from automation/), so it works from anywhere
# $0 is the path of this script, dirname gives its folder, and /.. goes one level up.
# || exit 1 = stop the script if the cd did not work
cd "$(dirname "$0")/.." || exit 1

# The folder, the files and the time we work with
LOG_DIR="logs"
DB_FILE="database/database.db"
ALERT_FILE="alerts.jsonl"
INTERVAL=30                 # seconds between every check

# Check that the tools we need are installed
# command -v finds a program. ! = "not". > /dev/null hides the output.
# So the text is only printed, and the script only stops, when the program is NOT found.
if ! command -v sqlite3 > /dev/null; then
    echo "sqlite3 is missing. Install it with: sudo apt install sqlite3"
    exit 1
fi
if ! command -v jq > /dev/null; then
    echo "jq is missing. Install it with: sudo apt install jq"
    exit 1
fi

# How the alerts are printed. jq reads the JSON alerts and builds the text.
#   sort_by  puts the most serious alerts first
#   short()  shows the first 5 items of a list and "(+N more)" if there are more
#   clean    replaces strange control characters from the logs with ?
#            (log data can contain anything, and it must not be able to mess up our screen)
#   //       means "or": the text after it is used when the field is missing in the alert
# The lines that start with # inside the text below are comments for jq, not part of the output.
ALERT_FORMAT='
# clean: every control character (for example a line break or an escape code) becomes a ?
def clean: gsub("[[:cntrl:]]"; "?");
# short(list): the first 5 items joined with commas, and "(+N more)" if the list is longer
def short(list):
    (list[:5] | map(tostring) | join(", "))
    + (if (list | length) > 5 then " (+" + ((list | length) - 5 | tostring) + " more)" else "" end);

# Sort the alerts: high = 0, medium = 1, low = 2, anything else = 3 (so it comes last)
sort_by({"high": 0, "medium": 1, "low": 2}[.severity // ""] // 3)
# Take one alert at a time
| .[]
# Build a list of text lines for this alert
| [
    "",
    "[" + ((.severity // "?") | ascii_upcase) + "] " + (.rule // "?"),
    "  Why:     " + (.reason // "-"),
    "  IP:      " + (.ip // "-"),
    "  When:    " + (.first_seen // "-") + " to " + (.last_seen // "-") + " UTC (log lines: " + (.count | tostring) + ")",
    "  Where:   " + short(.locations // []),
    "  Action:  " + (.action // "-"),
    "  Log ids: " + short(.log_ids // []) + "   (details: GET /logs/" + ((.log_ids[0] // "?") | tostring) + ")"
  ]
# Take one text line at a time, clean it, and print it
| .[]
| clean
'

# Prints a short summary and then every alert
show_alerts() {
    # local = the variables only exist inside this function
    local total high medium low
    # Every alert is ONE line in the file, so the number of lines is the number of alerts.
    # < file gives wc the file as input, so it only prints the number (not the file name).
    total=$(wc -l < "$ALERT_FILE")
    # grep -c counts the lines that contain the text. The alerts are written without spaces,
    # so "severity":"high" matches exactly.
    high=$(grep -c '"severity":"high"' "$ALERT_FILE")
    medium=$(grep -c '"severity":"medium"' "$ALERT_FILE")
    low=$(grep -c '"severity":"low"' "$ALERT_FILE")

    echo "ALERTS: $total ($high high, $medium medium, $low low)"
    echo "Log folder: $PWD/$LOG_DIR"

    # -gt = greater than. Only print the alerts if there are any.
    if [ "$total" -gt 0 ]; then
        # -s (slurp) reads all the lines into one list. -r prints the text without quotes.
        jq -r -s "$ALERT_FORMAT" "$ALERT_FILE" || echo "Could not read $ALERT_FILE"
    fi
}

# What the folder and the alerts looked like the last time (empty the first time,
# so the first round always runs the parser and prints)
last_check=""
last_alerts=""

# Keeps going until the script is stopped (Ctrl+C) or it reaches break below
while true; do
    # A fingerprint of the log folder: file names + sizes + last changed time.
    # If a file is added or changed, the fingerprint changes.
    # stat -c '%n %s %Y' = name, size and time of the last change, for every file in logs/.
    # 2> /dev/null hides the error when the folder is empty. sha256sum makes ONE fingerprint of the list.
    this_check=$(stat -c '%n %s %Y' "$LOG_DIR"/* 2> /dev/null | sha256sum)

    # The parser only runs when logs/ has changed
    if [ "$this_check" != "$last_check" ]; then
        echo "$(date '+%H:%M:%S') Logs changed - running parser"
        python3 -m parsing.parser
        last_check="$this_check"
    fi

    # The rules run every time, because the API saves login attempts in the database too.
    # Each rule prints its alerts as JSON lines.
    # We write to a temporary file first, so the API never reads a half-finished file.
    # -readonly means the rules can read the database but never change it.
    # rm -f removes the old temporary file (no error if it is not there). touch makes a new empty one,
    # so the file exists even when no rule finds anything.
    rm -f "$ALERT_FILE.tmp"
    touch "$ALERT_FILE.tmp"
    # One round for every .sql file in the rules folder
    # < "$rule" gives sqlite3 the SQL in the file. >> adds the alerts to the end of the temporary file.
    # || echo = if the rule fails, print which one and go on with the next
    for rule in automation/rules/*.sql; do
        sqlite3 -readonly "$DB_FILE" < "$rule" >> "$ALERT_FILE.tmp" || echo "Rule failed: $rule"
    done
    # Replace the old alerts with the new ones in one step
    mv "$ALERT_FILE.tmp" "$ALERT_FILE"

    # Only print when the alerts are different from last time, so the screen is not
    # filled with the same text every 30 seconds
    this_alerts=$(sha256sum < "$ALERT_FILE")
    if [ "$this_alerts" != "$last_alerts" ]; then
        echo "$(date '+%H:%M:%S') Rules done"
        show_alerts
        last_alerts="$this_alerts"
    fi

    # $1 is the first word after the script name. With --once we stop after one round.
    if [ "$1" = "--once" ]; then
        break
    fi
    # Wait before the next round
    sleep "$INTERVAL"
done