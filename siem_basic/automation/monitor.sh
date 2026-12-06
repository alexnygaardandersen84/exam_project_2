#!/usr/bin/env bash
#
# monitor.sh - runs by itself (no user input) and watches the log files
#
# Every INTERVAL seconds it:
#   1. checks if the log files have changed
#   2. if they have: runs parser.py (logs -> database)
#   3. runs every rule in automation/rules/ against the database (this flags suspicious activity)
#   4. saves the alerts in alerts.jsonl (the API shows them on /alerts)
#   5. prints the alerts on the screen: severity, why, where and what to do
#
# Run it:   ./automation/monitor.sh            keeps running (stop with Ctrl+C - NOT Ctrl+Z, that only pauses it)
#           ./automation/monitor.sh --once     checks one time and stops
#
# It needs sqlite3 and jq:   sudo apt install sqlite3 jq

# Go to the project folder (one level up from automation/), so it works from anywhere
cd "$(dirname "$0")/.." || exit 1

LOG_DIR="logs"
DB_FILE="database/database.db"
ALERT_FILE="alerts.jsonl"
INTERVAL=30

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
ALERT_FORMAT='
def clean: gsub("[[:cntrl:]]"; "?");
def short(list):
    (list[:5] | map(tostring) | join(", "))
    + (if (list | length) > 5 then " (+" + ((list | length) - 5 | tostring) + " more)" else "" end);

sort_by({"high": 0, "medium": 1, "low": 2}[.severity // ""] // 3)
| .[]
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
| .[]
| clean
'

show_alerts() {
    local total high medium low
    total=$(wc -l < "$ALERT_FILE")
    high=$(grep -c '"severity":"high"' "$ALERT_FILE")
    medium=$(grep -c '"severity":"medium"' "$ALERT_FILE")
    low=$(grep -c '"severity":"low"' "$ALERT_FILE")

    echo "ALERTS: $total ($high high, $medium medium, $low low)"
    echo "Log folder: $PWD/$LOG_DIR"

    if [ "$total" -gt 0 ]; then
        jq -r -s "$ALERT_FORMAT" "$ALERT_FILE" || echo "Could not read $ALERT_FILE"
    fi
}

last_check=""

while true; do
    # A fingerprint of the log folder: file names + sizes + last changed time.
    # If a file is added or changed, the fingerprint changes.
    this_check=$(stat -c '%n %s %Y' "$LOG_DIR"/* 2> /dev/null | sha256sum)

    if [ "$this_check" != "$last_check" ]; then
        echo "$(date '+%H:%M:%S') Logs changed - running parser"
        python3 -m parsing.parser

        # Run every rule. Each one prints its alerts as JSON lines.
        # We write to a temporary file first, so the API never reads a half-finished file.
        # -readonly means the rules can read the database but never change it.
        rm -f "$ALERT_FILE.tmp"
        touch "$ALERT_FILE.tmp"
        for rule in automation/rules/*.sql; do
            sqlite3 -readonly "$DB_FILE" < "$rule" >> "$ALERT_FILE.tmp" || echo "Rule failed: $rule"
        done
        mv "$ALERT_FILE.tmp" "$ALERT_FILE"

        echo "$(date '+%H:%M:%S') Rules done"
        show_alerts
        last_check="$this_check"
    fi

    if [ "$1" = "--once" ]; then
        break
    fi
    sleep "$INTERVAL"
done
