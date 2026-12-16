#!/usr/bin/env bash
#
# monitor.sh - watches logs/ and runs SQL detection rules every 30 seconds.
#
# Usage:
#   ./automation/monitor.sh          (runs in a loop until Ctrl+C)
#   ./automation/monitor.sh --once   (runs one check and exits)

# Exit on error (-e), undefined variable (-u), or failed pipe (-o pipefail)
set -euo pipefail

# Find the project root folder (one level up from automation/)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

LOG_DIR="$SCRIPT_DIR/logs"
DB_FILE="$SCRIPT_DIR/database/database.db"
ALERT_FILE="$SCRIPT_DIR/alerts.jsonl"
INTERVAL=30

# Helper function: print an error message to stderr (>&2) and exit
fail() {
    printf 'Monitor failed: %s\n' "$*" >&2
    exit 1
}

# Helper function: check that a required Linux tool is installed
require_command() {
    local cmd="$1"
    command -v "$cmd" >/dev/null 2>&1 || fail "Missing required command: $cmd"
}

# Check that both sqlite3 and jq are installed before starting
check_tools() {
    require_command sqlite3
    require_command jq
    
    # Use python3 on Linux, or fall back to python on Windows (Git Bash)
    if command -v python3 >/dev/null 2>&1; then
        PYTHON="python3"
    elif command -v python >/dev/null 2>&1; then
        PYTHON="python"
    else
        fail "Missing required command: python"
    fi
}

# Read alerts.jsonl with jq (using -s to read all lines into one array)
show_alerts() {
    jq -s '
    {
        total_alerts: length,
        high:   (map(select(.severity == "high"))   | length),
        medium: (map(select(.severity == "medium")) | length),
        low:    (map(select(.severity == "low"))    | length),
        alerts: map({severity, rule, ip, count, reason, action})
    }
    ' "$ALERT_FILE"
}

main() {
    check_tools

    # Track the previous SHA-256 fingerprints so we only parse/print when something changed
    local last_log_state=""
    local last_alert_state=""
    local current_log_state=""
    local current_alert_state=""

    while true; do
        # create a fingerprint of logs/ (filename, size, and last modified timestamp)
        # "|| true" prevents set -e from stopping the script if logs/ is empty
        current_log_state="$(stat -c '%n %s %Y' "$LOG_DIR"/* 2>/dev/null | sha256sum || true)"

        # Only run parser.py if a file in logs/ was added or changed
        if [[ "$current_log_state" != "$last_log_state" ]]; then
            printf '[%s] Logs changed - running parser.py\n' "$(date '+%F %T')"
            "$PYTHON" -m parsing.parser
            last_log_state="$current_log_state"
        fi

        # Always run all SQL rules (because api.py saves API logins straight to database.db)
        # Write to a .tmp file first and move with mv -f (atomic write, like sentinel.sh)
        rm -f "$ALERT_FILE.tmp"
        touch "$ALERT_FILE.tmp"

        for rule in "$SCRIPT_DIR"/automation/rules/*.sql; do
            sqlite3 -readonly "$DB_FILE" < "$rule" >> "$ALERT_FILE.tmp" || fail "Rule failed: $rule"
        done

        mv -f "$ALERT_FILE.tmp" "$ALERT_FILE"

        # Only print alerts if alerts.jsonl changed since last check
        current_alert_state="$(sha256sum < "$ALERT_FILE")"
        if [[ "$current_alert_state" != "$last_alert_state" ]]; then
            printf '\n[%s] Alerts updated:\n' "$(date '+%F %T')"
            show_alerts
            last_alert_state="$current_alert_state"
        fi

        # Stop after one run if --once was passed as $1
        if [[ "${1:-}" == "--once" ]]; then
            break
        fi

        sleep "$INTERVAL"
    done
}

main "$@"