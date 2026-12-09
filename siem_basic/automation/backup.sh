#!/bin/bash
# Backup and restore of the database and the alerts.
#
#   ./automation/backup.sh                  make a backup
#   ./automation/backup.sh list             show the backups
#   ./automation/backup.sh check <name>     check that a backup is not damaged or changed
#   ./automation/backup.sh restore <name>   put a backup back (checks it first)
#
# Every backup is a folder in backups/ with a SHA-256 checksum of each file.
# The checksum is how we see if someone has changed the backup afterwards (integrity).
# A backup on the same disk is not enough. Also copy the backups/ folder to another disk or computer.

# Go to the project folder (one level up from automation/), so it works from anywhere
# $0 is the path of this script, dirname gives its folder, and /.. goes one level up.
# || exit 1 = stop the script if the cd did not work
cd "$(dirname "$0")/.." || exit 1

# The files and the folder we work with
DB="database/database.db"
ALERTS="alerts.jsonl"
BACKUPS="backups"

# --- check that the tools we need are installed ---
# command -v finds a program. >/dev/null hides the output, we only want to know if it was found.
# || { ... } runs only if it was NOT found: it prints how to install it and stops.
command -v sqlite3 >/dev/null || { echo "sqlite3 is missing:  sudo apt install sqlite3"; exit 1; }
command -v sha256sum >/dev/null || { echo "sha256sum is missing"; exit 1; }

# check_backup <folder> : returns 0 if every file matches its checksum
# $1 is the first word after the function name (the folder). The ( ) runs the cd in its own
# small shell, so our script stays in the project folder.
# sha256sum --check reads checksums.sha256, calculates every checksum again and compares.
# --quiet = print nothing for the files that are OK.
check_backup() {
    (cd "$1" && sha256sum --check --quiet checksums.sha256)
}

# ${1:-backup} = the first word after the script name, or "backup" if there is none
# case picks the branch that matches. Every branch ends with ;;
case "${1:-backup}" in

backup)
    # -f = the file exists. If it does not, print how to make it and stop.
    [ -f "$DB" ] || { echo "No database to back up. Run first:  python3 -m parsing.parser"; exit 1; }
    # The name of the backup is the date and time, for example 2026-12-09_180700
    NAME="$(date +%Y-%m-%d_%H%M%S)"
    FOLDER="$BACKUPS/$NAME"
    # -p = make the folder (also the folders above it), and no error if it already exists
    mkdir -p "$FOLDER"

    # ".backup" is SQLite's own safe copy. A plain cp could copy a half-written database.
    sqlite3 "$DB" ".backup '$FOLDER/database.db'" || { echo "Backup of the database failed"; exit 1; }
    # && = only copy if the alerts file exists (it does not before monitor.sh has run)
    [ -f "$ALERTS" ] && cp "$ALERTS" "$FOLDER/alerts.jsonl"

    # Write the checksums. cd first so the file names in the list have no path.
    # * = every file in the folder. > writes the list to checksums.sha256.
    (cd "$FOLDER" && sha256sum * > checksums.sha256)
    echo "Backup made: $FOLDER"
    ;;

list)
    # ls -1 = one name on each line. 2>/dev/null hides the error if the folder does not exist.
    ls -1 "$BACKUPS" 2>/dev/null || echo "No backups yet."
    ;;

check)
    # $2 is the second word after the script name = the name of the backup
    # -d = the folder exists
    [ -d "$BACKUPS/$2" ] || { echo "Use:  ./automation/backup.sh check <name>   (see ./automation/backup.sh list)"; exit 1; }
    # exit 1 tells whoever ran the script that the check failed
    if check_backup "$BACKUPS/$2"; then echo "OK: the backup is intact."
    else echo "WARNING: the backup is damaged or has been changed!"; exit 1; fi
    ;;

restore)
    [ -d "$BACKUPS/$2" ] || { echo "Use:  ./automation/backup.sh restore <name>   (see ./automation/backup.sh list)"; exit 1; }
    # Never restore a backup that fails the check
    check_backup "$BACKUPS/$2" || { echo "WARNING: the backup is damaged or changed. Nothing restored."; exit 1; }

    # Save what we have now first, so the restore itself can be undone
    [ -f "$DB" ] && cp "$DB" "$DB.before_restore"
    # dirname gives the folder of the database file (database/). Make it if it is missing.
    mkdir -p "$(dirname "$DB")"
    # Copy the backup back to where the files belong
    cp "$BACKUPS/$2/database.db" "$DB"
    [ -f "$BACKUPS/$2/alerts.jsonl" ] && cp "$BACKUPS/$2/alerts.jsonl" "$ALERTS"
    echo "Restored from $2. (The old database was saved as $DB.before_restore)"
    echo "Stop monitor.sh and the API before a restore, and start them again after."
    ;;

# * = anything else that was written after the script name
*)
    echo "Use:  ./automation/backup.sh | list | check <name> | restore <name>"
    exit 1
    ;;
esac