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
cd "$(dirname "$0")/.." || exit 1

DB="database/database.db"
ALERTS="alerts.jsonl"
BACKUPS="backups"

# --- check that the tools we need are installed ---
command -v sqlite3 >/dev/null || { echo "sqlite3 is missing:  sudo apt install sqlite3"; exit 1; }
command -v sha256sum >/dev/null || { echo "sha256sum is missing"; exit 1; }

# check_backup <folder> : returns 0 if every file matches its checksum
check_backup() {
    (cd "$1" && sha256sum --check --quiet checksums.sha256)
}

case "${1:-backup}" in

backup)
    [ -f "$DB" ] || { echo "No database to back up. Run parser.py first."; exit 1; }
    NAME="$(date +%Y-%m-%d_%H%M%S)"
    FOLDER="$BACKUPS/$NAME"
    mkdir -p "$FOLDER"

    # ".backup" is SQLite's own safe copy. A plain cp could copy a half-written database.
    sqlite3 "$DB" ".backup '$FOLDER/database.db'" || { echo "Backup of the database failed"; exit 1; }
    [ -f "$ALERTS" ] && cp "$ALERTS" "$FOLDER/alerts.jsonl"

    # Write the checksums. cd first so the file names in the list have no path.
    (cd "$FOLDER" && sha256sum * > checksums.sha256)
    echo "Backup made: $FOLDER"
    ;;

list)
    ls -1 "$BACKUPS" 2>/dev/null || echo "No backups yet."
    ;;

check)
    [ -d "$BACKUPS/$2" ] || { echo "Use:  ./automation/backup.sh check <name>   (see ./automation/backup.sh list)"; exit 1; }
    if check_backup "$BACKUPS/$2"; then echo "OK: the backup is intact."
    else echo "WARNING: the backup is damaged or has been changed!"; exit 1; fi
    ;;

restore)
    [ -d "$BACKUPS/$2" ] || { echo "Use:  ./automation/backup.sh restore <name>   (see ./automation/backup.sh list)"; exit 1; }
    # Never restore a backup that fails the check
    check_backup "$BACKUPS/$2" || { echo "WARNING: the backup is damaged or changed. Nothing restored."; exit 1; }

    # Save what we have now first, so the restore itself can be undone
    [ -f "$DB" ] && cp "$DB" "$DB.before_restore"
    mkdir -p "$(dirname "$DB")"
    cp "$BACKUPS/$2/database.db" "$DB"
    [ -f "$BACKUPS/$2/alerts.jsonl" ] && cp "$BACKUPS/$2/alerts.jsonl" "$ALERTS"
    echo "Restored from $2. (The old database was saved as $DB.before_restore)"
    echo "Stop monitor.sh and the API before a restore, and start them again after."
    ;;

*)
    echo "Use:  ./automation/backup.sh | list | check <name> | restore <name>"
    exit 1
    ;;
esac
