Start

monitor.sh takes a fingerprint of logs/ every 30 seconds. If logs/ has changed, it runs python3 -m parsing.parser.

Parsing

2. parser.py main() picks the files in logs/.

3. database.py connect() makes sure database.db and its tables exist. The logs table is built from FIELDS in schema.py.

4. parser.py read_file() is called once per file.

5. read_file takes each log line on its own and tries the functions in FORMATS in order. The first one that doesn't raise an error gives that line its format, and the loop stops (break) for that line. If none fits, the line is marked "fits no format".

6. formats.py runs the format function (common_log_format, apache_error or rsyslog_file_format). It returns the fields it found.

7. schema.py normalize() is called next, from parse_line.

8. log_time.py convert_time() is the first thing normalize does. It calls pick_year and offset_text inside.

9. schema.py create_outcome() runs later in normalize, which then returns the row.

10. After all log lines are read, read_file checks the whole file. If any log line fits no format, or the log lines don't all have the same format, the whole file is rejected and nothing is saved. If every log line has the same format, save_logs() saves all the rows.

Alerts

11. monitor.sh runs every .sql file in automation/rules/ against the database. This happens every round, even if logs/ did not change. The result goes to alerts.jsonl, and jq prints it.

API (runs separately, when someone calls it)

12. /login → api.py, then users.py, passwords.py and auth.py. This issues the token.

13. /logs → api.py, auth.py (viewer_access), then database.py get_logs().

14. /alerts → api.py, auth.py, then reads alerts.jsonl.

Before the API is used the first time, you run create_env.py and create_user.py once. config.py reads the .env file when the API starts.

The rule api_failed_logins.sql reads failed logins that the API saved in the database. That is why the rules run every round.