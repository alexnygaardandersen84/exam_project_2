-- RULE: repeated_failed_logins          SEVERITY: high
--
-- The question this rule asks the database:
--   "Which IP addresses failed to log in 2 or more times?"
--
-- Every rule is built the same way, so you can copy this file to make a new rule:
--   WHERE  picks the log lines we care about
--   GROUP BY ip + HAVING  only keeps the IP addresses with enough hits (the threshold)
--   json_object(...)  writes ONE alert as a line of JSON (monitor.sh collects them)
--
-- Every alert has these fields:
--   rule, severity   which rule, and how serious
--   reason           WHY it was flagged, with the numbers (built from the data)
--   action           what an analyst should do about it
--   ip, count        who, and how many log lines
--   first_seen, last_seen   when (UTC)
--   log_ids          the ids of the logs that triggered it  (see GET /logs/{id})
--   locations        file:line for every log that triggered it
--
-- The threshold is 2 so your small sample logs show something.
-- With real logs you would use a higher number, for example 5.

-- json_object() builds the alert as JSON. monitor.sh saves it in alerts.jsonl.
-- The rule gives one alert for each IP address (see GROUP BY at the bottom).
SELECT json_object(
    'rule', 'repeated_failed_logins',
    'severity', 'high',

    -- || joins text together. COUNT(*) is the number of failed logins from this IP.
    -- group_concat(DISTINCT username) puts every different username that was tried into one text.
    'reason', COUNT(*) || ' failed logins from ' || ip
              || ' (usernames tried: ' || group_concat(DISTINCT username) || ')',
    'action', 'Check if this IP also logged in successfully, and consider blocking it',
    'ip', ip,
    'count', COUNT(*),

    -- The time of the first and the last failed login from this IP
    'first_seen', MIN(timestamp),
    'last_seen', MAX(timestamp),

    -- json_group_array() makes a list of all the ids
    'log_ids', json(json_group_array(id)),   -- json() makes it a real list, not text

    -- The file and the line number of every log line, for example auth.log:3
    'locations', json(json_group_array(source_file || ':' || line_number))
)
FROM logs

-- Only logins (event 'login' is SSH, not the API) that failed, and only lines that have an ip
WHERE event = 'login' AND outcome = 'failure' AND ip <> ''

-- Put all the lines from the same ip together, so we get one alert for each ip
GROUP BY ip

-- HAVING is like WHERE, but it checks the groups. Only IPs with 2 or more failures are kept (the threshold).
HAVING COUNT(*) >= 2;