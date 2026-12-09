-- RULE: access_denied                   SEVERITY: medium
--
-- The question: "Which IP addresses were denied access?"
-- That is HTTP 401/403 in the access log, or "client denied" in the Apache error log.

-- json_object() builds the alert as JSON. monitor.sh saves it in alerts.jsonl.
-- The rule gives one alert for each IP address (see GROUP BY at the bottom).
SELECT json_object(
    'rule', 'access_denied',
    'severity', 'medium',

    -- || joins text together. COUNT(*) is the number of log lines from this IP.
    'reason', 'Access was denied to ' || ip || ' (HTTP 401/403 or denied by the web server)'
              || ', log lines: ' || COUNT(*),
    'action', 'Check what the IP tried to reach. Is it a user without rights, or a scanner?',
    'ip', ip,
    'count', COUNT(*),

    -- The time of the first and the last log line from this IP
    'first_seen', MIN(timestamp),
    'last_seen', MAX(timestamp),

    -- json_group_array() makes a list of all the ids, and json() makes sure it is saved
    -- as a list and not as text. The ids point to the log lines in the logs table.
    'log_ids', json(json_group_array(id)),

    -- The file and the line number of every log line, for example access.log:12
    'locations', json(json_group_array(source_file || ':' || line_number))
)
FROM logs

-- Only lines that have an ip, and that are either "client denied" from the Apache error log
-- or have HTTP status 401 or 403. "status" is the status column from the schema.
WHERE ip <> ''
  AND (event = 'access_denied' OR status IN (401, 403))

-- Put all the lines from the same ip together, so we get one alert for each ip
GROUP BY ip;