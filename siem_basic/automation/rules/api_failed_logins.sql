-- RULE: api_failed_logins          SEVERITY: high
--
-- The question this rule asks the database:
--   "Which IP addresses failed to log in to OUR API 3 or more times?"
--
-- The API saves every login attempt as a row in the database itself (event 'api_login').
-- Event 'api_login' is separate from 'login' (SSH), so this rule only looks at the API.
-- It is built like the other rules (see repeated_failed_logins.sql), but the alert has no
-- 'locations', because an API row does not come from a line in a log file.
--
-- The threshold is 3. A person who mistypes a password once or twice does not trigger it.
-- LIMITATION: the rule counts ALL the failures in the database. It does not look at a
-- time window (for example "3 failures in 5 minutes"), so 3 mistakes over a month also count.

-- json_object() builds the alert as JSON. monitor.sh saves it in alerts.jsonl.
-- The rule gives one alert for each IP address (see GROUP BY at the bottom).
SELECT json_object(
    'rule', 'api_failed_logins',
    'severity', 'high',

    -- || joins text together. COUNT(*) is the number of failed logins from this IP.
    -- group_concat(DISTINCT username) puts every different username that was tried into one text.
    'reason', COUNT(*) || ' failed API logins from ' || ip
              || ' (usernames tried: ' || group_concat(DISTINCT username) || ')',
    'action', 'Check if this IP also logged in successfully (outcome success, event api_login), and consider blocking it',
    'ip', ip,
    'count', COUNT(*),

    -- The time of the first and the last failed login from this IP
    'first_seen', MIN(timestamp),
    'last_seen', MAX(timestamp),

    -- json_group_array() makes a list of all the ids, and json() makes sure it is saved
    -- as a list and not as text. The ids point to the rows in the logs table.
    'log_ids', json(json_group_array(id))
)
FROM logs

-- Only failed logins to the API, and only rows that have an ip
WHERE event = 'api_login' AND outcome = 'failure' AND ip <> ''

-- Put all the rows from the same ip together, so we get one alert for each ip
GROUP BY ip

-- HAVING is like WHERE, but it checks the groups. Only IPs with 3 or more failures are kept (the threshold).
HAVING COUNT(*) >= 3;