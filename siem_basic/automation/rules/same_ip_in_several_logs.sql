-- RULE: same_ip_in_several_logs         SEVERITY: high
--
-- The question: "Which IP addresses have problems in 2 or more DIFFERENT kinds of logs?"
-- This is called correlation. One log alone can look harmless, but the same IP failing
-- to log in AND failing on the website is an attacker working on several things.
--
-- COUNT(DISTINCT log_type) counts how many different log types the IP appears in.
-- Because we use log_type (not the format), this rule works for new formats too.

-- json_object() builds the alert as JSON. monitor.sh saves it in alerts.jsonl.
-- The rule gives one alert for each IP address (see GROUP BY at the bottom).
SELECT json_object(
    'rule', 'same_ip_in_several_logs',
    'severity', 'high',

    -- || joins text together. COUNT(DISTINCT log_type) is the number of different log types.
    -- group_concat(DISTINCT log_type) puts the names of those log types into one text.
    'reason', ip || ' has failures in ' || COUNT(DISTINCT log_type) || ' kinds of logs ('
              || group_concat(DISTINCT log_type) || ')',
    'action', 'Treat as an active attacker: investigate everything this IP did and block it',
    'ip', ip,

    -- COUNT(*) is the number of failed log lines from this IP, in all the log types together
    'count', COUNT(*),

    -- The time of the first and the last failure from this IP
    'first_seen', MIN(timestamp),
    'last_seen', MAX(timestamp),

    -- json_group_array() makes a list of all the ids, and json() makes sure it is saved
    -- as a list and not as text. The ids point to the log lines in the logs table.
    'log_ids', json(json_group_array(id)),

    -- The file and the line number of every log line, for example auth.log:3
    'locations', json(json_group_array(source_file || ':' || line_number))
)
FROM logs

-- Every kind of failure, in every log type. Only lines that have an ip.
WHERE outcome = 'failure' AND ip <> ''

-- Put all the lines from the same ip together, so we get one alert for each ip
GROUP BY ip

-- HAVING is like WHERE, but it checks the groups. Only IPs that failed in 2 or more
-- different log types are kept.
HAVING COUNT(DISTINCT log_type) >= 2;