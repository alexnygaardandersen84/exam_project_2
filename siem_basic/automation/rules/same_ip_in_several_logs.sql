-- RULE: same_ip_in_several_logs         SEVERITY: high
--
-- The question: "Which IP addresses have problems in 2 or more DIFFERENT kinds of logs?"
-- This is called correlation. One log alone can look harmless, but the same IP failing
-- to log in AND failing on the website is an attacker working on several things.
--
-- COUNT(DISTINCT log_type) counts how many different log types the IP appears in.
-- Because we use log_type (not the format), this rule works for new formats too.

SELECT json_object(
    'rule', 'same_ip_in_several_logs',
    'severity', 'high',
    'reason', ip || ' has failures in ' || COUNT(DISTINCT log_type) || ' kinds of logs ('
              || group_concat(DISTINCT log_type) || ')',
    'action', 'Treat as an active attacker: investigate everything this IP did and block it',
    'ip', ip,
    'count', COUNT(*),
    'first_seen', MIN(timestamp),
    'last_seen', MAX(timestamp),
    'log_ids', json(json_group_array(id)),
    'locations', json(json_group_array(source_file || ':' || line_number))
)
FROM logs
WHERE outcome IN ('failure', 'error') AND ip <> ''
GROUP BY ip
HAVING COUNT(DISTINCT log_type) >= 2;
