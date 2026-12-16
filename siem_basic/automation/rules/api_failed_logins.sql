-- RULE: api_failed_logins (severity: medium)
-- Detects repeated failed login attempts against the SIEM API (3 or more from the same IP).

-- Build a JSON object for each alert so monitor.sh can append it directly to alerts.jsonl
SELECT json_object(
    'rule',       'api_failed_logins',
    'severity',   'medium',
    'ip',         ip,
    'count',      COUNT(*),          -- Total failed API logins from this IP
    'first_seen', MIN(timestamp),    -- Timestamp of the first failed attempt
    'last_seen',  MAX(timestamp),    -- Timestamp of the most recent failed attempt
    'reason',     'Repeated failed API logins from ' || ip || ' (' || COUNT(*) || ' attempts)',
    'action',     'Check if someone is brute-forcing the API login endpoint.'
)
FROM logs
-- Only include rows with an IP where an API login attempt failed
WHERE ip <> ''
  AND event = 'api_login'
  AND outcome = 'failure'
-- Group matching rows by IP and only trigger an alert at 3 or more failures
GROUP BY ip
HAVING COUNT(*) >= 3;