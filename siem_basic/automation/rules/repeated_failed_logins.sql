-- RULE: repeated_failed_logins (severity: medium)
-- Detects repeated failed system/SSH login attempts from the same IP (3 or more attempts).

-- Build a JSON object for each alert so monitor.sh can append it directly to alerts.jsonl
SELECT json_object(
    'rule',       'repeated_failed_logins',
    'severity',   'medium',
    'ip',         ip,
    'count',      COUNT(*),          -- Total failed logins from this IP
    'first_seen', MIN(timestamp),    -- Timestamp of the first failed login
    'last_seen',  MAX(timestamp),    -- Timestamp of the most recent failed login
    'reason',     'Repeated failed logins from ' || ip || ' (' || COUNT(*) || ' attempts)',
    'action',     'Check if someone is brute-forcing SSH or system accounts from this IP.'
)
FROM logs
-- Only include rows with an IP where a normal login failed (excludes api_login)
WHERE ip <> ''
  AND event = 'login'
  AND outcome = 'failure'
-- Group matching rows by IP and only trigger an alert at 3 or more failures
GROUP BY ip
HAVING COUNT(*) >= 3;