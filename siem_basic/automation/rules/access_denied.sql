-- RULE: access_denied (severity: medium)
-- Detects IPs denied access via HTTP 401/403 or Apache "client denied" (1 alert per IP).

-- Build a JSON object for each alert so monitor.sh can append it directly to alerts.jsonl
SELECT json_object(
    'rule',       'access_denied',
    'severity',   'medium',
    'ip',         ip,
    'count',      COUNT(*),          -- Total denied requests from this IP
    'first_seen', MIN(timestamp),    -- Timestamp of the first denied request
    'last_seen',  MAX(timestamp),    -- Timestamp of the most recent denied request
    'reason',     'Access denied for ' || ip || ' (' || COUNT(*) || ' times)',
    'action',     'Check what the IP tried to reach.'
)
FROM logs
-- Only include rows that have an IP and represent a denied access event
WHERE ip <> ''
  AND (event = 'access_denied' OR status IN (401, 403))
-- Group matching rows by IP so each IP produces a single combined alert
GROUP BY ip;