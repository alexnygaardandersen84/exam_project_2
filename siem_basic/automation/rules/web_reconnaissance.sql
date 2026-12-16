-- RULE: web_reconnaissance (severity: medium)
-- Detects web scanning / directory enumeration (4 or more HTTP 404 responses from the same IP).

-- Build a JSON object for each alert so monitor.sh can append it directly to alerts.jsonl
SELECT json_object(
    'rule',       'web_reconnaissance',
    'severity',   'medium',
    'ip',         ip,
    'count',      COUNT(*),          -- Total 404 Not Found responses from this IP
    'first_seen', MIN(timestamp),    -- Timestamp of the first 404 response
    'last_seen',  MAX(timestamp),    -- Timestamp of the most recent 404 response
    'reason',     'Possible web scanning from ' || ip || ' (' || COUNT(*) || ' HTTP 404 errors)',
    'action',     'Check which paths the IP requested (e.g. /admin, /.env, or backup files).'
)
FROM logs
-- Only include rows with an IP where the web server returned HTTP 404 (Not Found)
WHERE ip <> ''
  AND status = 404
-- Group matching rows by IP and trigger an alert at 4 or more 404 errors
GROUP BY ip
HAVING COUNT(*) >= 4;