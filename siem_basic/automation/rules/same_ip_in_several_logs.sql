-- RULE: same_ip_in_several_logs (severity: high)
-- Detects the same IP failing across 2 or more different log types (cross-log correlation).

-- Build a JSON object for each alert so monitor.sh can append it directly to alerts.jsonl
SELECT json_object(
    'rule',       'same_ip_in_several_logs',
    'severity',   'high',
    'ip',         ip,
    'count',      COUNT(*),          -- Total failed events across all log types
    'first_seen', MIN(timestamp),    -- Timestamp of the first failed event
    'last_seen',  MAX(timestamp),    -- Timestamp of the most recent failed event
    'reason',     'IP ' || ip || ' had failures across ' || COUNT(DISTINCT log_type) || ' different log types',
    'action',     'Investigate this IP immediately — it is targeting multiple services.'
)
FROM logs
-- Only include rows with an IP where an action failed
WHERE ip <> ''
  AND outcome = 'failure'
-- Group by IP and trigger a high-severity alert if failures appear in 2 or more log types
GROUP BY ip
HAVING COUNT(DISTINCT log_type) >= 2;