-- RULE: access_denied                   SEVERITY: medium
--
-- The question: "Which IP addresses were denied access?"
-- That is HTTP 401/403 in the access log, or "client denied" in the Apache error log.

SELECT json_object(
    'rule', 'access_denied',
    'severity', 'medium',
    'reason', 'Access was denied to ' || ip || ' (HTTP 401/403 or denied by the web server)'
              || ', log lines: ' || COUNT(*),
    'action', 'Check what the IP tried to reach. Is it a user without rights, or a scanner?',
    'ip', ip,
    'count', COUNT(*),
    'first_seen', MIN(timestamp),
    'last_seen', MAX(timestamp),
    'log_ids', json(json_group_array(id)),
    'locations', json(json_group_array(source_file || ':' || line_number))
)
FROM logs
WHERE ip <> ''
  AND (event = 'access_denied' OR json_extract(extra, '$.status') IN (401, 403))
GROUP BY ip;
