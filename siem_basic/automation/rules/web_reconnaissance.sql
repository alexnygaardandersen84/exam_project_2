-- RULE: web_reconnaissance              SEVERITY: medium
--
-- The question: "Which IP addresses asked for files that attackers look for?"
-- Scanners try paths like /.env or /wp-login.php to find secrets and weak websites.
--
-- The column "extra" is JSON text. json_extract() picks one value out of it.
-- Add more paths to the list to make the rule stronger.

SELECT json_object(
    'rule', 'web_reconnaissance',
    'severity', 'medium',
    'reason', 'Asked for paths attackers look for: '
              || group_concat(DISTINCT json_extract(extra, '$.path'))
              || ' (requests: ' || COUNT(*) || ')',
    'action', 'Check the web server for these files and consider blocking the IP',
    'ip', ip,
    'count', COUNT(*),
    'first_seen', MIN(timestamp),
    'last_seen', MAX(timestamp),
    'log_ids', json(json_group_array(id)),
    'locations', json(json_group_array(source_file || ':' || line_number))
)
FROM logs
WHERE event = 'http_request'
  AND ip <> ''
  AND json_extract(extra, '$.path') IN ('/.env', '/wp-login.php', '/xmlrpc.php',
                                        '/config.php', '/phpmyadmin', '/.git/config')
GROUP BY ip;
