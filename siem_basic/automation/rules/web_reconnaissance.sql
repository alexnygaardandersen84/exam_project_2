-- RULE: web_reconnaissance              SEVERITY: medium
--
-- The question: "Which IP addresses asked for files that attackers look for?"
-- Scanners try paths like /.env or /wp-login.php to find secrets and weak websites.
--
-- The column "path" is the path of the request (for example /.env).
-- Add more paths to the list to make the rule stronger.

-- json_object() builds the alert as JSON. monitor.sh saves it in alerts.jsonl.
-- The rule gives one alert for each IP address (see GROUP BY at the bottom).
SELECT json_object(
    'rule', 'web_reconnaissance',
    'severity', 'medium',

    -- || joins text together. group_concat(DISTINCT path) puts every different path
    -- this IP asked for into one text, separated by commas. COUNT(*) is the number of log lines.
    'reason', 'Asked for paths attackers look for: '
              || group_concat(DISTINCT path)
              || ' (requests: ' || COUNT(*) || ')',
    'action', 'Check the web server for these files and consider blocking the IP',
    'ip', ip,
    'count', COUNT(*),

    -- The time of the first and the last log line from this IP
    'first_seen', MIN(timestamp),
    'last_seen', MAX(timestamp),

    -- json_group_array() makes a list of all the ids, and json() makes sure it is saved
    -- as a list and not as text. The ids point to the log lines in the logs table.
    'log_ids', json(json_group_array(id)),

    -- The file and the line number of every log line, for example access.log:12
    'locations', json(json_group_array(source_file || ':' || line_number))
)
FROM logs

-- Only web requests, only lines that have an ip, and only the paths in the list
WHERE event = 'http_request'
  AND ip <> ''
  AND path IN ('/.env', '/wp-login.php', '/xmlrpc.php',
               '/config.php', '/phpmyadmin', '/.git/config')

-- Put all the lines from the same ip together, so we get one alert for each ip
GROUP BY ip;