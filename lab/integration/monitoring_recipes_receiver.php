<?php
// Stands in for a webhook, an archive and an alert service: appends each
// request body to /out/<name>. /fail/... answers 503 while /out/fail exists.
$name = preg_replace('/[^a-z]/', '', basename(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH)));
if (file_exists('/out/fail')) { http_response_code(503); exit; }
$b = file_get_contents('php://input');
// ntfy's limit, and a service that refuses everything but the short message
$text = json_decode($b, true)['text'] ?? '';
if ($name === 'small' && strlen($text) > 4096) { http_response_code(400); exit; }
if ($name === 'picky' && !str_contains($text, 'summary was refused')) { http_response_code(400); exit; }
if (($_SERVER['HTTP_CONTENT_ENCODING'] ?? '') === 'gzip') $b = gzdecode($b);
file_put_contents("/out/$name", rtrim($b, "\n") . "\n", FILE_APPEND);
file_put_contents("/out/$name.auth", ($_SERVER['HTTP_AUTHORIZATION'] ?? '-') . "\n", FILE_APPEND);
