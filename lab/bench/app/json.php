<?php
// Benchmark app for the opt-in JSON workload (post_json_4k_sink): an API
// endpoint that decodes a JSON body from php://input, then runs one command
// and one include (both allowlisted in configs/l123.toml), so the request
// pays for both halves of the input-to-sink correlation.
$doc = json_decode(file_get_contents('php://input'), true);
$n = (is_array($doc) ? count($doc) : 0) + count($_GET) + count($_SERVER);
system('true');
include __DIR__ . '/inc.php';
echo "ok $n " . BENCH_INC . "\n";
