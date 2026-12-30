<?php
// Split the events of a scan in two: paths where a request only looked odd, and
// paths where a request value reached a query or a command.
// php reached.php EVENTS        exit: 0 nothing reached, 1 something did, 2 error
$in = isset($argv[1]) ? fopen($argv[1], 'r') : false;
if (!$in) { fwrite(STDERR, "usage: reached.php EVENTS\n"); exit(2); }
function plain($s) { return addcslashes(substr($s, 0, 300), "\0..\37\\\177..\377"); }

$strong = array('input_reaches_sink' => 1, 'sql_injection_at_query' => 1);
$odd = array(); $reached = array(); $lines = 0;
while (($line = fgets($in)) !== false) {
    $e = json_decode($line, true);
    if (!is_array($e) || !isset($e['rule'], $e['layer'], $e['uri'], $e['request_id'])) { continue; }
    $lines++;
    $path = plain($e['uri']);
    if (isset($strong[$e['rule']])) {
        // "script" is there with [sinks] observe = true
        $where = plain($e['rule']) . '  ' . $path . '  in ' . plain(isset($e['script']) ? $e['script'] : '?');
        $reached[$where][$e['request_id']] = 1;
    } elseif ($e['layer'] <= 2 && $e['rule'] !== 'self_test') {
        $odd[$path][$e['request_id']] = 1;
    }
}
if (!$lines) { fwrite(STDERR, "reached: no Howdah events in this file\n"); exit(2); }
ksort($odd); ksort($reached);
echo "Reached a query or a command (fix these):\n";
foreach ($reached as $where => $ids) { printf("%6d request(s)  %s\n", count($ids), $where); }
if (!$reached) { echo "       none seen\n"; }
echo "Odd input was sent here (not a finding by itself):\n";
foreach ($odd as $path => $ids) { printf("%6d request(s)  %s\n", count($ids), $path); }
if (!$odd) { echo "       none seen\n"; }
exit($reached ? 1 : 0);
