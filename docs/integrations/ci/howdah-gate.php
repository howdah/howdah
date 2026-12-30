<?php
// Used by howdah-gate.sh: compare the events of a test run with a baseline.
// php howdah-gate.php check|update BASELINE APP_ROOT EVENTS
// A pair is "rule <tab> place". The reason text is never used.
if ($argc !== 5 || !in_array($argv[1], array('check', 'update'), true)) {
    fwrite(STDERR, "usage: howdah-gate.php check|update BASELINE APP_ROOT EVENTS\n");
    exit(2);
}
list(, $mode, $baseline, $root, $events) = $argv;
$root = realpath($root);
$in = fopen($events, 'r');
if ($root === false || !$in) {
    fwrite(STDERR, "howdah-gate: cannot read the application or the events\n");
    exit(2);
}

// Control characters and non-ASCII bytes are shown as \ooo: the text is untrusted.
function plain($s) { return addcslashes(substr($s, 0, 300), "\0..\37\\\177..\377"); }

function inApp($path, $root) {
    return strpos($path, $root . '/') === 0 ? substr($path, strlen($root) + 1) : $path;
}

// Layer 4 lines name their script by digest. Build digest => file when needed.
function byDigest($sha, $root) {
    static $map = null;
    if ($map === null) {
        $map = array();
        $files = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
        $list = array();
        foreach ($files as $f) {
            if ($f->isFile() && preg_match('/\.(php\d?|phtml|inc)$/i', $f->getFilename())) {
                $list[] = $f->getPathname();
            }
        }
        rsort($list); // the first name in the alphabet wins when files are equal
        foreach ($list as $p) { $map[hash_file('sha256', $p)] = $p; }
    }
    return isset($map[$sha]) ? $map[$sha] : null;
}

function place(array $e, $root) {
    if (!empty($e['script'])) {
        // eval()'d code carries a line number, which moves with every edit.
        $s = preg_replace("/\\(\\d+\\) : eval\\(\\)'d code/", '(eval)', $e['script'], -1, $n);
        return 'script:' . inApp($s, $root);
    }
    if (!empty($e['script_sha256']) && ($p = byDigest($e['script_sha256'], $root)) !== null) {
        return 'script:' . inApp($p, $root);
    }
    if (!empty($e['uri'])) {
        return 'path:' . preg_replace('~/\d+(?=/|$)~', '/*', $e['uri']); // /orders/17 -> /orders/*
    }
    return '-';
}

$seen = array(); $lines = 0; $bad = 0;
while (($line = fgets($in)) !== false) {
    $e = json_decode($line, true);
    if (!is_array($e) || !isset($e['rule'], $e['action'])) { $bad++; continue; }
    if ($e['rule'] === 'self_test') { continue; }
    $lines++;
    $key = plain($e['rule']) . "\t" . plain(place($e, $root));
    if (!isset($seen[$key])) { $seen[$key] = array(0, plain($e['action'])); }
    $seen[$key][0]++;
}
ksort($seen, SORT_STRING);
if ($bad) { echo "howdah-gate: $bad line(s) could not be read\n"; exit(2); }

if ($mode === 'update') {
    $text = "# Howdah baseline: rule <tab> place. Written by howdah-gate.sh --update.\n"
          . "# Review every line that a change adds, as you review code.\n";
    foreach ($seen as $key => $v) { $text .= $key . "\n"; }
    if (file_put_contents($baseline, $text) === false) { exit(2); }
    echo 'howdah-gate: baseline written, ' . count($seen) . " pair(s)\n";
    exit(0);
}

$known = array();
$rows = is_file($baseline) ? file($baseline, FILE_IGNORE_NEW_LINES) : false;
if ($rows === false) {
    echo "howdah-gate: no baseline yet. Run once with --update and commit the file.\n";
    exit(2);
}
foreach ($rows as $row) {
    $row = rtrim($row, "\r");
    if ($row !== '' && $row[0] !== '#') { $known[$row] = true; }
}
$new = array_diff_key($seen, $known);
foreach ($new as $key => $v) {
    echo 'NEW   ', str_replace("\t", '  ', $key), "  ({$v[0]} event(s), {$v[1]})\n";
}
foreach (array_diff_key($known, $seen) as $key => $_) {
    echo 'gone  ', str_replace("\t", '  ', $key), "  (in the baseline, not seen now)\n";
}
echo "howdah-gate: $lines event(s), " . count($seen) . ' pair(s), ' . count($new) . " new\n";
exit($new ? 1 : 0);
