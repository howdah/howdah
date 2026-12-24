<?php
// Client for the body_gate lab (see body_gate.sh), shared by its two container
// scripts. Runs one set of rows against one running server.
// Args: PHP version, SAPI, set, port, results TSV. Runs on PHP 5.4 and later.
list(, $ver, $sapi, $set, $port, $tsv) = $argv;
const LOG = '/work/events.log';
const TMP = '/work/up';
const SESS = '/work/sess';
const RAN = '/work/marker/ran';
const REASON = 'multipart body refused: path is not in [body_gate] multipart_paths';
// Names and values that must never reach the log.
const FIELD = 'labfieldname';
const VALUE = 'labfieldvalue';
const FILE_BODY = 'labfilebody';

function row($name, $ok, $detail) {
    global $ver, $sapi, $set, $tsv;
    $detail = substr(preg_replace('/[^\x20-\x7e]+/', ' ', $detail), 0, 600);
    $res = is_string($ok) ? $ok : ($ok ? 'PASS' : 'FAIL');
    file_put_contents($tsv, "$ver\t$sapi\t$set/$name\t$res\t$detail\n", FILE_APPEND);
    fwrite(STDERR, "  [$ver $sapi] $set/$name $res: $detail\n");
}

function connect($port) {
    $f = @stream_socket_client("tcp://127.0.0.1:$port", $e, $m, 5);
    if ($f) { stream_set_timeout($f, 20); }
    return $f;
}
function send($f, $s) {
    for ($at = 0; $at < strlen($s); $at += $n) {
        $n = @fwrite($f, substr($s, $at, 65536));
        if (!$n) { return; }
    }
}
// One response, leaving the connection usable: array(status, body, reusable).
function receive($f) {
    $head = '';
    while (($l = @fgets($f)) !== false && rtrim($l) !== '') { $head .= $l; }
    $status = preg_match('/^HTTP\/1\.\d (\d+)/', $head, $m) ? (int) $m[1] : 0;
    $body = '';
    $whole = true;
    if (preg_match('/^Transfer-Encoding:\s*chunked/mi', $head)) {
        while (($n = hexdec(trim((string) @fgets($f)))) > 0) { $body .= (string) @stream_get_contents($f, $n); fgets($f); }
        fgets($f);
    } elseif (preg_match('/^Content-Length:\s*(\d+)/mi', $head, $m)) {
        $body = $m[1] > 0 ? (string) @stream_get_contents($f, (int) $m[1]) : '';
    } else {
        $body = (string) @stream_get_contents($f);
        $whole = false;
    }
    return array($status, $body, $status && $whole && !preg_match('/^Connection:\s*close/mi', $head));
}
function request($method, $path, $type = null, $body = '', $headers = '', $close = true) {
    return "$method $path HTTP/1.1\r\nHost: lab\r\n" . ($close ? "Connection: close\r\n" : '') . $headers
        . ($type === null ? '' : "Content-Type: $type\r\nContent-Length: " . strlen($body) . "\r\n") . "\r\n$body";
}
function part($name, $value, $file = false) {
    return "--B\r\nContent-Disposition: form-data; name=\"$name\"" . ($file ? '; filename="labfilename.txt"' : '') . "\r\n\r\n$value\r\n";
}
function form() { return part(FIELD, VALUE) . part('f', FILE_BODY, true) . "--B--\r\n"; }
const FORM = 'multipart/form-data; boundary=B';
const BIG = 20971520;

// One request on its own connection, with everything it left behind:
// status, body, ran (the script ran), stored (PHP created an upload file, even
// one it has deleted since), left (upload files still there), events.
function run($raw, $port) {
    @unlink(RAN);
    foreach (glob(TMP . '/*') as $x) { unlink($x); }
    touch(TMP, 1000000000);
    file_put_contents(LOG, '');
    // The path as sent, without the query string: what an event must show as uri.
    $path = preg_replace('/\?.*/', '', strtok(substr($raw, strpos($raw, ' ') + 1), ' '));
    $o = array('path' => $path, 'status' => 0, 'body' => '', 'reusable' => false);
    if ($f = connect($port)) {
        send($f, $raw);
        list($o['status'], $o['body'], $o['reusable']) = receive($f);
        fclose($f);
    }
    // One worker: this is answered only once it has finished the request. In the
    // CLI server that is also when it writes a line at request end.
    $o['pid'] = pid($port);
    clearstatcache();
    $o['ran'] = strpos((string) @file_get_contents(RAN), 'POST') !== false;
    $o['stored'] = filemtime(TMP) !== 1000000000;
    $o['left'] = count(glob(TMP . '/*'));
    $o['log'] = (string) file_get_contents(LOG);
    $o['events'] = array();
    foreach (explode("\n", trim($o['log'])) as $l) {
        if ($l !== '') { $j = json_decode($l, true); $o['events'][] = is_array($j) ? $j : array('rule' => 'NOT-JSON', 'action' => '', 'reason' => $l); }
    }
    $o['detail'] = "status={$o['status']} ran=" . (int) $o['ran'] . ' stored=' . (int) $o['stored'] . " left={$o['left']} events=" . count($o['events'])
        . ($o['events'] ? ' uri=' . (isset($o['events'][0]['uri']) ? $o['events'][0]['uri'] : '') . ' first=' . $o['events'][0]['rule'] . '/' . $o['events'][0]['reason'] : '') . ' body=' . substr($o["body"], 0, 160);
    return $o;
}
// The body of the answer to one request on its own connection.
function ask($port, $raw) {
    if (!($f = connect($port))) { return ''; }
    send($f, $raw);
    list(, $b) = receive($f);
    fclose($f);
    return $b;
}
// How many descriptors of a process are open on the event log.
function open_logs($pid) {
    $n = 0;
    foreach (glob("/proc/$pid/fd/*") as $fd) { $n += (int) (@readlink($fd) === LOG); }
    return $n;
}
function pid($port) {
    $b = ask($port, request('GET', '/pid'));
    return preg_match('/pid=(\d+)/', $b, $m) ? $m[1] : 'none';
}
// The refusal is the whole answer. PHP's built-in server before 8.0 is the known
// exception: it answers any refused request with the 403 and then a 404 page of its
// own (see the l1-refusal row, which has nothing to do with the gate).
function refusal_body($body) {
    global $ver, $sapi;
    $own = "Howdah blocked this request\\.\nstatus: 403\nrequest_id: [0-9a-f]+\n";
    $tail = $sapi === 'cli-server' && version_compare($ver, '8.0', '<') ? '(HTTP\/1\.[01] 404 .*)?' : '';
    return (bool) preg_match("/^$own$tail\\z/s", $body);
}
function refused($o, $uri = null) {
    $e = $o['events'] ? $o['events'][0] : null;
    return $o['status'] === 403 && refusal_body($o['body']) && !$o['ran'] && !$o['stored'] && $o['left'] === 0
        && count($o['events']) === 1 && $e['rule'] === 'multipart_not_allowed' && $e['action'] === 'block' && $e['reason'] === REASON
        && $e['uri'] === ($uri === null ? $o['path'] : $uri)
        && !preg_match('/labf/', $o['log']);
}
function worked($o, $want = 'post=1 files=1') {
    return $o['status'] === 200 && $o['ran'] && strpos($o['body'], $want) !== false;
}
function proposals($o) {
    $p = array();
    foreach ($o['events'] as $e) {
        if (strpos($e['reason'], 'proposed: ') === 0) { $p[] = "{$e['rule']}/{$e['action']} {$e['reason']}"; }
    }
    return $p;
}
function upload($path, $port, $type = FORM, $headers = '') { return run(request('POST', $path, $type, form(), $headers), $port); }
// Lines in PHP's error log that say another extension replaced one of our hooks.
function hook_warnings() {
    preg_match_all('/howdah: another extension replaced.*/', (string) file_get_contents('/work/php.err'), $m);
    return $m[0];
}

// A refused upload of $size bytes, then an ordinary GET on the same client
// connection. With $socks, both must also use one FastCGI connection: the
// worker has the same sockets open before and after.
function refused_then_get($port, $size, $socks) {
    @unlink(RAN);
    file_put_contents(LOG, '');
    $big = part('f', str_repeat('q', $size), true) . "--B--\r\n";
    $before = $socks ? sockets($port) : '';
    $f = connect($port);
    send($f, request('POST', '/admin/save', FORM, $big, '', false));
    list($s1, $b1, $again) = receive($f);
    $ran = is_file(RAN);
    send($f, request('GET', '/next', null, '', '', false));
    list($s2, $b2) = receive($f);
    fclose($f);
    $after = $socks ? sockets($port) : '';
    $log = file_get_contents(LOG);
    $ok = $s1 === 403 && refusal_body($b1) && !$ran && $again && $s2 === 200 && strpos($b2, 'uri=/next ') !== false
        && substr_count($log, 'multipart_not_allowed') === 1 && strpos($log, 'fastcgi_smuggle') === false;
    if ($socks) { $ok = $ok && $before !== '' && $before === $after; }
    return array($ok, "first=$s1 reusable=" . (int) $again . " ran=" . (int) $ran . " next=$s2 " . substr($b2, 0, 60)
        . ($socks ? " sockets=$before -> $after" : '') . ' log=' . substr($log, 0, 200));
}
function sockets($port) {
    $b = ask($port, request('GET', '/sockets'));
    return preg_match('/sockets=(\S+)/', $b, $m) ? $m[1] : '';
}
function info_row($want, $which = 'phpinfo') {
    global $port;
    $b = ask($port, request('GET', '/info'));
    $keys = array('phpinfo' => 'ROW', 'nested-row' => 'NESTED', 'aborted-row' => 'ABORTED');
    $key = $keys[$which];
    row($which, strpos($b, "$key:$want.") !== false, substr($b, 0, 300));
}
// How many input_encoding events one bad GET value gives: 1 if Howdah sees input
// variables, 0 if not.
function input_seen($port) {
    $n = 0;
    $o = run(request('GET', '/index.php?q=%ff'), $port);
    foreach ($o['events'] as $e) { $n += $e['rule'] === 'input_encoding'; }
    return $n;
}
// The upload-progress entry PHP stores in the session while it parses a body.
function progress($path, $id) {
    global $port;
    $o = run(request('POST', $path, FORM, part('PHP_SESSION_UPLOAD_PROGRESS', 'lab') . form(), "Cookie: PHPSESSID=$id\r\n"), $port);
    $o['entry'] = strpos((string) @file_get_contents(SESS . "/sess_$id"), 'upload_progress_lab') !== false;
    $o['detail'] = 'entry=' . (int) $o['entry'] . ' ' . $o['detail'];
    return $o;
}

$json = '{"a":"b"}';
switch ($set) {
case 'block':
    info_row('block, 2 path(s)');
    $first = pid($port);
    foreach (array('listed' => '/up', 'listed-query' => '/up?x=1', 'listed-glob' => '/files/7/add') as $n => $p) {
        $o = upload($p, $port);
        row($n, worked($o) && $o['stored'] && !$o['events'], $o['detail']);
    }
    $o = upload('/admin/save', $port);
    row('unlisted', refused($o), $o['detail']);
    $o = upload('/admin/save?token=' . VALUE, $port);
    row('unlisted-query', refused($o, '/admin/save'), $o['detail']);
    if ($sapi === 'fpm') { // Apache may answer 400 itself to a '#'.
        $o = upload('/admin/save#/up', $port);
        row('hash', refused($o), $o['detail']);
    }
    // The front controller itself is not listed either.
    $o = upload('/index.php', $port);
    row('unlisted-front-controller', refused($o), $o['detail']);
    $o = upload('/admin/save', $port, FORM, "Request-Uri: /up\r\n");
    row('client-header-is-not-the-path', refused($o), $o['detail']);
    if ($sapi === 'fpm') {
        $o = upload('/up', 8081);
        row('uri-missing', refused($o, '/index.php'), $o['detail']);
    }
    // An ordinary Layer 1 refusal, on a listed path: the answer has the same shape.
    $many = '';
    for ($i = 0; $i < 6; $i++) { $many .= part("f$i", 'x', true); }
    $o = run(request('POST', '/up', FORM, "$many--B--\r\n"), $port);
    row('l1-refusal', $o['status'] === 403 && refusal_body($o['body']) && !$o['ran'] && $o['events'] && $o['events'][0]['rule'] === 'max_files',
        'second_404=' . (int) (strpos($o['body'], ' 404 ') !== false) . " {$o['detail']}");
    $odd = 'Multipart/Form-Data; boundary=B; charset=x';
    $o = upload('/up', $port, $odd);
    row('odd-type-listed', worked($o), $o['detail']);
    $o = upload('/admin/save', $port, $odd);
    row('odd-type-unlisted', refused($o), $o['detail']);
    foreach (array('encoded-slash' => '/up%2f..%2fadmin', 'double-slash' => '//up', 'dot-segment' => '/up/../x') as $n => $p) {
        $o = upload($p, $port);
        row($n, refused($o), $o['detail']);
    }
    $o = run(request('POST', '/admin/save', 'application/x-www-form-urlencoded', 'a=b'), $port);
    row('urlencoded-passes', worked($o, 'post=1 files=0') && !$o['events'], $o['detail']);
    $o = run(request('POST', '/admin/save', 'application/json', $json), $port);
    row('json-passes', worked($o, 'post=0 files=0 input=' . strlen($json)) && !$o['events'], $o['detail']);
    $o = progress('/up', 'labsesslisted');
    row('progress-listed', worked($o, 'files=1') && $o['entry'], $o['detail']);
    $o = progress('/admin/save', 'labsessrefused');
    row('progress-refused', refused($o) && !$o['entry'], $o['detail']);
    if ($sapi === 'cli-server') {
        row('big-keepalive', 'SKIP', 'this server closes the connection after every request');
    } else {
        list($ok, $d) = refused_then_get($port, BIG, false);
        row('big-keepalive', $ok, $d);
    }
    $last = pid($port);
    row('same-worker', $first !== 'none' && $first === $last, "$first -> $last");
    break;
case 'keep-conn':
    // nginx stops sending a body once the answer has started, and then drops the
    // FastCGI connection. So only the smaller body reuses it.
    list($ok, $d) = refused_then_get($port, BIG, false);
    row('big-keepalive', $ok, $d);
    list($ok, $d) = refused_then_get($port, 200000, true);
    row('reused-connection', $ok, $d);
    break;
case 'mbstring':
    $b = ask($port, request('GET', '/pid'));
    row('translation-on', strpos($b, 'translation=1 ') !== false, $b);
    $o = upload('/up', $port);
    row('listed', worked($o), $o['detail']);
    $o = upload('/admin/save', $port);
    row('unlisted', refused($o), $o['detail']);
    break;
case 'detect':
case 'raw-post-data':
    $o = upload('/admin/save', $port);
    row('unlisted', refused($o), $o['detail']);
    $o = upload('/up', $port);
    row('listed', worked($o), $o['detail']);
    break;
case 'failed-startup':
    // PHP runs out of memory while it parses the body, and before 8.0 this server
    // skips the end of such a request. The next one must not propose its path.
    file_put_contents('/work/php.err', '');
    file_put_contents(LOG, '');
    ask($port, request('POST', '/lost/upload', FORM, part('a', str_repeat('m', 6000000)) . "--B--\r\n"));
    $out = strpos(file_get_contents('/work/php.err'), 'Allowed memory size') !== false;
    $next = ask($port, request('GET', '/next'));
    ask($port, request('GET', '/pid'));
    $log = file_get_contents(LOG);
    row('path-not-carried-over', $out && strpos($next, 'uri=/next ') !== false && strpos($log, 'proposed') === false, 'ran_out_of_memory=' . (int) $out . ' next=' . substr($next, 0, 60) . ' log=' . substr($log, 0, 300));
    break;
case 'hook-replaced':
case 'hook-replaced-init-only':
    $off = 'off (hook replaced by another extension)';
    if ($sapi === 'fpm') { info_row($off); $names = 'are off: \[body_gate\]\.'; }
    else { info_row('off'); info_row($off, 'nested-row'); info_row($off, 'aborted-row'); $names = 'are off: nested_request, aborted_include\.'; }
    $o = upload('/admin/save', $port);
    $w = hook_warnings();
    // The input checks are named only if the other extension took that filter too.
    $said = $w && strpos($w[0], 'input variables') !== false;
    row('one-warning', worked($o) && count($w) === 1 && preg_match("/$names/", $w[0]) && $said === ($set === 'hook-replaced'),
        'warnings=' . count($w) . ' ' . implode(' | ', $w) . " {$o['detail']}");
    if ($sapi === 'mod_php') {
        // The table of upload files must still belong to the current request. One
        // request keeps its upload in place; the next has no body and ends the
        // worker (out of memory), which deletes the files in the table.
        foreach (glob(TMP . '/*') as $x) { unlink($x); }
        $kept = ask($port, request('POST', '/keep?keep=1', FORM, form()));
        $p0 = pid($port);
        ask($port, request('GET', '/oom?oom=1'));
        $p1 = pid($port);
        $left = count(glob(TMP . '/*'));
        row('kept-file-survives', strpos($kept, 'kept=1 ') !== false && strpos($kept, "pid=$p0 ") !== false && $p0 !== $p1 && $left === 1,
            "left=$left worker=$p0->$p1 $kept");
        // And the current request's own upload is in it.
        foreach (glob(TMP . '/*') as $x) { unlink($x); }
        @unlink(RAN);
        ask($port, request('POST', '/oom?oom=1', FORM, form()));
        $p2 = pid($port);
        $seen = (string) @file_get_contents(RAN);
        $left = count(glob(TMP . '/*'));
        row('own-upload-removed', strpos($seen, 'uploads=1') !== false && $p1 !== $p2 && $left === 0, "left=$left worker=$p1->$p2 script_saw=[$seen]");
    }
    break;
// The default configuration on php-fpm and the CLI server: no guard needs the
// hook, but the checks on input variables need the filter.
case 'default-replaced':
case 'default-filter-only':
    info_row('off');
    info_row('off (not mod_php)', 'nested-row');
    $seen = input_seen($port);
    $w = hook_warnings();
    row('one-warning', count($w) === 1 && !$seen && strpos($w[0], 'guards are off') === false
        && strpos($w[0], 'input variables (GET, POST, cookies, request headers): the input-variable limits, the request-header limits, [inspect], input_reaches_sink, sql_injection_at_query.') !== false,
        "seen=$seen warnings=" . count($w) . ' ' . implode(' | ', $w));
    break;
case 'default-chained':
case 'default-loaded-before':
case 'default-init-only':
    $seen = input_seen($port);
    row('works-without-warning', $seen === 1 && !hook_warnings(), "seen=$seen " . implode(' | ', hook_warnings()));
    break;
case 'graceful':
case 'graceful-replaced':
    // A graceful restart shuts PHP down and starts it again in the same Apache.
    // Three times: each one starts from what the one before left behind.
    $want = $set === 'graceful' ? 1 : 0;
    row('before', input_seen($port) === $want, 'seen=' . input_seen($port));
    $parent = trim((string) file_get_contents('/var/run/apache2/apache2.pid'));
    // The parent keeps the event log open for its workers, once.
    $n0 = open_logs($parent);
    row('log-open-before', $n0 === 1, "descriptors=$n0");
    foreach (array('first', 'second', 'third') as $n) {
        file_put_contents('/work/php.err', '');
        $p0 = pid($port);
        exec('apache2ctl graceful 2>&1', $out, $code);
        for ($i = 0; $i < 100 && in_array($p1 = pid($port), array($p0, 'none'), true); $i++) { usleep(100000); }
        $seen = input_seen($port);
        $w = count(hook_warnings());
        $same = trim((string) file_get_contents('/var/run/apache2/apache2.pid')) === $parent;
        row($n, $code === 0 && $p1 !== $p0 && $p1 !== 'none' && $same && $seen === $want && $w === 1 - $want,
            "worker=$p0->$p1 same_apache=" . (int) $same . " seen=$seen warnings=$w " . implode(' ', $out));
    }
    $n3 = open_logs($parent);
    row('log-open-after-three', $n3 === 1, "descriptors=$n3");
    break;
case 'filter-replaced':
    // The gate does not need the filter.
    info_row('block, 2 path(s)');
    $o = upload('/admin/save', $port);
    $w = hook_warnings();
    row('gate-works-one-warning', refused($o) && count($w) === 1 && strpos($w[0], 'guards are off') === false && strpos($w[0], 'input variables') !== false,
        'warnings=' . count($w) . ' ' . implode(' | ', $w) . " {$o['detail']}");
    break;
case 'mode-off-replaced':
    info_row('off');
    row('no-warning', !hook_warnings(), implode(' | ', hook_warnings()));
    break;
case 'hook-chained':
case 'loaded-before':
    info_row('block, 2 path(s)');
    if ($sapi !== 'fpm') { info_row('armed', 'nested-row'); info_row('armed', 'aborted-row'); }
    $o = upload('/admin/save', $port);
    row('works-without-warning', refused($o) && !hook_warnings(), implode(' | ', hook_warnings()) . " {$o['detail']}");
    break;
case 'no-post-reading':
    info_row('block, 2 path(s)');
    $o = upload('/admin/save', $port);
    row('passes', worked($o, 'post=0 files=0 input=' . strlen(form())) && !$o['events'], $o['detail']);
    if (version_compare($ver, '8.4', '>=')) {
        $o = upload('/admin/save?parse=1', $port);
        row('request-parse-body', worked($o, 'parsed=' . VALUE . ' parsed_files=1') && !$o['events'], $o['detail']);
    }
    break;
case 'script-path':
    // Listing the front controller opens nothing while PHP is told the client's path.
    info_row('block, 1 path(s)');
    $o = upload('/admin/save', $port);
    row('uri-known', refused($o), $o['detail']);
    $o = upload('/admin/save', 8081);
    row('uri-missing', worked($o), $o['detail']);
    break;
case 'observe':
    info_row('observe');
    $a = upload('/orders/1/files', $port);
    $b = upload('/orders/2/files?token=' . VALUE, $port);
    $p = array_merge(proposals($a), proposals($b));
    row('proposed-once', worked($a) && worked($b) && $a['pid'] === $b['pid']
        && $p === array("multipart_not_allowed/log proposed: [body_gate] multipart_paths = ['/orders/*/files']"), implode(' | ', $p) . " {$a['detail']}");
    $o = upload('/gone/upload?status=404', $port);
    row('not-after-404', $o['status'] === 404 && $o['ran'] && $o['stored'] && !proposals($o), implode(' | ', proposals($o)) . " {$o['detail']}");
    $o = upload('/gone/upload?token=' . VALUE, $port);
    row('after-200', worked($o) && count(proposals($o)) === 1 && $o['events'][0]['uri'] === '/gone/upload' && strpos($o['log'], VALUE) === false, implode(' | ', proposals($o)) . " {$o['detail']}");
    $o = upload('/up', $port);
    row('listed-not-proposed', worked($o) && !proposals($o), implode(' | ', proposals($o)) . " {$o['detail']}");
    // Too many headers: Howdah sees them only when the script reads $_SERVER. The
    // second upload shows that this path is proposed without them.
    $h = '';
    for ($i = 0; $i < 60; $i++) { $h .= "X-Lab-$i: 1\r\n"; }
    $o = upload('/flood/upload', $port, FORM, $h);
    $p = upload('/flood/upload', $port);
    row('blocked-late-not-proposed', worked($o) && !proposals($o) && count(proposals($p)) === 1, implode(' | ', proposals($o)) . " {$o['detail']}");
    if ($sapi === 'fpm') {
        $o = upload('/other/upload', 8081);
        row('uri-missing-not-proposed', worked($o) && !proposals($o), implode(' | ', proposals($o)) . " {$o['detail']}");
    }
    break;
case 'off':
    info_row('off');
    foreach (array('listed' => '/up', 'unlisted' => '/admin/save', 'encoded-slash' => '/up%2f..%2fadmin') as $n => $p) {
        $o = upload($p, $port);
        row($n, worked($o) && !$o['events'], $o['detail']);
    }
    break;
default:
    row('client', false, 'unknown set');
}
