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
    $o = array('status' => 0, 'body' => '', 'reusable' => false);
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
        . ($o['events'] ? ' first=' . $o['events'][0]['rule'] . '/' . $o['events'][0]['reason'] : '') . ' body=' . substr($o['body'], 0, 160);
    return $o;
}
function pid($port) {
    if (!($f = connect($port))) { return 'none'; }
    send($f, request('GET', '/pid'));
    list(, $b) = receive($f);
    fclose($f);
    return preg_match('/pid=(\d+)/', $b, $m) ? $m[1] : 'none';
}
function refused($o) {
    $e = $o['events'] ? $o['events'][0] : null;
    return $o['status'] === 403 && strpos($o['body'], 'Howdah blocked') !== false && !$o['ran'] && !$o['stored'] && $o['left'] === 0
        && count($o['events']) === 1 && $e['rule'] === 'multipart_not_allowed' && $e['action'] === 'block' && $e['reason'] === REASON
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
function upload($path, $port, $type = FORM) { return run(request('POST', $path, $type, form()), $port); }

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
    $ok = $s1 === 403 && strpos($b1, 'Howdah blocked') !== false && !$ran && $again && $s2 === 200 && strpos($b2, 'uri=/next ') !== false
        && substr_count($log, 'multipart_not_allowed') === 1 && strpos($log, 'fastcgi_smuggle') === false;
    if ($socks) { $ok = $ok && $before !== '' && $before === $after; }
    return array($ok, "first=$s1 reusable=" . (int) $again . " ran=" . (int) $ran . " next=$s2 " . substr($b2, 0, 60)
        . ($socks ? " sockets=$before -> $after" : '') . ' log=' . substr($log, 0, 200));
}
function sockets($port) {
    $f = connect($port);
    send($f, request('GET', '/sockets'));
    list(, $b) = receive($f);
    fclose($f);
    return preg_match('/sockets=(\S+)/', $b, $m) ? $m[1] : '';
}
function info_row($want) {
    global $port;
    $f = connect($port);
    send($f, request('GET', '/info'));
    list(, $b) = receive($f);
    fclose($f);
    row('phpinfo', strpos($b, "ROW:$want.") !== false, substr($b, 0, 200));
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
    // The front controller itself is not listed either.
    $o = upload('/index.php', $port);
    row('unlisted-front-controller', refused($o), $o['detail']);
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
    $f = connect($port);
    send($f, request('GET', '/pid'));
    list(, $b) = receive($f);
    fclose($f);
    row('translation-on', strpos($b, 'translation=1 ') !== false, $b);
    $o = upload('/up', $port);
    row('listed', worked($o), $o['detail']);
    $o = upload('/admin/save', $port);
    row('unlisted', refused($o), $o['detail']);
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
    $b = upload('/orders/2/files', $port);
    $p = array_merge(proposals($a), proposals($b));
    row('proposed-once', worked($a) && worked($b) && $a['pid'] === $b['pid']
        && $p === array("multipart_not_allowed/log proposed: [body_gate] multipart_paths = ['/orders/*/files']"), implode(' | ', $p) . " {$a['detail']}");
    $o = upload('/gone/upload?status=404', $port);
    row('not-after-404', $o['status'] === 404 && $o['ran'] && $o['stored'] && !proposals($o), implode(' | ', proposals($o)) . " {$o['detail']}");
    $o = upload('/gone/upload', $port);
    row('after-200', worked($o) && count(proposals($o)) === 1, implode(' | ', proposals($o)) . " {$o['detail']}");
    $o = upload('/up', $port);
    row('listed-not-proposed', worked($o) && !proposals($o), implode(' | ', proposals($o)) . " {$o['detail']}");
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
