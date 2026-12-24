#!/bin/sh
# In-container half of the nested_request lab (see nested_request.sh): Apache
# mod_php prefork with one child, so getmypid() names the worker and the next
# request is always served by the worker under test or its replacement.
#
# Rows that must end the worker, with exactly one event each:
#   bad-chunk     malformed chunk in a multipart body, PHP ErrorDocument 400.
#   bad-flush     invalid response header, flushed while the script runs. Old
#                 Apache (2.4.25, the 5.6 image) only reports the bad header
#                 after the script has ended, so nothing nests: there the row
#                 asserts that nothing fires, and the event-* and off-* rows use
#                 body-in-script instead. Decided by when the error page ran.
#   body-in-script  the script itself reads a body with a malformed chunk.
#   early-read    malformed chunk in a body PHP reads before it calls
#                 input_filter_init; the event must still name this request.
#   early-read-kept  the same, after a request that kept its upload in place with
#                 move_uploaded_file($tmp, $tmp): that file must survive.
#   after-failed-startup  early-read, right after another client's request ran out of
#                 memory during startup: the event must still name this request.
#   drain-after-failed-startup  a file part, a field that runs PHP out of memory, then
#                 the malformed chunk: PHP meets it while it drains the rest of the
#                 body. 0 files left.
#   xbithack      an executable .html page under "xbithack on" that includes a PHP
#                 file with virtual(). Apache starts a real nested request for it.
#   event-*       the same trigger with HEAD, a made-up method, a 3,000-byte path
#                 and raw UTF-8 bytes: what the event says about the request.
#   uploads       bad-flush while the script holds an upload: 0 files left.
#   uploads-reading  malformed chunk after a complete file part: 0 files left.
# Rows that must not: the quiet-* cases, keepalive, off-key and off-mode. The
# off-* rows also show that the nested request really runs without the guard.
#   xbithack-off-*  without the guard the same page renders in one worker. Not run on
#                 5.6, where the nested request crashes PHP.
#   ordinary-event-after-failed-startup  another rule's event for the next request
#                 must name that request too (post_scan.rs, late_drain).
#   late-drain    malformed body the script never reads. Kept or replaced are
#                 both fine; at most one event, no crash, next request clean.
#   no-crash      no child died from a signal while the guard was on.
#
# Each case checks the response or a marker file too, so a request that never
# got as far as the case it is named for cannot pass.
#
# Args: $1 cargo feature (php5|php7|php8); $2 results TSV.
# Rows: phpver <TAB> scenario <TAB> PASS|FAIL|SKIP <TAB> detail
set -u
FEATURE="$1"
RESULTS="$2"
WORK=/work; LOG=$WORK/events.log; APP=/var/www/html
mkdir -p "$APP/small" "$WORK/up" "$WORK/marker"
: > "$LOG"; : > "$RESULTS"; : > "$WORK/php.err"
chmod 755 "$WORK"; chmod 777 "$WORK/up" "$WORK/marker"; chmod 666 "$LOG" "$WORK/php.err"
PHPVER=$(php -r 'echo PHP_VERSION;' 2>/dev/null || echo unknown)
record() { printf '%s\t%s\t%s\t%s\n' "$PHPVER" "$1" "$2" "$3" >> "$RESULTS"; echo "  [$PHPVER] $1 $2: $3" >&2; }

echo "== [$PHPVER] building howdah-ext ($FEATURE) ==" >&2
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/t}"
cd /src
if ! cargo build -p howdah-ext --features "$FEATURE" --release 2>"$WORK/build.err"; then
  tail -30 "$WORK/build.err" >&2; record build FAIL "cargo build failed"; exit 1
fi
cp "$CARGO_TARGET_DIR/release/libhowdah_ext.so" "$WORK/howdah.so"

# ---- the site -----------------------------------------------------------------
echo '<?php echo "pid=", getmypid();' > "$APP/pid.php"
echo '<?php echo "post ", count($_POST), " files ", count($_FILES);' | tee "$APP/post.php" > "$APP/small/post.php"
# The marker holds the pid that ran the error page, and whether badflush.php had
# finished by then: the same pid, "during", means it ran inside that request. With /work/stop it then kills the worker:
# without the guard, going back to the outer request would corrupt PHP's memory,
# and the lab must not run PHP in that state.
echo '<?php file_put_contents("/work/marker/err", getmypid() . (is_file("/work/marker/finished") ? " after" : " during")); if (is_file("/work/stop")) { posix_kill(getmypid(), 9); } echo "error page";' > "$APP/err.php"
echo '<?php http_response_code(404); echo "own 404";' > "$APP/s404.php"
echo '<?php echo "inc";' > "$APP/inc.php"
echo '<?php echo "a-"; virtual("/inc.php"); echo "-b";' > "$APP/virt.php"
echo '<?php throw new Exception("lab");' > "$APP/fatal.php"
echo '<?php header("X-Lab: a\x01b"); echo "x";' > "$APP/badhdr.php"
cat > "$APP/badflush.php" <<'PHP'
<?php
file_put_contents('/work/marker/outer', getmypid() . ' uploads=' . count(glob(ini_get('upload_tmp_dir') . '/*')));
header("X-Lab: a\x01b"); echo "x"; flush(); echo "y";
file_put_contents('/work/marker/finished', '1');
PHP
cat > "$APP/badread.php" <<'PHP'
<?php
file_put_contents('/work/marker/outer', getmypid());
file_get_contents('php://input');
file_put_contents('/work/marker/finished', '1');
PHP
mkdir -p "$APP/xb" "$APP/limited"
cp "$APP/virt.php" "$APP/xb/page.html"; chmod 755 "$APP/xb/page.html"
cp "$APP/post.php" "$APP/limited/post.php"
cat > "$APP/keep.php" <<'PHP'
<?php $tmp = $_FILES['f']['tmp_name']; if (move_uploaded_file($tmp, $tmp)) echo "kept pid=", getmypid();
PHP
cat > "$APP/info.php" <<'PHP'
<?php ob_start(); phpinfo(INFO_MODULES); $h = ob_get_clean();
if (preg_match('/Nested request guard[^<]*<\/td>\s*<td[^>]*>([^<]*)/', $h, $m)) echo "ROW:", trim($m[1]);
else echo "ROW:MISSING howdah=", extension_loaded('howdah') ? 'loaded' : 'absent';
PHP

# ---- Apache -------------------------------------------------------------------
cat > /etc/apache2/conf-enabled/zz-nested.conf <<'CONF'
ServerName lab
KeepAlive On
KeepAliveTimeout 2
LimitRequestLine 8190
<IfModule mpm_prefork_module>
  StartServers 1
  MinSpareServers 1
  MaxSpareServers 1
  ServerLimit 1
  MaxRequestWorkers 1
  MaxConnectionsPerChild 0
</IfModule>
ErrorDocument 400 /err.php
ErrorDocument 404 /err.php
ErrorDocument 413 /err.php
ErrorDocument 500 /err.php
<Directory /var/www/html/xb>
  php_admin_flag xbithack on
</Directory>
<Directory /var/www/html/limited>
  LimitRequestBody 1000
</Directory>
<Directory /var/www/html/small>
  php_admin_value memory_limit 4M
</Directory>
CONF
rm -f /etc/apache2/mods-enabled/mpm_prefork.conf
sed -i "s#^ErrorLog .*#ErrorLog /out/apache.err#" /etc/apache2/apache2.conf
: > /out/apache.err
CONFD=$(php -r 'echo PHP_CONFIG_FILE_SCAN_DIR;'); [ -z "$CONFD" ] && CONFD=/usr/local/etc/php/conf.d
mkdir -p "$CONFD"

# The quiet memory-error case must be PHP's own fatal, so the two Howdah rules
# that would act first are off.
rest() { printf 'oom_exit = false\n[rules]\nparse_memory_estimate = "off"\n'; }
rest > "$WORK/on.toml"
{ echo 'nested_request = false'; rest; } > "$WORK/off-key.toml"
{ echo 'mode = "off"'; rest; } > "$WORK/off-mode.toml"

server_start() { # $1 = config name
  cat > "$CONFD/zz-howdah.ini" <<INI
extension=$WORK/howdah.so
howdah.log=$LOG
howdah.config=$WORK/$1.toml
display_errors=1
log_errors=1
error_log=$WORK/php.err
html_errors=0
output_buffering=0
upload_tmp_dir=$WORK/up
INI
  apache2ctl start 2>"$WORK/ap.err"
  _j=0
  while [ "$(curl -s -m 2 -o /dev/null -w '%{http_code}' http://127.0.0.1/pid.php 2>/dev/null)" != 200 ]; do
    _j=$((_j+1)); [ "$_j" -gt 100 ] && { record server FAIL "never answered 200 with $1"; cat "$WORK/ap.err" >&2; exit 1; }
    sleep 0.1
  done
}
server_stop() {
  apache2ctl stop 2>/dev/null
  _j=0; while curl -s -m 1 -o /dev/null http://127.0.0.1/ 2>/dev/null; do _j=$((_j+1)); [ "$_j" -gt 60 ] && break; sleep 0.1; done
}

cat > "$WORK/client.php" <<'PHP'
<?php
// Args: PHP version, results TSV, set (on | off-key | off-mode).
list(, $ver, $tsv, $set) = $argv;
const LOG = '/work/events.log';
const ERR = '/work/php.err';
const READING = 'worker ended: a PHP request started while another was reading its body (CVE-2026-151113)';
const RUNNING = 'worker ended: a PHP request started while another was running (CVE-2026-151113)';

function row($name, $ok, $detail) { result($name, $ok ? 'PASS' : 'FAIL', $detail); }
function result($name, $res, $detail) {
    global $ver, $tsv;
    $detail = preg_replace('/[^\x20-\x7e]+/', ' ', $detail);
    file_put_contents($tsv, "$ver\t$name\t$res\t$detail\n", FILE_APPEND);
    fwrite(STDERR, "  [$ver] $name $res: $detail\n");
}
// The cases come from 127.0.0.1 and the checks between them from 127.0.0.9, so
// an event that names the wrong request shows it in client_ip.
function connect($from) {
    $ctx = stream_context_create(array('socket' => array('bindto' => "$from:0")));
    $f = @stream_socket_client('tcp://127.0.0.1:80', $e, $m, 5, STREAM_CLIENT_CONNECT, $ctx);
    if ($f) { stream_set_timeout($f, 5); }
    return $f;
}
function raw($parts, $leave = false, $from = '127.0.0.1') {
    $f = connect($from);
    if (!$f) { return 'NOCONN'; }
    // Separate writes, so Apache has handed PHP the first part before the next.
    // A closure among them looks at the server between two writes.
    foreach ((array) $parts as $p) { if ($p instanceof Closure) { $p(); } else { @fwrite($f, $p); } usleep(20000); }
    if ($leave) { fclose($f); return 'LEFT'; }
    $r = '';
    while (!feof($f)) {
        $x = @fread($f, 8192);
        if ($x === false || $x === '') { break; }
        $r .= $x;
    }
    fclose($f);
    return $r;
}
function req($method, $uri, $from = '127.0.0.1') { return raw("$method $uri HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n", false, $from); }
function pid() {
    for ($i = 0; $i < 60; $i++) {
        if (preg_match('/^HTTP\/1.1 200 .*pid=(\d+)$/s', req('GET', '/pid.php', '127.0.0.9'), $m)) { return $m[1]; }
        usleep(100000);
    }
    return 'none';
}
function marker($n) { clearstatcache(); return is_file("/work/marker/$n") ? file_get_contents("/work/marker/$n") : 'none'; }

// Run one case. Returns the response, the pids around it, and every
// nested_request line it caused ('bad' counts lines that are not valid JSON).
function run($send) {
    foreach (glob('/work/marker/*') as $f) { unlink($f); }
    foreach (glob('/work/up/*') as $f) { unlink($f); }
    $o = array('p0' => pid());
    file_put_contents(LOG, ''); file_put_contents(ERR, '');
    $o['resp'] = $send();
    // One worker: this is answered only when it is done, or replaced.
    $o['p1'] = pid();
    $o['lines'] = array(); $o['bad'] = 0;
    foreach (file(LOG, FILE_IGNORE_NEW_LINES) as $l) {
        $j = json_decode($l, true);
        if (!is_array($j)) { $o['bad']++; } elseif ($j['rule'] === 'nested_request') { $o['lines'][] = $j; }
    }
    $o['replaced'] = $o['p0'] !== 'none' && $o['p1'] !== 'none' && $o['p0'] !== $o['p1'];
    $o['kept'] = $o['p0'] !== 'none' && $o['p0'] === $o['p1'];
    $first = strtok($o['resp'], "\r\n");
    $tail = substr($o['resp'], -60);
    $o['detail'] = "pid={$o['p0']}->{$o['p1']} events=" . count($o['lines']) . " badlines={$o['bad']} response=" . ($first === false ? '(closed)' : "$first ... $tail")
        . ($o['lines'] ? ' event=' . substr(json_encode($o['lines'][0]), 0, 420) : '');
    return $o;
}
function fires($name, $send, $reason, $method, $uri, $extra = null) {
    $o = run($send);
    $e = $o['lines'] ? $o['lines'][0] : array();
    $ok = count($o['lines']) === 1 && $o['bad'] === 0 && $o['replaced'] && $e['reason'] === $reason && $e['action'] === 'block'
        && $e['client_ip'] === '127.0.0.1' && $e['method'] === $method && $e['uri'] === $uri;
    if ($extra) { list($xok, $x) = $extra($o); $ok = $ok && $xok; $o['detail'] = "$x " . $o['detail']; }
    row($name, $ok, $o['detail']);
}
function quiet($name, $send, $want) {
    $o = run($send);
    row("quiet-$name", !$o['lines'] && $o['bad'] === 0 && $o['kept'] && preg_match($want, $o['resp']), $o['detail']);
}

$part = "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n";
$file = "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\n\r\n" . str_repeat('z', 30000) . "\r\n";
function mp($body, $path = '/post.php') { return "POST $path HTTP/1.1\r\nHost: l\r\nConnection: close\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: " . strlen($body) . "\r\n\r\n$body"; }
function chunked($path, $type, $method = 'POST') { return "$method $path HTTP/1.1\r\nHost: l\r\nConnection: close\r\nContent-Type: $type\r\nTransfer-Encoding: chunked\r\n\r\n"; }
function chunk($s) { return dechex(strlen($s)) . "\r\n$s\r\n"; }
$form = 'multipart/form-data; boundary=B';
// PUT and the like: PHP leaves the body for the script.
function body_in_script($method, $path = '/badread.php') { return raw(array(chunked($path, 'application/octet-stream', $method) . chunk('abc'), "zz\r\n")); }
function late_page() { return substr(marker('err'), -6) === ' after'; }

$big = "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n" . str_repeat('m', 6000000);
// The request ran out of memory while PHP was still starting it.
function startup_failed() { return strpos(file_get_contents(ERR), 'Allowed memory size') !== false; }
$xb = function () { return req('GET', '/xb/page.html'); };

if ($set !== 'on') {
    if (PHP_VERSION_ID < 70000) {
        result("xbithack-$set", 'SKIP', 'the nested request crashes this PHP without the guard');
    } else {
        $o = run($xb);
        row("xbithack-$set", !$o['lines'] && $o['bad'] === 0 && $o['kept'] && preg_match('/a-.*inc.*-b/s', $o['resp']), $o['detail']);
    }
    // Not ended by Howdah: the nested error page ran to its last line in the
    // outer request's worker. With the guard on it never starts.
    touch('/work/stop');
    $how = 'bad-flush';
    $o = run(function () { return req('GET', '/badflush.php'); });
    if (late_page()) { $how = 'body-in-script'; $o = run(function () { return body_in_script('PUT'); }); }
    unlink('/work/stop');
    $outer = strtok(marker('outer'), ' '); $err = marker('err');
    row($set, !$o['lines'] && $o['bad'] === 0 && $outer === $o['p0'] && $err === "$outer during", "trigger=$how outer_ran_in=$outer error_page_ran_in=$err {$o['detail']}");
    exit;
}

quiet('get', function () { return req('GET', '/pid.php'); }, '/pid=\d+$/');
quiet('upload', function () use ($part, $file) { return raw(mp("$part$file--B--\r\n")); }, '/post 1 files 1$/');
// Over LimitRequestBody: mod_php runs a 413 page inside the PHP request it already
// has, before the script, so the answer is the page and then the script's output.
quiet('body-limit', function () use ($part, $file) { return raw(mp("$part$file--B--\r\n", '/limited/post.php')) . ' err=' . marker('err'); }, '/error pagepost 0 files 0 err=\d+ during$/s');
quiet('valid-chunked', function () use ($part, $form) { return raw(array(chunked('/post.php', $form) . chunk($part), chunk("--B--\r\n") . "0\r\n\r\n")); }, '/post 1 files 0$/');
quiet('errordoc-missing-file', function () { return req('GET', '/nope.html'); }, '/ 404 .*error page$/s');
quiet('errordoc-missing-php', function () { return req('GET', '/nope.php'); }, '/ 404 .*error page$/s');
quiet('script-404', function () { return req('GET', '/s404.php'); }, '/ 404 .*own 404$/s');
quiet('virtual', function () { return req('GET', '/virt.php'); /* chunked: the flush in virtual() splits it */ }, '/a-.*inc.*-b/s');
quiet('uncaught-exception', function () { return req('GET', '/fatal.php'); }, '/Uncaught/i');
quiet('client-leaves', function () use ($part) { return raw(substr(mp($part . str_repeat('q', 5000)), 0, 300), true); }, '/^LEFT$/');
quiet('startup-memory-error', function () use ($big) { return raw(mp("$big\r\n--B--\r\n", '/small/post.php')) . ' log: ' . file_get_contents(ERR); }, '/log: .*Allowed memory size/s');
quiet('bad-header-after-end', function () { $r = req('GET', '/badhdr.php'); return $r . ' err=' . marker('err'); }, '/ 500 .*err=\d+ \w+$/s');

fires('bad-chunk', function () use ($part, $form) { return raw(array(chunked('/post.php?q=secret', $form) . chunk($part), "zz\r\n")); }, READING, 'POST', '/post.php');
$o = run(function () { return req('GET', '/badflush.php?q=secret'); });
$waits = late_page();
if ($waits) {
    row('bad-flush', !$o['lines'] && $o['bad'] === 0 && $o['kept'], 'Apache reported the header after the script: nothing nested. ' . $o['detail']);
} else {
    fires('bad-flush', function () { return req('GET', '/badflush.php?q=secret'); }, RUNNING, 'GET', '/badflush.php');
}
fires('body-in-script', function () { return body_in_script('PUT'); }, READING, 'PUT', '/badread.php');
$early = function () { return raw(array(chunked('/post.php', 'application/x-www-form-urlencoded') . chunk('a=1'), "zz\r\n")); };
fires('early-read', $early, READING, 'POST', '/post.php');
$kept = '';
fires('early-read-kept', function () use ($part, $file, $early, &$kept) {
    $kept = raw(mp("$part$file--B--\r\n", '/keep.php'), false, '127.0.0.9');
    return $early();
}, READING, 'POST', '/post.php', function ($o) use (&$kept) {
    $left = glob('/work/up/*');
    $same = preg_match('/kept pid=(\d+)$/', $kept, $m) && $m[1] === $o['p0'];
    return array($same && count($left) === 1 && filesize($left[0]) === 30000, 'files_left=' . count($left) . ' kept_by=' . ($m ? $m[1] : 'none'));
});

$ran_out = false;
fires('after-failed-startup', function () use ($big, $early, &$ran_out) {
    raw(mp("$big\r\n--B--\r\n", '/small/post.php'), false, '127.0.0.9');
    $ran_out = startup_failed();
    return $early();
}, READING, 'POST', '/post.php', function () use (&$ran_out) { return array($ran_out, 'startup_failed=' . var_export($ran_out, true)); });
$seen = 0;
fires('drain-after-failed-startup', function () use ($form, $file, $big, &$seen, &$ran_out) {
    return raw(array(chunked('/small/post.php', $form) . chunk($file . $big),
        function () use (&$seen, &$ran_out) { usleep(300000); $seen = count(glob('/work/up/*')); $ran_out = startup_failed(); }, "zz\r\n"));
}, READING, 'POST', '/small/post.php', function () use (&$seen, &$ran_out) {
    $left = count(glob('/work/up/*'));
    return array($ran_out && $seen === 1 && $left === 0, 'startup_failed=' . var_export($ran_out, true) . " files_before=$seen files_left=$left");
});
$o = run(function () use ($big, $part, &$ran_out) {
    raw(mp("$big\r\n--B--\r\n", '/small/post.php'), false, '127.0.0.9');
    $ran_out = startup_failed();
    return raw(mp("--B\r\nContent-Disposition: form-data; name=\"__howdah_selftest__\"\r\n\r\n1\r\n--B--\r\n"));
});
$who = array();
foreach (file(LOG, FILE_IGNORE_NEW_LINES) as $l) { $j = json_decode($l, true); if ($j && $j['rule'] === 'self_test') { $who[] = "{$j['client_ip']} {$j['uri']}"; } }
row('ordinary-event-after-failed-startup', $ran_out && $o['kept'] && $who === array('127.0.0.1 /post.php'), 'startup_failed=' . var_export($ran_out, true) . ' named=[' . implode(', ', $who) . "] {$o['detail']}");

fires('xbithack', $xb, RUNNING, 'GET', '/xb/page.html');

$long = str_repeat('a', 2986);
foreach (array('head' => array('HEAD', ''), 'method' => array('FROBNICATE', ''), 'long-path' => array('GET', "/$long"), 'utf8-path' => array('GET', "/caf\xc3\xa9\"q")) as $n => $c) {
    list($m, $info) = $c;
    $path = $waits ? '/badread.php' : '/badflush.php';
    fires("event-$n", function () use ($waits, $m, $path, $info) { return $waits ? body_in_script($m, $path . $info) : req($m, $path . $info); },
        $waits ? READING : RUNNING, $m, substr(str_replace("\xc3\xa9", '', $path . $info), 0, 512));
}

if ($waits) {
    result('uploads', 'SKIP', 'nothing nests while a script holds an upload on this Apache; see uploads-reading');
} else {
    fires('uploads', function () use ($part, $file) { return raw(mp("$part$file--B--\r\n", '/badflush.php')); }, RUNNING, 'POST', '/badflush.php', function () {
        $left = count(glob('/work/up/*')); $m = marker('outer');
        return array($left === 0 && strpos($m, 'uploads=1') !== false, "files_left=$left script_saw=[$m]");
    });
}
// The field after the file is larger than PHP's read buffer, so the file part is
// complete before PHP reaches the bad chunk.
$seen = 0;
fires('uploads-reading', function () use ($form, $file, &$seen) {
    $field = "--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n" . str_repeat('q', 40000);
    return raw(array(chunked('/post.php', $form) . chunk($file . $field),
        function () use (&$seen) { usleep(100000); $seen = count(glob('/work/up/*')); }, "zz\r\n"));
}, READING, 'POST', '/post.php', function () use (&$seen) {
    $left = count(glob('/work/up/*'));
    return array($seen === 1 && $left === 0, "files_before=$seen files_left=$left");
});

// PHP reads a POST body at startup whatever its type, so only another method
// leaves it for the drain after the script.
$o = run(function () { return raw(array(chunked('/pid.php', 'application/octet-stream', 'PUT') . chunk('abc'), "zz\r\n")); });
$n = count($o['lines']); $e = $n ? $o['lines'][0] : null;
$okev = !$n || ($n === 1 && $o['replaced'] && $e['uri'] === '/pid.php' && $e['method'] === 'PUT' && $e['client_ip'] === '127.0.0.1');
row('late-drain', $o['bad'] === 0 && $okev && ($o['kept'] || $n === 1) && $o['p1'] !== 'none', 'error_page_ran_in=' . marker('err') . " {$o['detail']}");

$o = run(function () {
    $f = connect('127.0.0.1'); $pids = array();
    for ($i = 0; $i < 5; $i++) {
        fwrite($f, "GET /pid.php HTTP/1.1\r\nHost: l\r\n\r\n");
        $head = '';
        while (($l = fgets($f)) !== false && $l !== "\r\n") { $head .= $l; }
        if (!preg_match('/Content-Length: (\d+)/i', $head, $m)) { break; }
        $pids[] = fread($f, (int) $m[1]);
    }
    fclose($f);
    return count($pids) . ' answers, ' . count(array_unique($pids)) . ' pid';
});
row('keepalive', !$o['lines'] && $o['bad'] === 0 && $o['kept'] && $o['resp'] === '5 answers, 1 pid', $o['detail']);
PHP
client() { php -n "$WORK/client.php" "$PHPVER" "$RESULTS" "$1" || record "client-$1" FAIL "the client script failed"; }

# ---- rows ---------------------------------------------------------------------
VERSION_ROW=$(php -d extension="$WORK/howdah.so" --ri howdah | grep '^Version => ')
if [ -z "$VERSION_ROW" ]; then record loaded FAIL "php --ri howdah shows no version"; exit 1; fi

# The phpinfo row, and proof that this Apache has the extension.
info() { # $1 row name, $2 expected value
  _i=$(curl -s -m 5 http://127.0.0.1/info.php)
  if [ "$_i" = "ROW:$2" ]; then record "$1" PASS "$VERSION_ROW; $_i"; else record "$1" FAIL "$VERSION_ROW; $_i"; fi
}

server_start on
info loaded armed
client on
server_stop
# Before the off-* rows, where the lab kills the worker itself.
N=$(grep -ciE 'exit signal|segfault|heap corrupt' /out/apache.err)
if grep -q 'resuming normal operations' /out/apache.err && [ "$N" = 0 ]; then record no-crash PASS "no signal in the Apache log"
else record no-crash FAIL "$N signal lines: $(grep -iE 'exit signal|segfault|heap corrupt' /out/apache.err | head -3 | tr '\n\t' '  ')"; fi
server_start off-key
info info-off-key "off (nested_request = false)"
client off-key
server_stop
server_start off-mode
info info-off-mode "off (mode = off)"
client off-mode
server_stop

echo "== [$PHPVER] rows done ==" >&2
