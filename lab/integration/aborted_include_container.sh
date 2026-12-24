#!/bin/sh
# In-container half of the aborted_include lab (see aborted_include.sh): Apache
# mod_php prefork with one child, so getmypid() names the worker and the next
# request is always served by the worker under test or its replacement.
#
# Two outer scripts include /i_<ending>.php with virtual(): v.php from its main
# body, vf.php from inside a function. Each writes a marker once virtual() has
# returned.
#
# Endings that abort the include. On PHP 8.0 and later each must end the worker
# before the outer script goes on, with exactly one event:
#   uerr    unhandled E_USER_ERROR
#   time    set_time_limit(1) runs out
#   mem     memory_limit runs out (oom_exit = false, so it is PHP's own error)
#   disc    the client stops reading
#   deep    the include calls virtual() itself, and that inner include aborts
# Endings that do not: the outer script goes on, same worker, no event.
#   normal, exit (inside a function), exc (uncaught), caught (an Error),
#   uerrh (handled E_USER_ERROR), req (missing require),
#   disci (the client stops reading, ignore_user_abort on),
#   shutdown (virtual() called as a shutdown function: no script frame)
# The quiet-* rows need the whole page as well: virtual() nested in virtual(),
# from a destructor, through call_user_func, with an ob_start callback, inside a
# fiber whose include uses a fiber of its own, and an include that suspends the
# outer fiber. fiber-abort is an abort inside a virtual() called from a fiber; it
# ends the worker like the others. Fibers need PHP 8.1.
# And parse (the included file does not parse): no event, same worker. PHP itself
# does not return to the outer script there, with Howdah or without.
# Before PHP 8.0 nothing may end the worker. Under off-key and off-mode neither,
# and there the rows also show that the outer script really goes on after an
# aborted include.
#
# xbithack: virtual() from an executable .html page starts a nested request, and
# its end leaves the same sign as an abort. The nests-xbithack row proves that
# this Apache nests there (nested_request ends the worker). Under no-nested
# (nested_request = false) the page must render in the same worker with no event,
# and an ordinary abort in the next request of that worker must still be caught.
# Under disable-virtual (disable_functions=virtual) only the phpinfo row is read.
#
# Every case checks that the include started and ended the way it is named for
# (response, PHP's error log or a marker), so a request that never got there
# cannot pass. After every case one plain request must answer 200.
#
# Args: $1 cargo feature (php7|php8); $2 results TSV.
# Rows: phpver <TAB> scenario <TAB> PASS|FAIL|SKIP <TAB> detail
set -u
FEATURE="$1"
RESULTS="$2"
WORK=/work; LOG=$WORK/events.log; APP=/var/www/html
mkdir -p "$APP/xb" "$WORK/marker"
: > "$LOG"; : > "$RESULTS"; : > "$WORK/php.err"
chmod 755 "$WORK"; chmod 777 "$WORK/marker"; chmod 666 "$LOG" "$WORK/php.err"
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
cat > "$APP/v.php" <<'PHP'
<?php echo "a-";
virtual("/i_" . $_GET["t"] . ".php");
file_put_contents('/work/marker/resumed', getmypid());
echo "-OUTER-DONE";
PHP
cat > "$APP/vf.php" <<'PHP'
<?php function outer() {
    echo "a-";
    virtual("/i_" . $_GET["t"] . ".php");
    file_put_contents('/work/marker/resumed', getmypid());
    return "-OUTER-DONE";
}
echo outer();
PHP
cat > "$APP/shut.php" <<'PHP'
<?php function after() { file_put_contents('/work/marker/resumed', getmypid()); echo "-OUTER-DONE"; }
echo "a-";
register_shutdown_function('virtual', "/i_" . $_GET["t"] . ".php");
register_shutdown_function('after');
PHP
echo '<?php echo "inc";' > "$APP/inc.php"
echo '<?php echo "a-"; virtual("/inc.php"); echo "-b";' > "$APP/xb/page.html"; chmod 755 "$APP/xb/page.html"
cat > "$APP/cuf.php" <<'PHP'
<?php echo "a-";
call_user_func('virtual', "/i_" . $_GET["t"] . ".php");
file_put_contents('/work/marker/resumed', getmypid());
echo "-OUTER-DONE";
PHP
cat > "$APP/ob.php" <<'PHP'
<?php ob_start(function ($b) { file_put_contents('/work/marker/shape', '1'); return $b; });
echo "a-";
virtual("/i_" . $_GET["t"] . ".php");
file_put_contents('/work/marker/resumed', getmypid());
echo "-OUTER-DONE";
PHP
cat > "$APP/dtor.php" <<'PHP'
<?php class AtEnd { function __destruct() {
    virtual("/i_" . $_GET["t"] . ".php");
    file_put_contents('/work/marker/resumed', getmypid());
    echo "-OUTER-DONE";
} }
echo "a-";
$keep = new AtEnd();
PHP
cat > "$APP/fib.php" <<'PHP'
<?php echo "a-";
$fiber = new Fiber(function () {
    virtual("/i_" . $_GET["t"] . ".php");
    file_put_contents('/work/marker/resumed', getmypid());
    echo "-OUTER-DONE";
});
$fiber->start();
PHP
cat > "$APP/susp.php" <<'PHP'
<?php echo "a-";
$fiber = new Fiber(function () {
    virtual("/i_" . $_GET["t"] . ".php");
    file_put_contents('/work/marker/resumed', getmypid());
});
$fiber->start();
if ($fiber->isSuspended()) {
    file_put_contents('/work/marker/shape', '1');
    echo "-main-";
    $fiber->resume();
}
echo "-OUTER-DONE";
PHP
inc() { # $1 name, $2 code
  printf '<?php file_put_contents("/work/marker/started", "1");\n%s\n' "$2" > "$APP/i_$1.php"
}
inc normal 'echo "inc";'
inc exit 'function leave() { exit("bye"); } leave();'
inc exc 'throw new Exception("lab");'
inc caught 'try { no_such_function(); } catch (Error $e) { echo "caught"; }'
inc uerr 'trigger_error("lab-uerr", E_USER_ERROR);'
inc uerrh 'set_error_handler(function () { echo "handled"; return true; }); trigger_error("lab", E_USER_ERROR);'
inc req 'require "/no-such-file.php";'
# No marker here: a file that does not parse runs no line of it.
printf '<?php\nif (\n' > "$APP/i_parse.php"
inc time 'set_time_limit(1); while (true) {}'
inc mem 'ini_set("memory_limit", "8M"); str_repeat("x", 90000000);'
inc deep 'virtual("/i_uerr.php");'
inc nestok 'virtual("/i_normal.php"); echo "nest-done";'
inc ownfiber '$own = new Fiber(function () { Fiber::suspend(); echo "own-resumed"; }); $own->start(); $own->resume();'
inc suspend 'echo "one"; Fiber::suspend(); echo "two";'
send='for ($i = 0; $i < 100; $i++) { echo str_repeat("d", 20000); flush(); usleep(2000); } file_put_contents("/work/marker/ended", "1");'
inc disc "$send"
inc disci "ignore_user_abort(true); $send"
cat > "$APP/info.php" <<'PHP'
<?php ob_start(); phpinfo(INFO_MODULES); $h = ob_get_clean();
if (preg_match('/Aborted include guard[^<]*<\/td>\s*<td[^>]*>([^<]*)/', $h, $m)) echo "ROW:", trim($m[1]);
else echo "ROW:MISSING howdah=", extension_loaded('howdah') ? 'loaded' : 'absent';
PHP

# ---- Apache -------------------------------------------------------------------
cat > /etc/apache2/conf-enabled/zz-aborted.conf <<'CONF'
ServerName lab
<IfModule mpm_prefork_module>
  StartServers 1
  MinSpareServers 1
  MaxSpareServers 1
  ServerLimit 1
  MaxRequestWorkers 1
  MaxConnectionsPerChild 0
</IfModule>
<Directory /var/www/html/xb>
  php_admin_flag xbithack on
</Directory>
CONF
rm -f /etc/apache2/mods-enabled/mpm_prefork.conf
sed -i "s#^ErrorLog .*#ErrorLog /out/apache.err#" /etc/apache2/apache2.conf
: > /out/apache.err
CONFD=$(php -r 'echo PHP_CONFIG_FILE_SCAN_DIR;'); [ -z "$CONFD" ] && CONFD=/usr/local/etc/php/conf.d
mkdir -p "$CONFD"

# The memory case must be PHP's own fatal, so the two Howdah rules that would
# act first are off.
rest() { printf 'oom_exit = false\n[rules]\nparse_memory_estimate = "off"\n'; }
rest > "$WORK/on.toml"
{ echo 'nested_request = false'; rest; } > "$WORK/no-nested.toml"
{ echo 'aborted_include = false'; rest; } > "$WORK/off-key.toml"
{ echo 'mode = "off"'; rest; } > "$WORK/off-mode.toml"

server_start() { # $1 = config name, $2 = one more php.ini line
  cat > "$CONFD/zz-howdah.ini" <<INI
extension=$WORK/howdah.so
howdah.log=$LOG
howdah.config=$WORK/$1.toml
display_errors=1
log_errors=1
error_log=$WORK/php.err
html_errors=0
output_buffering=0
${2:-}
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
// Args: PHP version, results TSV, set (on | no-nested | off-key | off-mode).
list(, $ver, $tsv, $set) = $argv;
const LOG = '/work/events.log';
const ERR = '/work/php.err';
const REASON = 'worker ended: a script included with virtual() was aborted (CVE-2026-150630)';

function row($name, $ok, $detail) { result($name, $ok ? 'PASS' : 'FAIL', $detail); }
function result($name, $res, $detail) {
    global $ver, $tsv;
    $detail = preg_replace('/[^\x20-\x7e]+/', ' ', $detail);
    file_put_contents($tsv, "$ver\t$name\t$res\t$detail\n", FILE_APPEND);
    fwrite(STDERR, "  [$ver] $name $res: $detail\n");
}
// The cases come from 127.0.0.1 and the checks between them from 127.0.0.9, so
// an event that names the wrong request shows it in client_ip. With $leave the
// client closes once the include is sending its body.
function get($uri, $from, $leave = false) {
    $ctx = stream_context_create(array('socket' => array('bindto' => "$from:0")));
    $f = @stream_socket_client('tcp://127.0.0.1:80', $e, $m, 5, STREAM_CLIENT_CONNECT, $ctx);
    if (!$f) { return 'NOCONN'; }
    stream_set_timeout($f, 10);
    fwrite($f, "GET $uri HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n");
    $r = '';
    while (!feof($f)) {
        $x = @fread($f, 8192);
        if ($x === false || $x === '') { break; }
        $r .= $x;
        if ($leave && strpos($r, 'dddd') !== false) { break; }
    }
    fclose($f);
    return $r;
}
// The worker's pid, from a plain request that has to answer 200.
function pid() {
    for ($i = 0; $i < 60; $i++) {
        if (preg_match('/^HTTP\/1.1 200 .*pid=(\d+)$/s', get('/pid.php', '127.0.0.9'), $m)) { return $m[1]; }
        usleep(100000);
    }
    return 'none';
}
function marker($n) { clearstatcache(); return is_file("/work/marker/$n") ? file_get_contents("/work/marker/$n") : 'none'; }

// What proves that the include ended the way the case is named for: in the
// response, in PHP's error log, or whether the include ran to its end.
$proof = array(
    'normal' => '/inc/', 'exit' => '/bye/', 'exc' => '/Uncaught Exception: lab/', 'caught' => '/caught/',
    'uerr' => '/lab-uerr/', 'uerrh' => '/handled/', 'req' => '/no-such-file/', 'parse' => '/Parse error:.*i_parse\.php/',
    'time' => '/Maximum execution time/', 'mem' => '/Allowed memory size/', 'deep' => '/lab-uerr/',
    'nestok' => '/inc.*nest-done/s', 'ownfiber' => '/own-resumed/', 'suspend' => '/one.*-main-.*two/s',
);
$aborts = array('uerr', 'time', 'mem', 'disc', 'deep');
$others = array('normal', 'exit', 'exc', 'caught', 'uerrh', 'req', 'disci');

function run($page, $t) {
    global $proof;
    foreach (glob('/work/marker/*') as $f) { unlink($f); }
    $o = array('p0' => pid());
    file_put_contents(LOG, ''); file_put_contents(ERR, '');
    $resp = get("/$page.php?t=$t", '127.0.0.1', $t === 'disc' || $t === 'disci');
    // One worker: this is answered only when it is done, or replaced.
    $o['p1'] = pid();
    $o['lines'] = array(); $o['bad'] = 0;
    foreach (file(LOG, FILE_IGNORE_NEW_LINES) as $l) {
        $j = json_decode($l, true);
        if (!is_array($j)) { $o['bad']++; } elseif ($j['rule'] === 'aborted_include') { $o['lines'][] = $j; }
    }
    $o['resumed'] = marker('resumed');
    $o['resp'] = $resp;
    if ($t === 'disc') { $how = marker('ended') === 'none'; }
    elseif ($t === 'disci') { $how = marker('ended') === '1'; }
    else { $how = (bool) preg_match($proof[$t], $resp . file_get_contents(ERR)); }
    $o['ran'] = (marker('started') === '1' || $t === 'parse') && $how && $o['p0'] !== 'none' && $o['p1'] !== 'none';
    $o['detail'] = "pid={$o['p0']}->{$o['p1']} ran=" . var_export($o['ran'], true) . " resumed={$o['resumed']} events=" . count($o['lines'])
        . " badlines={$o['bad']}" . ($o['lines'] ? ' event=' . substr(json_encode($o['lines'][0]), 0, 420) : '');
    return $o;
}
// $worker: the pid the case has to start in.
function ends($page, $t, $worker = null, $prefix = '') {
    $o = run($page, $t);
    $e = $o['lines'] ? $o['lines'][0] : array();
    $ok = $o['ran'] && count($o['lines']) === 1 && $o['bad'] === 0 && $o['p0'] !== $o['p1'] && $o['resumed'] === 'none'
        && $e['reason'] === REASON && $e['action'] === 'block' && $e['client_ip'] === '127.0.0.1'
        && $e['method'] === 'GET' && $e['uri'] === "/$page.php" && ($worker === null || $o['p0'] === $worker);
    row("$prefix$page-$t", $ok, $o['detail']);
}
// The outer script goes on, in the worker it started in.
function goes_on($page, $t, $prefix = '') {
    $o = run($page, $t);
    $ok = $o['ran'] && !$o['lines'] && $o['bad'] === 0 && $o['p0'] === $o['p1'] && $o['resumed'] === $o['p0'];
    row("$prefix$page-$t", $ok, $o['detail']);
}
// goes_on, and the whole page arrived. With $shape, a marker must also show that
// the case happened as it is named.
function complete($name, $page, $t, $shape = false) {
    $o = run($page, $t);
    $whole = strpos($o['resp'], '-OUTER-DONE') !== false;
    $seen = !$shape || marker('shape') === '1';
    $ok = $o['ran'] && $whole && $seen && !$o['lines'] && $o['bad'] === 0 && $o['p0'] === $o['p1'] && $o['resumed'] === $o['p0'];
    row("quiet-$name", $ok, 'whole_page=' . var_export($whole, true) . ($shape ? ' shape=' . var_export($seen, true) : '') . " {$o['detail']}");
}
// Not an abort, but PHP does not come back to the outer script either.
function parse_error($page, $prefix = '') {
    $o = run($page, 'parse');
    $ok = $o['ran'] && !$o['lines'] && $o['bad'] === 0 && $o['p0'] === $o['p1'] && $o['resumed'] === 'none';
    row("$prefix$page-parse", $ok, $o['detail']);
}

// The xbithack page, with every event it caused.
function xbithack() {
    $o = array('p0' => pid());
    file_put_contents(LOG, '');
    $resp = get('/xb/page.html', '127.0.0.1');
    $o['p1'] = pid();
    $o['rules'] = array();
    foreach (file(LOG, FILE_IGNORE_NEW_LINES) as $l) { $j = json_decode($l, true); $o['rules'][] = is_array($j) ? $j['rule'] : 'bad-line'; }
    $o['rendered'] = (bool) preg_match('/a-.*inc.*-b/s', $resp);
    $o['detail'] = "pid={$o['p0']}->{$o['p1']} rendered=" . var_export($o['rendered'], true) . ' events=[' . implode(' ', $o['rules']) . ']';
    return $o;
}

if ($set === 'no-nested') {
    $o = xbithack();
    row('no-nested-xbithack', $o['rendered'] && !$o['rules'] && $o['p0'] !== 'none' && $o['p0'] === $o['p1'], $o['detail']);
    if (PHP_VERSION_ID >= 80000) { ends('v', 'uerr', $o['p1'], 'no-nested-after-xbithack-'); }
    else { goes_on('v', 'uerr', 'no-nested-after-xbithack-'); }
    exit;
}
if ($set === 'on') {
    $o = xbithack();
    row('nests-xbithack', $o['rules'] === array('nested_request') && $o['p0'] !== 'none' && $o['p1'] !== 'none' && $o['p0'] !== $o['p1'], $o['detail']);
}

foreach (array('v', 'vf') as $page) {
    if ($set !== 'on') {
        foreach ($aborts as $t) { goes_on($page, $t, "$set-"); }
        parse_error($page, "$set-");
        continue;
    }
    foreach ($aborts as $t) {
        if (PHP_VERSION_ID >= 80000) { ends($page, $t); } else { goes_on($page, $t); }
    }
    foreach ($others as $t) { goes_on($page, $t); }
    parse_error($page);
}
if ($set === 'on') {
    goes_on('shut', 'normal');
    complete('nested-virtual', 'v', 'nestok');
    complete('destructor', 'dtor', 'normal');
    complete('call-user-func', 'cuf', 'normal');
    complete('ob-callback', 'ob', 'normal', true);
    if (PHP_VERSION_ID >= 80100) {
        complete('fiber-own-fiber', 'fib', 'ownfiber');
        complete('fiber-suspended', 'susp', 'suspend', true);
        ends('fib', 'uerr', null, 'fiber-abort-');
    } else {
        foreach (array('quiet-fiber-own-fiber', 'quiet-fiber-suspended', 'fiber-abort-fib-uerr') as $n) {
            result($n, 'SKIP', 'fibers need PHP 8.1');
        }
    }
}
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
if php -r 'exit(PHP_VERSION_ID >= 80000 ? 0 : 1);'; then ARMED=armed; else ARMED="off (needs PHP 8.0 or later)"; fi

server_start on
info loaded "$ARMED"
client on
server_stop
server_start no-nested
client no-nested
server_stop
server_start on disable_functions=virtual
if php -r 'exit(PHP_VERSION_ID >= 80000 ? 0 : 1);'; then info info-disable-virtual "off (virtual() is not available)"
else info info-disable-virtual "$ARMED"; fi
server_stop
server_start off-key
info info-off-key "off (aborted_include = false)"
client off-key
server_stop
server_start off-mode
info info-off-mode "off (mode = off)"
client off-mode
server_stop

N=$(grep -ciE 'exit signal|segfault|heap corrupt' /out/apache.err)
if grep -q 'resuming normal operations' /out/apache.err && [ "$N" = 0 ]; then record no-crash PASS "no signal in the Apache log"
else record no-crash FAIL "$N signal lines: $(grep -iE 'exit signal|segfault|heap corrupt' /out/apache.err | head -3 | tr '\n\t' '  ')"; fi

echo "== [$PHPVER] rows done ==" >&2
