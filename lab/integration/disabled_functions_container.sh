#!/bin/sh
# In-container half of the disable_functions lab (see disabled_functions.sh).
#
# FUNCS has functions from every hook file that swaps functions, all disabled at
# once. For each, function_exists(), and on PHP before 8 the return value and the
# warning of a call, must equal those of the same PHP without Howdah. That run
# (`without`) must itself say that the function does not exist.
#
#   default    no config file.
#   armed      every hook on, in block mode.
#   fpm        the same two on php-fpm, with the functions (and error_log) disabled
#              by one pool's php_admin_value.
#   classes    disable_classes, with and without the armed hooks: no difference.
#   enabled    control: with nothing disabled, the armed hooks do refuse, so the
#              armed config really reaches these functions.
#
# The guard on mail() and error_log() for no_new_privs is on web servers only, so
# only the fpm rows have it.
#
# Arg 1: cargo feature (php5 | php7 | php8).
set -u
WORK=/tmp/work; mkdir -p "$WORK"
VER=$(php -n -r 'echo PHP_VERSION;'); PHPID=$(php -n -r 'echo PHP_VERSION_ID;')
FAILS=0
pass() { echo "PASS [$VER] $1"; }
fail() { echo "FAIL [$VER] $1"; FAILS=$((FAILS+1)); }

export CARGO_TARGET_DIR=/tmp/t
cd /src || exit 1
if ! cargo build -p howdah-ext --features "$1" --release > "$WORK/build.log" 2>&1; then
  tail -30 "$WORK/build.log"; fail "build"; exit 1
fi
cp /tmp/t/release/libhowdah_ext.so "$WORK/howdah.so"

# mysqli, for sql_hook.c: from PHP's own source, or the distribution's package.
if command -v docker-php-ext-install > /dev/null; then docker-php-ext-install mysqli > "$WORK/mysqli.log" 2>&1
else yum install -y php-mysql > "$WORK/mysqli.log" 2>&1; fi
php -m | grep -qix mysqli || { tail -5 "$WORK/mysqli.log"; fail "no mysqli"; }

# sink_hook exec, unserialize; env_hook putenv; file_hook readfile, unlink;
# ssrf_hook fopen, fsockopen, curl_init, rename, copy; legacy_hook mail, usort,
# curl_setopt (also ssrf_hook), simplexml_load_string; sql_hook mysqli_query.
FUNCS="exec unserialize putenv readfile unlink fopen fsockopen curl_init rename copy mail usort curl_setopt simplexml_load_string mysqli_query"
[ "$PHPID" -lt 80000 ] && FUNCS="$FUNCS create_function assert"

cat > "$WORK/t.php" <<'PHP'
<?php
$GLOBALS['w'] = array();
function note($no, $msg) { $GLOBALS['w'][] = $msg; return true; }
set_error_handler('note');
foreach (isset($_GET['f']) ? explode(',', $_GET['f']) : array_slice($argv, 1) as $f) {
    $line = $f . ' exists=' . var_export(function_exists($f), true);
    if (PHP_VERSION_ID < 80000) {
        $GLOBALS['w'] = array();
        // Arguments that a hook in block mode would look at.
        $a = 'php://filter/resource=/etc/passwd'; $b = '/tmp/work/x.php';
        $r = $f($a, $b);
        $line .= ' returns=' . var_export($r, true) . ' warnings=' . implode(' / ', $GLOBALS['w']);
    }
    echo $line, "\n";
}
PHP
# A class in disable_classes loses all its methods: there is nothing to swap.
cat > "$WORK/c.php" <<'PHP'
<?php
foreach (array('DOMDocument', 'loadXML', 'SimpleXMLElement', '__construct', 'mysqli', 'query', 'PharData', '__construct') as $i => $n) {
    if ($i % 2) { echo $c, ' ', var_export(class_exists($c), true), ' ', var_export(method_exists($c, $n), true), "\n"; }
    $c = $n;
}
PHP
cat > "$WORK/armed.toml" <<'T'
mode = "block"
no_new_privs = true
[sinks]
mode = "block"
[sinks.unserialize]
mode = "block"
[sinks.ssrf]
mode = "block"
rebind = "block"
scheme = "block"
redirect = "block"
[sinks.phar]
mode = "block"
[sinks.sql_query]
mode = "block"
[behavior]
mode = "block"
risky_env = "block"
deny_php_writes = true
T
DIS=$(echo "$FUNCS" | tr ' ' ,)
# run <out file> <php options...>
run() {
  _out=$1; shift
  # shellcheck disable=SC2086
  php -d display_errors=stderr -d log_errors=0 "$@" "$WORK/t.php" $FUNCS > "$_out" 2> "$_out.err"
}
HD="-d extension=$WORK/howdah.so -d howdah.log=$WORK/events.log"

# same <label> <functions> <without file> <with file>: one row per function.
same() {
  for f in $2; do
    _w=$(grep "^$f " "$3"); _h=$(grep "^$f " "$4")
    if [ -n "$_h" ] && [ "$_w" = "$_h" ]; then pass "$1: $_h"; else fail "$1: '$_h', without Howdah '$_w'"; fi
  done
}

run "$WORK/without" -d disable_functions="$DIS"
if [ "$(grep -c 'exists=false' "$WORK/without")" = "$(echo "$FUNCS" | wc -w)" ]; then pass "without: all functions are disabled"
else fail "without: $(cat "$WORK/without")"; fi

for cfg in default armed; do
  C=""; [ "$cfg" = armed ] && C="-d howdah.config=$WORK/armed.toml"
  # shellcheck disable=SC2086
  if php $HD $C --ri howdah | grep -q INVALID; then fail "$cfg: the config is invalid"; php $HD $C --ri howdah; fi
  # shellcheck disable=SC2086
  run "$WORK/$cfg" $HD $C -d disable_functions="$DIS"
  same "$cfg" "$FUNCS" "$WORK/without" "$WORK/$cfg"
  if [ -s "$WORK/$cfg.err" ]; then fail "$cfg, stderr: $(head -3 "$WORK/$cfg.err")"; fi
done

# ------------------------------------------------------------------- php-fpm
FUNCS_FPM="$FUNCS error_log"
cat > "$WORK/fpm.conf" <<CONF
[global]
error_log = $WORK/fpm.out
daemonize = no
[www]
user = nobody
group = $(id -gn nobody)
listen = 127.0.0.1:9000
pm = static
pm.max_children = 1
php_admin_value[disable_functions] = $(echo "$FUNCS_FPM" | tr ' ' ,)
CONF
# A FastCGI GET of t.php?f=<argv[1]>; prints the body.
cat > "$WORK/get.php" <<'PHP'
<?php
$f = @stream_socket_client('tcp://127.0.0.1:9000', $e, $m, 5) or exit(1);
stream_set_timeout($f, 20);
$params = '';
foreach (array('SCRIPT_FILENAME' => '/tmp/work/t.php', 'SCRIPT_NAME' => '/t.php', 'REQUEST_URI' => '/t.php',
    'QUERY_STRING' => 'f=' . $argv[1], 'REQUEST_METHOD' => 'GET', 'SERVER_PROTOCOL' => 'HTTP/1.1',
    'GATEWAY_INTERFACE' => 'CGI/1.1', 'REMOTE_ADDR' => '127.0.0.1') as $k => $v) {
    $params .= chr(strlen($k)) . pack('N', strlen($v) | 0x80000000) . $k . $v;
}
$rec = function ($type, $data) { return pack('CCnnCC', 1, $type, 1, strlen($data), 0, 0) . $data; };
fwrite($f, $rec(1, pack('nCx5', 1, 0)) . $rec(4, $params) . $rec(4, '') . $rec(5, ''));
$out = '';
while (strlen($h = (string) stream_get_contents($f, 8)) === 8) {
    $r = unpack('Cv/Ctype/nid/nlen/Cpad/Cx', $h);
    $d = $r['len'] + $r['pad'] ? stream_get_contents($f, $r['len'] + $r['pad']) : '';
    if ($r['type'] === 6) { $out .= substr($d, 0, $r['len']); }
    if ($r['type'] === 3) { break; }
}
$body = explode("\r\n\r\n", $out, 2);
echo isset($body[1]) ? $body[1] : '';
PHP
# fpm <out file> <php options...>: two requests to one worker, the second one counts.
fpm() {
  _out=$1; shift
  php-fpm -F -y "$WORK/fpm.conf" -d html_errors=0 -d date.timezone=UTC "$@" > "$WORK/start.out" 2>&1 & _pid=$!
  _i=0
  until php -n "$WORK/get.php" "$(echo "$FUNCS_FPM" | tr ' ' ,)" > "$_out" 2> /dev/null && [ -s "$_out" ]; do
    _i=$((_i+1))
    if [ "$_i" -gt 50 ]; then fail "php-fpm did not answer"; cat "$WORK/start.out" "$WORK/fpm.out"; break; fi
    sleep 0.2
  done
  php -n "$WORK/get.php" "$(echo "$FUNCS_FPM" | tr ' ' ,)" > "$_out"
  kill "$_pid"; wait "$_pid"
}
fpm "$WORK/fpm-without"
if [ "$(grep -c 'exists=false' "$WORK/fpm-without")" = "$(echo "$FUNCS_FPM" | wc -w)" ]; then pass "fpm, without: all functions are disabled"
else fail "fpm, without: $(cat "$WORK/fpm-without")"; fi
# shellcheck disable=SC2086
fpm "$WORK/fpm-default" $HD
same "fpm, default" "$FUNCS_FPM" "$WORK/fpm-without" "$WORK/fpm-default"
# shellcheck disable=SC2086
fpm "$WORK/fpm-armed" $HD -d howdah.config="$WORK/armed.toml"
same "fpm, armed" "$FUNCS_FPM" "$WORK/fpm-without" "$WORK/fpm-armed"

NOCLASS="-d disable_classes=DOMDocument,SimpleXMLElement,mysqli,PharData -d display_errors=stderr"
# shellcheck disable=SC2086
_w=$(php $NOCLASS "$WORK/c.php" 2>&1); _h=$(php $HD -d howdah.config="$WORK/armed.toml" $NOCLASS "$WORK/c.php" 2>&1)
case "$_w" in *"SimpleXMLElement true false"*) ;; *) fail "classes, without: $_w" ;; esac
if [ "$_w" = "$_h" ]; then pass "classes: $(echo $_h)"; else fail "classes: '$_h', without Howdah '$_w'"; fi

# enabled <function> <PHP code that calls it>
enabled() {
  : > "$WORK/events.log"
  # shellcheck disable=SC2086
  php $HD -d howdah.config="$WORK/armed.toml" -d display_errors=0 -r "$2" > /dev/null 2>&1
  if grep -q '"action":"block"' "$WORK/events.log"; then pass "enabled: $1 is refused"; else fail "enabled: no block event for $1"; fi
}
enabled exec '@exec("true");'
enabled putenv '@putenv("LD_PRELOAD=x");'
enabled readfile '@readfile("php://filter/resource=/etc/hostname");'
enabled fopen '@fopen("http://127.0.0.1:1/", "r");'
enabled mail '@mail("a@b.c", "s", "b", "From: a@b.c", "-OQueueDirectory=/tmp");'

echo "== [$VER] disabled_functions: $FAILS FAIL =="
[ "$FAILS" = 0 ]
