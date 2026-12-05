#!/bin/sh
# In-container half of the correlation-sources test (input_reaches_sink: JSON
# and raw request bodies, request headers, the table policy, the unserialize
# and outbound-URL targets; Layer 2 on JSON string values).
# Runs inside a howdah-dev-php<ver> image, against the PHP built-in web server
# (default) or php-fpm behind the nginx sidecar correlation_sources.sh starts.
#
# The fixtures are harmless shapes only: a request value such as
# `echo CS_MARKER_JSON` reaching system(), a serialized stdClass, and a URL on
# 127.0.0.1 served by a second built-in server that answers "CS_PONG".
#
# Asserts (see the design note, docs/superpowers/specs/2026-12-06-...):
#   - a JSON body string value, the raw body, and a request header value that
#     reach a sink verbatim each write one input_reaches_sink event naming the
#     source; the call still runs; nothing of the value is logged
#   - WHEN the body is known: a POST body is read by PHP before the script, a
#     PUT body only when the script reads php://input (both pinned)
#   - Layer 2 scans JSON string values (log by default; block refuses a POST
#     before the script runs)
#   - the table: junk in one source cannot push out a value of another, and
#     junk in the same source cannot push a chosen value out every time
#   - unserialize: only a request value with object tokens, as the whole
#     argument; outbound calls: whole URL or host, logged, never refused
#   - each switch silences its own part; block mode refuses unserialize
#   - the benign JSON corpus writes no Layer 2 and no correlation event
#   - nothing remembered survives its request (unread body drained by PHP)
#
# Arg 1: cargo feature (php5|php7|php8). Arg 2: cli-server (default) | fpm.
set -eu

FEATURE="${1:-php8}"
SAPI="${2:-cli-server}"
if [ "$SAPI" = fpm ]; then WORK=/work; else WORK=/tmp/howdah-cs; fi
APP="$WORK/app"
LOG="$WORK/events.log"
CORPUS=/src/lab/integration/corpus
PORT=8096
PONG_PORT=8097
SRV=""
PONG=""
rm -rf "$WORK/app" "$WORK/pong"; mkdir -p "$APP/tpl" "$WORK/pong"
: > "$LOG"; chmod 666 "$LOG"

PHPV=$(php -r 'echo PHP_MAJOR_VERSION;')
PHPVER=$(php -r 'echo PHP_VERSION;')
echo "== php $PHPVER / $SAPI / building howdah-ext ($FEATURE) =="
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/t}"
cd /src
cargo build -p howdah-ext --features "$FEATURE" --release 2>&1 | tail -3
cp "$CARGO_TARGET_DIR/release/libhowdah_ext.so" "$WORK/howdah.so"

printf 'CS_PONG' > "$WORK/pong/pong.txt"
printf '<?php echo "TPL_RAN\\n";' > "$APP/tpl/dashboard.php"
printf 'local file body\n' > "$APP/local.txt"

cat > "$APP/index.php" <<'PHP'
<?php
$t = isset($_GET['t']) ? $_GET['t'] : '';
function body() { return file_get_contents('php://input'); }
switch ($t) {
    // --- JSON body string values ---
    case 'json_sys':    $d = json_decode(body(), true); system($d['job']['cmd']); break;
    case 'json_eval':   $d = json_decode(body(), true); eval($d['args'][1]); break;
    // --- when is the body known? (the sink argument is FIXED here) ---
    case 'fixed_unread':       system('echo CS_MARKER_TIMING'); break;
    case 'fixed_then_read':    system('echo CS_MARKER_TIMING'); $n = strlen(body()); break;
    case 'read_then_fixed':    $n = strlen(body()); system('echo CS_MARKER_TIMING'); break;
    // --- the raw body as one value ---
    case 'raw_sys':     system(body()); break;
    case 'raw_eval':    eval(body()); break;
    // --- request headers ---
    case 'hdr_sys':     system($_SERVER['HTTP_X_CS_CMD']); break;
    case 'hdr_ua':      passthru($_SERVER['HTTP_USER_AGENT']); break;
    // --- POST / cookie, for the table tests ---
    case 'post_sys':    system($_POST['c']); break;
    case 'cookie_sys':  system($_COOKIE['c']); break;
    // --- unserialize ---
    case 'unser_cookie': $o = unserialize($_COOKIE['p']); echo 'UNSER[' . gettype($o) . ']'; break;
    case 'unser_post':   $o = unserialize($_POST['p']); echo 'UNSER[' . gettype($o) . ']'; break;
    case 'unser_wrapped': $o = unserialize('a:1:{i:0;' . $_POST['p'] . '}'); echo 'UNSER[' . gettype($o) . ']'; break;
    case 'unser_fixed':  $o = unserialize('O:8:"stdClass":0:{}'); echo 'UNSER[' . gettype($o) . ']'; break;
    // --- outbound calls ---
    case 'url_fgc':     echo 'GOT[' . @file_get_contents($_POST['u']) . ']'; break;
    case 'url_fopen':   $h = @fopen($_POST['u'], 'r'); echo 'GOT[' . ($h ? fread($h, 64) : '') . ']'; break;
    case 'url_host':    echo 'GOT[' . @file_get_contents('http://' . $_GET['h'] . '/pong.txt') . ']'; break;
    case 'url_fsock':   $h = @fsockopen($_GET['h'], (int) $_GET['p'], $e, $s, 2); echo 'SOCK[' . ($h ? 'open' : 'closed') . ']'; break;
    case 'url_curl':
        $c = curl_init($_POST['u']); curl_setopt($c, CURLOPT_RETURNTRANSFER, true);
        echo 'GOT[' . curl_exec($c) . ']'; break;
    case 'url_fixed':   echo 'GOT[' . @file_get_contents('http://127.0.0.1:' . (int) $_GET['p'] . '/pong.txt') . ']'; break;
    case 'file_local':  echo 'GOT[' . @file_get_contents($_GET['f']) . ']'; break;
    // --- a benign API endpoint that reaches every correlated sink ---
    case 'benign_json':
        $d = json_decode(body(), true);
        $first = '';
        $walk = function ($v) use (&$walk, &$first) {
            if (is_string($v)) { if ($first === '') { $first = $v; } return; }
            if (is_array($v)) { foreach ($v as $x) { $walk($x); } }
        };
        $walk($d);
        system('echo ' . escapeshellarg(substr($first, 0, 200)) . ' > /dev/null');
        exec('echo FIXED_EXEC', $o);
        eval('$n = ' . var_export($first, true) . '; $len = strlen($n);');
        include __DIR__ . '/tpl/dashboard.php';
        $u = unserialize(serialize(array('cache' => $first, 'n' => 42)));
        $l = @file_get_contents(__DIR__ . '/local.txt');
        echo 'BENIGN[' . (is_array($d) ? 'json' : 'nojson') . ']';
        break;
    case 'ignore':      break;
}
echo "\nDONE t=$t\n";
PHP
# A script that never mentions the $_SERVER superglobal, for the header limit.
cat > "$APP/nohdr.php" <<'PHP'
<?php
$h = function_exists('getallheaders') ? getallheaders() : array();
$c = '';
foreach ($h as $k => $v) { if (strtolower($k) === 'x-cs-cmd') { $c = $v; } }
if ($c === '') { echo "NOHDR-UNAVAILABLE\n"; } else { system($c); }
echo "\nDONE nohdr\n";
PHP

fail() {
  echo "FAIL: $1"
  echo "--- response ---"; cat "$WORK/r.txt" 2>/dev/null
  echo "--- server.log ---"; tail -20 "$WORK/server.log" 2>/dev/null
  echo "--- event log ---"; cat "$LOG" 2>/dev/null
  stop_all
  exit 1
}
stop_srv() {
  [ -n "$SRV" ] && { kill "$SRV" 2>/dev/null || true; wait "$SRV" 2>/dev/null || true; }
  SRV=""
}
stop_all() {
  stop_srv
  [ -n "$PONG" ] && kill "$PONG" 2>/dev/null || true
}

php -t "$WORK/pong" -S 127.0.0.1:$PONG_PORT > "$WORK/pong.log" 2>&1 &
PONG=$!

if [ "$SAPI" = fpm ]; then BASE="http://127.0.0.1:8080"; else BASE="http://127.0.0.1:$PORT"; fi
U="$BASE/index.php"
PONG_URL="http://127.0.0.1:$PONG_PORT/pong.txt"

# start <toml-content>: (re)start the server with that config
start() {
  stop_srv
  printf '%b' "$1" > "$WORK/cs.toml"
  if [ "$SAPI" = fpm ]; then
    cat > "$WORK/fpm.conf" <<EOT
[global]
error_log = $WORK/server.log
daemonize = no
[www]
listen = 127.0.0.1:9000
pm = static
pm.max_children = 1
user = root
catch_workers_output = yes
EOT
    php-fpm -R -y "$WORK/fpm.conf" -d extension="$WORK/howdah.so" -d howdah.config="$WORK/cs.toml" \
        -d howdah.log="$LOG" -d error_reporting=0 > "$WORK/fpm.out" 2>&1 &
  else
    php -d extension="$WORK/howdah.so" -d howdah.config="$WORK/cs.toml" \
        -d howdah.log="$LOG" -d error_reporting=0 \
        -t "$APP" -S 127.0.0.1:$PORT > "$WORK/server.log" 2>&1 &
  fi
  SRV=$!
  j=0
  while ! curl -s -o /dev/null "$U?t=ignore" 2>/dev/null || ! curl -s "$U?t=ignore" | grep -q '^DONE '; do
    j=$((j+1)); [ "$j" -gt 100 ] && fail "server never came up"; sleep 0.1
  done
  j=0
  while ! curl -s "$PONG_URL" | grep -q CS_PONG; do
    j=$((j+1)); [ "$j" -gt 100 ] && fail "pong server never came up"; sleep 0.1
  done
  : > "$LOG"
}

# req <curl args...>: one request; body -> r.txt; clears the log first
req() {
  : > "$LOG"
  code=$(curl -s -o "$WORK/r.txt" -w '%{http_code}' "$@") || fail "curl failed: $*"
  [ "$code" = 200 ] || fail "expected 200, got $code: $*"
  grep -q '^DONE ' "$WORK/r.txt" || fail "app did not finish: $*"
}
# req_keep: like req, but appends to the log
req_keep() {
  code=$(curl -s -o "$WORK/r.txt" -w '%{http_code}' "$@") || fail "curl failed: $*"
  [ "$code" = 200 ] || fail "expected 200, got $code: $*"
}
isc() { grep -c '"rule":"input_reaches_sink"' "$LOG" || true; }
l2c() { grep -c '"layer":2' "$LOG" || true; }
leak() {
  if grep -q 'CS_MARKER\|pong.txt\|stdClass\|X_CS_CMD\|x-cs-cmd' "$LOG"; then fail "$1: the log leaked a request value, a header name or a sink argument"; fi
}
# hit <label> <reason substring> <output marker the call must have produced>
hit() {
  [ "$(isc)" = 1 ] || fail "$1: expected exactly one input_reaches_sink event, got $(isc)"
  grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"action":"log"' || fail "$1: expected action log"
  grep '"rule":"input_reaches_sink"' "$LOG" | grep -qF "$2" || fail "$1: reason lacks '$2'"
  grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"layer":3' || fail "$1: expected layer 3"
  grep -qF "$3" "$WORK/r.txt" || fail "$1: the call did not run (detect must not interfere)"
  leak "$1"
  echo "  ok   - $1: one event ($2), call ran, value not logged"
}
quiet() {
  [ "$(isc)" = 0 ] || fail "$1: unexpected input_reaches_sink event"
  echo "  ok   - $1: no input_reaches_sink event"
}

JSON_DOC='{"job":{"name":"nightly","cmd":"echo CS_MARKER_JSON"},"args":["plain","echo \"CS_MARKER_\" . \"JSONEVAL\";"],"note":"echo CS_MARKER_TIMING"}'
JSON_ESC='{"job":{"cmd":"echo CS_MARKER_ESC 😀"}}'

# ================================================================ defaults
# The outbound-call target is opt-in; the lab turns it on to test it (test 43
# covers it off).
start '[sinks.input_correlation]\noutbound_url = true\n'

echo "-- JSON body string values"
req -H 'Content-Type: application/json' --data-binary "$JSON_DOC" "$U?t=json_sys"
hit "1 system(json_decode(php://input)[..]) whole" 'json value reached system verbatim (whole argument)' 'CS_MARKER_JSON'
req -H 'Content-Type: application/json' --data-binary "$JSON_DOC" "$U?t=json_eval"
hit "2 eval(json value) whole" 'json value reached eval verbatim (whole argument)' 'CS_MARKER_JSONEVAL'
req -H 'Content-Type: application/vnd.api+json; charset=utf-8' --data-binary "$JSON_DOC" "$U?t=json_sys"
hit "3 a +json content type" 'json value reached system verbatim (whole argument)' 'CS_MARKER_JSON'
req -H 'Content-Type: text/plain' --data-binary "$JSON_DOC" "$U?t=json_sys"
hit "4 JSON sent as text/plain is still lexed" 'json value reached system verbatim (whole argument)' 'CS_MARKER_JSON'
req --data-binary "$JSON_DOC" "$U?t=json_sys"
hit "5 JSON sent with curl's default form content type" 'json value reached system verbatim (whole argument)' 'CS_MARKER_JSON'
req -H 'Content-Type: application/json' --data-binary "$JSON_ESC" "$U?t=json_sys"
hit "6 escapes are decoded as json_decode decodes them" 'json value reached system verbatim (whole argument)' 'CS_MARKER_ESC'
req -X PUT -H 'Content-Type: application/json' --data-binary "$JSON_DOC" "$U?t=json_sys"
hit "7 a PUT body, read by the script" 'json value reached system verbatim (whole argument)' 'CS_MARKER_JSON'

echo "-- when the body is known (the command is fixed; a body string equals it)"
# A POST body is read by PHP itself before the script runs, so its values are
# known for the whole script, read or not. A PUT (PATCH, DELETE) body is read
# only when the script reads php://input, so a sink call before that cannot be
# correlated, and neither can the script have used the value.
timing() { # label method case expect(hit|quiet)
  req -X "$2" -H 'Content-Type: application/json' --data-binary "$JSON_DOC" "$U?t=$3"
  grep -q 'CS_MARKER_TIMING' "$WORK/r.txt" || fail "$1: command did not run"
  got=quiet; [ "$(isc)" = 0 ] || got=hit
  [ "$got" = "$4" ] || fail "$1: body values were expected to be ${4} at the sink, observed $got"
  echo "  ok   - $1: $got"
}
timing "8 POST, script never reads the body: known at the sink" POST fixed_unread hit
timing "9 POST, sink before the script reads the body: known" POST fixed_then_read hit
timing "10 PUT, script never reads the body: not known" PUT fixed_unread quiet
timing "11 PUT, sink before the script reads the body: not known" PUT fixed_then_read quiet
timing "12 PUT, script reads the body, then the sink: known" PUT read_then_fixed hit

echo "-- the raw body as one value"
req -H 'Content-Type: text/plain' --data-binary 'echo CS_MARKER_RAW' "$U?t=raw_sys"
hit "13 system(php://input) text/plain" 'body value reached system verbatim (whole argument)' 'CS_MARKER_RAW'
req --data-binary 'echo CS_MARKER_RAW' "$U?t=raw_sys"
hit "14 system(php://input), curl's default content type" 'body value reached system verbatim (whole argument)' 'CS_MARKER_RAW'
req -X PUT -H 'Content-Type: application/octet-stream' --data-binary "echo 'CS_MARKER_' . 'RAWEVAL';" "$U?t=raw_eval"
hit "15 eval(php://input) PUT" 'body value reached eval verbatim (whole argument)' 'CS_MARKER_RAWEVAL'

echo "-- request headers"
req -H 'X-CS-Cmd: echo CS_MARKER_HDR' "$U?t=hdr_sys"
hit "16 system(\$_SERVER['HTTP_X_CS_CMD'])" 'header value reached system verbatim (whole argument)' 'CS_MARKER_HDR'
req -A 'echo CS_MARKER_UA' "$U?t=hdr_ua"
hit "17 passthru(\$_SERVER['HTTP_USER_AGENT'])" 'header value reached passthru verbatim (whole argument)' 'CS_MARKER_UA'
req -H "X-CS-Cmd: ' OR 1=1 -- ; cat /etc/passwd" -A "' UNION SELECT 1 --" "$U?t=ignore&x=\$_SERVER"
[ "$(l2c)" = 0 ] || fail "18: Layer 2 scanned a header value"
echo "  ok   - 18 header values are not scanned by Layer 2"
# Limit: a script that reads headers without \$_SERVER ever being built.
: > "$LOG"
curl -s -o "$WORK/r.txt" -H 'X-CS-Cmd: echo CS_MARKER_NOHDR' "$BASE/nohdr.php" || fail "19: curl failed"
if grep -q 'NOHDR-UNAVAILABLE' "$WORK/r.txt"; then
  echo "  skip - 19 getallheaders() not available on this SAPI/PHP"
else
  grep -q 'CS_MARKER_NOHDR' "$WORK/r.txt" || fail "19: command did not run"
  echo "  note - 19 limit: headers read with getallheaders(), no \$_SERVER in the script: $(isc) event(s)"
fi

echo "-- the table"
# Junk in one source cannot push out a value of another: 900 POST fields, the
# value in a cookie, 5 times.
JUNK="$WORK/junk.form"
i=0; : > "$JUNK"
while [ "$i" -lt 900 ]; do printf 'j%d=junk-value-%04d&' "$i" "$i" >> "$JUNK"; i=$((i+1)); done
printf 'last=1' >> "$JUNK"
i=0
while [ "$i" -lt 5 ]; do
  req -b 'c=echo%20CS_MARKER_COOKIE' --data-binary "@$JUNK" "$U?t=cookie_sys"
  [ "$(isc)" = 1 ] || fail "20: a cookie value was pushed out by POST junk (round $i)"
  i=$((i+1))
done
echo "  ok   - 20 900 junk POST fields never push out a cookie value (5 of 5)"
# Junk in the SAME source, placed before the value (the 1.8 table kept the
# first 64 and missed this every time): now a sample, so some rounds see it.
{ cat "$JUNK"; printf '&c=echo+CS_MARKER_PAD'; } > "$WORK/pad.form"
seen=0; i=0
while [ "$i" -lt 60 ]; do
  # Different junk each round, as a client that wants to hide would send.
  sed "s/junk-value-/junk-r$i-v-/g" "$WORK/pad.form" > "$WORK/pad-r.form"
  req --data-binary "@$WORK/pad-r.form" "$U?t=post_sys"
  grep -q 'CS_MARKER_PAD' "$WORK/r.txt" || fail "21: command did not run"
  [ "$(isc)" = 0 ] || seen=$((seen+1))
  i=$((i+1))
done
[ "$seen" -ge 1 ] || fail "21: padding hid the value in all 60 rounds"
[ "$seen" -lt 60 ] || fail "21: 901 values cannot all be kept; the test is not testing the table"
echo "  ok   - 21 900 junk POST fields before the value: seen in $seen of 60 rounds (expected about 8)"

echo "-- unserialize"
OBJ='O:8:"stdClass":1:{s:1:"a";i:1;}'
req -b "p=$(printf '%s' "$OBJ" | sed 's/"/%22/g; s/;/%3B/g; s/{/%7B/g; s/}/%7D/g')" "$U?t=unser_cookie"
hit "22 unserialize(\$_COOKIE) of a serialized object" 'cookie value reached unserialize verbatim (whole argument, serialized object)' 'UNSER[object]'
req --data-urlencode 'p=a:2:{i:0;s:3:"abc";i:1;i:42;}' "$U?t=unser_post"
grep -q 'UNSER\[array\]' "$WORK/r.txt" || fail "23: unserialize did not run"
quiet "23 unserialize(\$_POST) of scalars and arrays"
req --data-urlencode "p=$OBJ" "$U?t=unser_wrapped"
grep -q 'UNSER\[array\]' "$WORK/r.txt" || fail "24: unserialize did not run"
quiet "24 the value wrapped in a longer payload is not the whole argument"
req --data-urlencode "p=$OBJ" "$U?t=unser_fixed"
quiet "25 a fixed serialized object beside a different request value"

echo "-- outbound calls"
req --data-urlencode "u=$PONG_URL" "$U?t=url_fgc"
hit "26 file_get_contents(\$_POST['u'])" 'post value reached file_get_contents verbatim (whole URL)' 'GOT[CS_PONG]'
req --data-urlencode "u=$PONG_URL" "$U?t=url_fopen"
hit "27 fopen(\$_POST['u'])" 'post value reached fopen verbatim (whole URL)' 'GOT[CS_PONG]'
req -G --data-urlencode 't=url_host' --data-urlencode "h=127.0.0.1:$PONG_PORT" "$U"
hit "28 file_get_contents('http://' . \$_GET['h'] . '/pong.txt')" 'get value reached file_get_contents verbatim (URL host)' 'GOT[CS_PONG]'
req -G --data-urlencode 't=url_fsock' --data-urlencode 'h=127.0.0.1' --data-urlencode "p=$PONG_PORT" "$U"
hit "29 fsockopen(\$_GET['h'], port)" 'get value reached fsockopen verbatim (URL host)' 'SOCK[open]'
if php -m | grep -qx curl; then
  req --data-urlencode "u=$PONG_URL" "$U?t=url_curl"
  hit "30 curl_exec on curl_init(\$_POST['u'])" 'post value reached curl_exec verbatim (whole URL)' 'GOT[CS_PONG]'
else
  echo "  skip - 30 curl extension not loaded in this image"
fi
req -G --data-urlencode 't=url_fixed' --data-urlencode "p=$PONG_PORT" --data-urlencode 'note=http://example.test/elsewhere' "$U"
grep -q 'GOT\[CS_PONG\]' "$WORK/r.txt" || fail "31: fixed fetch did not run"
quiet "31 a fixed URL beside unrelated request values"
req -G --data-urlencode 't=file_local' --data-urlencode "f=$APP/local.txt" "$U"
grep -q 'local file body' "$WORK/r.txt" || fail "32: local read did not run"
quiet "32 a local file named by the request is not an outbound call"

echo "-- Layer 2 on JSON string values"
req -H 'Content-Type: application/json' --data-binary '{"q":"x'"'"' OR 1=1 --","page":2}' "$U?t=ignore"
[ "$(l2c)" = 1 ] || fail "33: expected one Layer 2 event, got $(l2c)"
grep -q 'sql_injection pattern in json body value' "$LOG" || fail "33: reason"
grep '"rule":"sql_injection"' "$LOG" | grep -q '"action":"log"' || fail "33: action"
if grep -q 'OR 1=1' "$LOG"; then fail "33: the log leaked the value"; fi
echo "  ok   - 33 sql_injection in a JSON string value: one Layer 2 event, log only"

echo "-- benign JSON corpus"
n=0
: > "$WORK/corpus-events.log"
for f in "$CORPUS"/json/*.json; do
  for ct in 'application/json' 'text/plain'; do
    req -H "Content-Type: $ct" --data-binary "@$f" "$U?t=benign_json"
    grep -q 'BENIGN\[json\]' "$WORK/r.txt" || fail "34: $f did not decode"
    grep -q 'TPL_RAN' "$WORK/r.txt" || fail "34: benign app did not run"
    cat "$LOG" >> "$WORK/corpus-events.log"; n=$((n+1))
  done
  req -X PUT -H 'Content-Type: application/json' --data-binary "@$f" "$U?t=benign_json"
  cat "$LOG" >> "$WORK/corpus-events.log"; n=$((n+1))
done
c=$(grep -c '"rule":"input_reaches_sink"\|"layer":2' "$WORK/corpus-events.log" || true)
[ "$c" = 0 ] || { cp "$WORK/corpus-events.log" "$LOG"; fail "34: benign JSON corpus produced $c Layer 2 / input_reaches_sink events"; }
echo "  ok   - 34 benign JSON corpus ($n requests) against a sink-using API endpoint: zero Layer 2 and zero input_reaches_sink events"

echo "-- nothing outlives its request"
# Request A leaves a PUT body unread (PHP drains it after the request is over);
# request B has no body and runs a fixed command equal to a string of A's body.
: > "$LOG"
req_keep -X PUT -H 'Content-Type: application/json' --data-binary "$JSON_DOC" "$U?t=ignore"
req_keep "$U?t=fixed_unread"
grep -q 'CS_MARKER_TIMING' "$WORK/r.txt" || fail "35: command did not run"
[ "$(isc)" = 0 ] || fail "35: a value of the previous request's body was still remembered"
# ... and the worker is not left confused: the next request is its own.
req -H 'Content-Type: application/json' --data-binary "$JSON_DOC" "$U?t=json_sys"
hit "35 an unread, drained body is not remembered into the next request" 'json value reached system verbatim (whole argument)' 'CS_MARKER_JSON'
: > "$LOG"
req_keep -H 'Content-Type: application/json' --data-binary "$JSON_DOC" "$U?t=ignore"
req_keep "$U?t=fixed_unread"
[ "$(isc)" = 0 ] || fail "36: a POST body value outlived its request"
echo "  ok   - 36 a POST body's values are gone in the next request"

# ================================================================ switches
start '[sinks.input_correlation]\nbody = false\n'
req -H 'Content-Type: application/json' --data-binary "$JSON_DOC" "$U?t=json_sys"
quiet "37 body = false: JSON values"
req -H 'Content-Type: text/plain' --data-binary 'echo CS_MARKER_RAW' "$U?t=raw_sys"
quiet "38 body = false: the raw body"
req -H 'X-CS-Cmd: echo CS_MARKER_HDR' "$U?t=hdr_sys"
hit "39 body = false leaves headers on" 'header value reached system verbatim (whole argument)' 'CS_MARKER_HDR'
req -H 'Content-Type: application/json' --data-binary '{"q":"x'"'"' OR 1=1 --"}' "$U?t=ignore"
[ "$(l2c)" = 1 ] || fail "40: body = false must not switch off Layer 2 on JSON"
echo "  ok   - 40 body = false leaves the Layer 2 scan of JSON values on"

start '[sinks.input_correlation]\nheaders = false\nunserialize = false\noutbound_url = false\n'
req -H 'X-CS-Cmd: echo CS_MARKER_HDR' "$U?t=hdr_sys"
quiet "41 headers = false"
req --data-urlencode "p=$OBJ" "$U?t=unser_post"
grep -q 'UNSER\[object\]' "$WORK/r.txt" || fail "42: unserialize did not run"
quiet "42 unserialize = false"
req --data-urlencode "u=$PONG_URL" "$U?t=url_fgc"
grep -q 'GOT\[CS_PONG\]' "$WORK/r.txt" || fail "43: fetch did not run"
quiet "43 outbound_url = false"
req -H 'Content-Type: application/json' --data-binary "$JSON_DOC" "$U?t=json_sys"
hit "44 the three switches leave the rest on" 'json value reached system verbatim (whole argument)' 'CS_MARKER_JSON'

start '[sinks.input_correlation]\nmode = "off"\n'
req -H 'Content-Type: application/json' --data-binary "$JSON_DOC" "$U?t=json_sys"
quiet "45 mode off"

# ================================================================ block
start '[sinks.input_correlation]\nmode = "block"\noutbound_url = true\n'
req -H 'Content-Type: application/json' --data-binary "$JSON_DOC" "$U?t=json_sys"
if grep -q 'CS_MARKER_JSON' "$WORK/r.txt"; then fail "46: the command ran despite block"; fi
grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"action":"block"' || fail "46: no block event"
echo "  ok   - 46 block: a JSON value reaching system is refused, script continued"
req --data-urlencode "p=$OBJ" "$U?t=unser_post"
grep -q 'UNSER\[boolean\]' "$WORK/r.txt" || fail "47: unserialize was not refused"
grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"action":"block"' || fail "47: no block event"
echo "  ok   - 47 block: unserialize of a request-supplied object returns false"
req --data-urlencode "u=$PONG_URL" "$U?t=url_fgc"
grep -q 'GOT\[CS_PONG\]' "$WORK/r.txt" || fail "48: an outbound call was refused; it must only ever be logged"
grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"action":"log"' || fail "48: expected a log event"
echo "  ok   - 48 block: an outbound call is still only logged"

# ================================================================ Layer 2 block
start '[inspect]\nmode = "block"\n'
: > "$LOG"
code=$(curl -s -o "$WORK/r.txt" -w '%{http_code}' -H 'Content-Type: application/json' \
       --data-binary '{"q":"x'"'"' OR 1=1 --"}' "$U?t=fixed_unread") || fail "49: curl failed"
[ "$code" = 403 ] || fail "49: expected 403, got $code"
if grep -q 'CS_MARKER_TIMING' "$WORK/r.txt"; then fail "49: the script ran before the refusal"; fi
grep '"rule":"sql_injection"' "$LOG" | grep -q '"action":"block"' || fail "49: no block event"
echo "  ok   - 49 [inspect] block: a POST with an injection-shaped JSON value is refused before the script"
req -H 'Content-Type: application/json' --data-binary "@$CORPUS/json/cms_article.json" "$U?t=benign_json"
grep -q 'BENIGN\[json\]' "$WORK/r.txt" || fail "50: a benign JSON body was refused in block mode"
echo "  ok   - 50 [inspect] block: a benign JSON body passes"

# ================================================================ exception
start "exceptions_log = true\n[sinks.input_correlation]\noutbound_url = true\n[[exceptions]]\nrule = \"sinks.input_reaches_sink\"\nscript = \"$APP/index.php\"\nreason = \"lab webhook sender\"\n"
req --data-urlencode "u=$PONG_URL" "$U?t=url_fgc"
grep -q 'GOT\[CS_PONG\]' "$WORK/r.txt" || fail "51: fetch did not run"
if grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"action":"log"'; then fail "51: exception did not silence the rule"; fi
grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"action":"excepted"' || fail "51: no excepted line with exceptions_log"
echo "  ok   - 51 [[exceptions]] by script silences the outbound-call event"

stop_all
echo "PASS ($PHPVER $SAPI)"
