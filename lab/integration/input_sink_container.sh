#!/bin/sh
# In-container half of the input-to-sink correlation test (input_reaches_sink).
# Runs inside a howdah-dev-php<ver> image, against the PHP built-in web server.
#
# The fixtures are harmless shapes only: a request value such as
# `echo ISC_MARKER_12345` reaching system(), or a string reaching eval() that
# just echoes a marker.
#
# Asserts:
#   - default config: a GET/POST/cookie value reaching system/exec/eval/include
#     (and assert/create_function where this PHP has them) verbatim writes one
#     input_reaches_sink event, action log, naming the sink, the source and the
#     match kind; the call still runs; the value never appears in the log
#   - the rule does not depend on [inspect] or on the sink's own mode
#   - block mode refuses the call and the script continues; off is silent
#   - a script-scoped [[exceptions]] entry silences it
#   - benign shapes write no input_reaches_sink event: escapeshellarg, a plain
#     word in a command, a template name in an include path, var_export into
#     eval, a fixed command beside unrelated request values, and the benign
#     request corpora replayed against an app that uses every sink
#   - a documented limit stays a limit: a transformed value. The raw body read
#     from php://input was a limit in 1.8 and is a source now (the rest of that
#     work is in correlation_sources_container.sh)
#   - a value handed to a sink inside a Stringable object is seen like a string
#   - proc_open's array form (PHP 7.4+): a value that IS the program is an
#     event, a value that is a later argument is not (no shell reads it), and a
#     value inside the command line of `sh -c` is
#
# Arg 1: cargo feature for this image's PHP generation (php5|php7|php8).
set -eu

FEATURE="${1:-php8}"
WORK=/tmp/howdah-isc
LOG="$WORK/events.log"
CORPUS=/src/lab/integration/corpus
PORT=8094
SRV=""
rm -rf "$WORK"; mkdir -p "$WORK/app/tpl"
: > "$LOG"

PHPV=$(php -r 'echo PHP_MAJOR_VERSION;')
echo "== php $(php -r 'echo PHP_VERSION;') / building howdah-ext ($FEATURE) =="
export CARGO_TARGET_DIR=/tmp/t
cd /src
cargo build -p howdah-ext --features "$FEATURE" --release 2>&1 | tail -3
cp /tmp/t/release/libhowdah_ext.so "$WORK/howdah.so"

printf '<?php echo "TPL_HOME_RAN\\n";' > "$WORK/app/tpl/dashboard.php"
printf '<?php echo "INC_TARGET_RAN\\n";' > "$WORK/app/included_file.php"

cat > "$WORK/app/index.php" <<'PHP'
<?php
$t = isset($_GET['t']) ? $_GET['t'] : '';
class Str {
    public $v;
    function __construct($v) { $this->v = $v; }
    function __toString() { return $this->v; }
}
function argv_run($argv) {
    $p = proc_open($argv, array(1 => array('pipe', 'w')), $pipes);
    if (!is_resource($p)) { echo "\nRET[" . var_export($p, true) . "]"; return; }
    echo stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    proc_close($p);
}
switch ($t) {
    // --- a Stringable carrying the value; proc_open's array form (7.4+) ---
    case 'sys_obj':    system(new Str($_POST['c'])); break;
    case 'argv0':      argv_run(array($_GET['c'], 'ISC_MARKER_ARGV0')); break;
    case 'argv_arg':   argv_run(array('/bin/echo', $_GET['q'])); break;
    case 'argv_sh':    argv_run(array('/bin/sh', '-c', 'echo host ' . $_GET['h'])); break;
    // --- request value reaches a sink verbatim ---
    case 'sys_post':   $r = system($_POST['c']); echo "\nRET[" . var_export($r, true) . "]"; break;
    case 'sys_start':  system($_GET['c'] . ' 2>&1'); break;
    case 'sys_inside': system('echo host ' . $_GET['h']); break;
    case 'exec_cookie': exec($_COOKIE['c'], $o); echo implode("\n", $o); break;
    case 'eval_post':  eval($_POST['c']); break;
    case 'inc_get':    include $_GET['f']; break;
    case 'assert':     assert($_POST['c']); break;
    case 'cf':         $f = create_function('', $_POST['c']); if ($f) { $f(); } break;
    // --- benign shapes ---
    case 'arg':        system('echo ' . escapeshellarg($_GET['q'])); break;
    case 'word':       system('echo searching ' . $_GET['q']); break;
    case 'tpl':        include __DIR__ . '/tpl/' . $_GET['name'] . '.php'; break;
    case 'export':     eval('$v = ' . var_export($_GET['q'], true) . '; echo "V=" . strlen($v);'); break;
    case 'fixed':      system('echo FIXED_COMMAND_RAN'); break;
    case 'benign':
        // An app that uses every correlated sink on every request, with the
        // request only ever arriving as quoted data.
        $first = '';
        foreach (array($_GET, $_POST) as $src) {
            foreach ($src as $v) { if (is_string($v) && $first === '') { $first = $v; } }
        }
        system('echo ' . escapeshellarg(substr($first, 0, 200)) . ' > /dev/null');
        exec('echo FIXED_EXEC', $o);
        eval('$n = ' . var_export($first, true) . '; $len = strlen($n);');
        include __DIR__ . '/tpl/dashboard.php';
        break;
    // --- documented limits ---
    case 'b64':        system(base64_decode($_POST['c'])); break;
    case 'rawbody':    system(file_get_contents('php://input')); break;
}
echo "\nDONE get=" . count($_GET) . " post=" . count($_POST) . "\n";
PHP

fail() {
  echo "FAIL: $1"
  echo "--- response ---"; cat "$WORK/r.txt" 2>/dev/null
  echo "--- server.log ---"; tail -20 "$WORK/server.log" 2>/dev/null
  echo "--- event log ---"; cat "$LOG" 2>/dev/null
  [ -n "$SRV" ] && kill "$SRV" 2>/dev/null || true
  exit 1
}

# start <toml-content>: (re)start the built-in server with that config
start() {
  [ -n "$SRV" ] && { kill "$SRV" 2>/dev/null || true; wait "$SRV" 2>/dev/null || true; }
  printf '%b' "$1" > "$WORK/isc.toml"
  php -d extension="$WORK/howdah.so" -d howdah.config="$WORK/isc.toml" \
      -d howdah.log="$LOG" -d zend.assertions=1 -d assert.active=1 -d error_reporting=0 \
      -t "$WORK/app" -S 127.0.0.1:$PORT > "$WORK/server.log" 2>&1 &
  SRV=$!
  j=0
  while ! curl -s -o /dev/null "http://127.0.0.1:$PORT/index.php" 2>/dev/null; do
    j=$((j+1)); [ "$j" -gt 80 ] && fail "server never came up"; sleep 0.1
  done
  : > "$LOG"
}

U="http://127.0.0.1:$PORT/index.php"
# req <curl args...>: one request; body -> r.txt; clears the log first
req() {
  : > "$LOG"
  code=$(curl -s -o "$WORK/r.txt" -w '%{http_code}' "$@") || fail "curl failed: $*"
  [ "$code" = 200 ] || fail "expected 200, got $code: $*"
  grep -q '^DONE ' "$WORK/r.txt" || fail "app did not finish: $*"
}
isc() { grep -c '"rule":"input_reaches_sink"' "$LOG" || true; }
# hit <label> <reason substring> <output marker the call must have produced>
hit() {
  [ "$(isc)" = 1 ] || fail "$1: expected exactly one input_reaches_sink event, got $(isc)"
  grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"action":"log"' || fail "$1: expected action log"
  grep '"rule":"input_reaches_sink"' "$LOG" | grep -qF "$2" || fail "$1: reason lacks '$2'"
  grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"layer":3' || fail "$1: expected layer 3"
  grep -qF "$3" "$WORK/r.txt" || fail "$1: the call did not run (detect must not interfere)"
  if grep -q 'ISC_MARKER' "$LOG"; then fail "$1: the log leaked the request value / sink argument"; fi
  echo "  ok   - $1: one event ($2), call ran, value not logged"
}
quiet() {
  [ "$(isc)" = 0 ] || fail "$1: unexpected input_reaches_sink event"
  echo "  ok   - $1: no input_reaches_sink event"
}

# ---------------------------------------------------------------- defaults
start ''
req --data-urlencode 'c=echo ISC_MARKER_12345' "$U?t=sys_post"
hit "1 system(\$_POST) whole" 'post value reached system verbatim (whole argument)' 'ISC_MARKER_12345'

req -G --data-urlencode 't=sys_start' --data-urlencode 'c=echo ISC_MARKER_START' "$U"
hit "2 system(\$_GET . ' 2>&1') start" 'get value reached system verbatim (start of argument)' 'ISC_MARKER_START'

req -G --data-urlencode 't=sys_inside' --data-urlencode 'h=example.test; echo ISC_MARKER_INSIDE' "$U"
hit "3 system('echo host ' . \$_GET) inside" 'get value reached system verbatim (inside argument)' 'ISC_MARKER_INSIDE'

req -b 'c=echo%20ISC_MARKER_COOKIE' "$U?t=exec_cookie"
hit "4 exec(\$_COOKIE) whole" 'cookie value reached exec verbatim (whole argument)' 'ISC_MARKER_COOKIE'

req --data-urlencode "c=echo 'ISC_MARKER_' . 'EVAL';" "$U?t=eval_post"
hit "5 eval(\$_POST) whole" 'post value reached eval verbatim (whole argument)' 'ISC_MARKER_EVAL'

req -G --data-urlencode 't=inc_get' --data-urlencode "f=$WORK/app/included_file.php" "$U"
hit "6 include \$_GET whole" 'get value reached include verbatim (whole argument)' 'INC_TARGET_RAN'

if [ "$PHPV" -lt 8 ]; then
  req --data-urlencode "c=printf('ISC_MARKER_%s', 'ASSERT') > 0" "$U?t=assert"
  hit "7 assert(\$_POST) whole" 'post value reached assert verbatim (whole argument)' 'ISC_MARKER_ASSERT'
  req --data-urlencode "c=echo 'ISC_MARKER_' . 'CF';" "$U?t=cf"
  hit "8 create_function(\$_POST) whole" 'post value reached create_function verbatim (whole argument)' 'ISC_MARKER_CF'
else
  echo "  skip - 7/8 string assert / create_function: not code sinks on PHP 8"
fi

# The multipart path feeds the same values.
req -F 'c=echo ISC_MARKER_MULTIPART' "$U?t=sys_post"
hit "9 system(\$_POST) from a multipart field" 'post value reached system verbatim (whole argument)' 'ISC_MARKER_MULTIPART'

# ---------------------------------------------------------------- benign shapes
req -G --data-urlencode 't=arg' --data-urlencode 'q=annual report; (draft) & more' "$U"
grep -qF 'annual report; (draft) & more' "$WORK/r.txt" || fail "10: escapeshellarg echo did not run"
quiet "10 escapeshellarg(\$_GET) inside a command"

req -G --data-urlencode 't=word' --data-urlencode 'q=quarterly-report' "$U"
grep -q 'searching quarterly-report' "$WORK/r.txt" || fail "11: echo did not run"
quiet "11 a plain word spliced into a command"

req -G --data-urlencode 't=tpl' --data-urlencode 'name=dashboard' "$U"
grep -q 'TPL_HOME_RAN' "$WORK/r.txt" || fail "12: template include did not run"
quiet "12 a template name inside an include path"

req -G --data-urlencode 't=export' --data-urlencode 'q=Hello (world); $x = 1' "$U"
grep -q 'V=21' "$WORK/r.txt" || fail "13: var_export eval did not run"
quiet "13 var_export(\$_GET) inside eval'd code"

req -b 'session=4f9c2d1e8a7b6c5d4e3f2a1b0c9d8e7f; theme=solarized-dark' \
    --data-urlencode 'comment=echo FIXED_COMMAND is what the docs say to run' \
    --data-urlencode 'title=FIXED_COMMAND_RAN' "$U?t=fixed"
grep -q 'FIXED_COMMAND_RAN' "$WORK/r.txt" || fail "14: fixed command did not run"
quiet "14 a fixed command beside unrelated long request values"

# The benign request corpora, replayed against an app that reaches every
# correlated sink on every request.
n=0
: > "$WORK/corpus-events.log"
for f in "$CORPUS"/input/*.urlencoded; do
  req --data-binary "@$f" -H 'Content-Type: application/x-www-form-urlencoded' "$U?t=benign"
  cat "$LOG" >> "$WORK/corpus-events.log"; n=$((n+1))
done
while IFS= read -r q; do
  [ -n "$q" ] || continue
  req "$U?t=benign&$q"
  cat "$LOG" >> "$WORK/corpus-events.log"; n=$((n+1))
done < "$CORPUS/input/safe_queries.txt"
for f in "$CORPUS"/*.bin; do
  : > "$LOG"
  curl -s -o "$WORK/r.txt" -H 'Content-Type: multipart/form-data; boundary=CorpusB0' \
       --data-binary "@$f" "$U?t=benign" || fail "curl failed on $f"
  cat "$LOG" >> "$WORK/corpus-events.log"; n=$((n+1))
done
c=$(grep -c '"rule":"input_reaches_sink"' "$WORK/corpus-events.log" || true)
[ "$c" = 0 ] || { cp "$WORK/corpus-events.log" "$LOG"; fail "15: benign corpus produced $c input_reaches_sink events"; }
echo "  ok   - 15 benign corpora ($n requests) against a sink-using app: zero input_reaches_sink events"

# ---------------------------------------------------------------- documented limits
req --data-urlencode "c=$(printf 'echo ISC_MARKER_B64' | base64)" "$U?t=b64"
grep -q 'ISC_MARKER_B64' "$WORK/r.txt" || fail "16: decoded command did not run"
quiet "16 limit: a base64-decoded value is not the value that arrived"

req -H 'Content-Type: text/plain' --data-binary 'echo ISC_MARKER_RAWBODY' "$U?t=rawbody"

hit "17 the raw body read from php://input (a limit in 1.8)" 'body value reached system verbatim (whole argument)' 'ISC_MARKER_RAWBODY'

req --data-urlencode 'c=uptime' "$U?t=sys_post"
quiet "18 limit: a value under min_value_bytes (8) is not remembered"

# ---------------------------------------------------------------- independence
start '[inspect]\nenabled = false\n[sinks.command_exec]\nmode = "off"\n'
req --data-urlencode 'c=echo ISC_MARKER_12345' "$U?t=sys_post"
hit "19 [inspect] disabled + command_exec off" 'post value reached system verbatim (whole argument)' 'ISC_MARKER_12345'
[ "$(grep -c . "$LOG")" = 1 ] || fail "19: expected the correlation event to be the only line"

# ---------------------------------------------------------------- block
start '[sinks.input_correlation]\nmode = "block"\n'
req --data-urlencode 'c=echo ISC_MARKER_12345' "$U?t=sys_post"
if grep -q 'ISC_MARKER_12345' "$WORK/r.txt"; then fail "20: the command ran despite block"; fi
grep -q 'RET\[false\]' "$WORK/r.txt" || fail "20: system did not return false"
grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"action":"block"' || fail "20: no block event"
echo "  ok   - 20 block: call refused (false), script continued, action block"
req --data-urlencode "c=echo 'ISC_MARKER_' . 'EVAL';" "$U?t=eval_post"
if grep -q 'ISC_MARKER_EVAL' "$WORK/r.txt"; then fail "21: eval ran despite block"; fi
grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"action":"block"' || fail "21: no block event"
echo "  ok   - 21 block: eval refused, script continued"
req -G --data-urlencode 't=arg' --data-urlencode 'q=annual report; (draft) & more' "$U"
grep -qF 'annual report; (draft) & more' "$WORK/r.txt" || fail "22: benign call was refused in block mode"
quiet "22 block: the escapeshellarg shape still runs"

# ---------------------------------------------------------------- off
start '[sinks.input_correlation]\nmode = "off"\n'
req --data-urlencode 'c=echo ISC_MARKER_12345' "$U?t=sys_post"
grep -q 'ISC_MARKER_12345' "$WORK/r.txt" || fail "23: command did not run"
quiet "23 mode off"

# ---------------------------------------------------------------- min_value_bytes
start '[sinks.input_correlation]\nmin_value_bytes = 6\n'
req --data-urlencode 'c=uptime' "$U?t=sys_post"
[ "$(isc)" = 1 ] || fail "24: expected an event with min_value_bytes = 6"
echo "  ok   - 24 min_value_bytes = 6: a 6-byte value is correlated"

# ---------------------------------------------------------------- exception
start "exceptions_log = true\n[[exceptions]]\nrule = \"sinks.input_reaches_sink\"\nscript = \"$WORK/app/index.php\"\nreason = \"lab admin console\"\n"
req --data-urlencode 'c=echo ISC_MARKER_12345' "$U?t=sys_post"
grep -q 'ISC_MARKER_12345' "$WORK/r.txt" || fail "25: excepted command did not run"
if grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"action":"log"'; then fail "25: exception did not silence the rule"; fi
grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"action":"excepted"' || fail "25: no excepted line with exceptions_log"
echo "  ok   - 25 [[exceptions]] by script: silenced, logged as excepted"

# ---------------------------------------------------------------- non-string arguments
start ''
req --data-urlencode 'c=echo ISC_MARKER_OBJ' "$U?t=sys_obj"
hit "26 system(Stringable carrying \$_POST) whole" 'post value reached system verbatim (whole argument)' 'ISC_MARKER_OBJ'

if [ "$(php -r 'echo PHP_VERSION_ID;')" -ge 70400 ]; then
  req -G --data-urlencode 't=argv0' --data-urlencode 'c=/bin/echo' "$U"
  hit "27 proc_open([\$_GET, ..]): the request chose the program" 'get value reached proc_open verbatim (whole argument)' 'ISC_MARKER_ARGV0'

  req -G --data-urlencode 't=argv_arg' --data-urlencode 'q=needle; echo ISC_NOT_RUN | cat' "$U"
  grep -qF 'needle; echo ISC_NOT_RUN | cat' "$WORK/r.txt" || fail "28: the array command did not run with the value as one argument"
  quiet "28 proc_open(['/bin/echo', \$_GET]): a value as an argument is data (no shell)"

  req -G --data-urlencode 't=argv_sh' --data-urlencode 'h=example.test; echo ISC_MARKER_SH' "$U"
  hit "29 proc_open(['/bin/sh','-c', .. \$_GET]) inside" 'get value reached proc_open verbatim (inside argument)' 'ISC_MARKER_SH'

  start '[sinks.input_correlation]\nmode = "block"\n'
  req -G --data-urlencode 't=argv0' --data-urlencode 'c=/bin/echo' "$U"
  if grep -q 'ISC_MARKER_ARGV0' "$WORK/r.txt"; then fail "30: the array command ran despite block"; fi
  grep -q 'RET\[false\]' "$WORK/r.txt" || fail "30: proc_open did not return false"
  grep '"rule":"input_reaches_sink"' "$LOG" | grep -q '"action":"block"' || fail "30: no block event"
  echo "  ok   - 30 block: proc_open([\$_GET, ..]) refused (false), script continued"
else
  echo "  skip - 27-30 proc_open array command: PHP 7.4+"
fi

kill "$SRV" 2>/dev/null || true
echo "PASS"
