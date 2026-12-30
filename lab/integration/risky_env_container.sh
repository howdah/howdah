#!/bin/sh
# In-container half of the risky_env lab (see risky_env.sh): php-fpm with one
# worker, asked over FastCGI by a small PHP client (not every image has cgi-fcgi).
#
#   control    without Howdah every call passes the variable on. The output of
#              each case is kept: under "detect" it must be byte-identical.
#   putenv, inline, proc-*, cmd-*   one line each: variable name, function and
#              file:line, never the value; the call still works.
#   inherited, param, setenv   the server sets OUTPUT_CHARSET: in the pool, as a
#              FastCGI parameter, or with Apache's SetEnv. Passing it on
#              unchanged gives no line and is not refused; another value is both.
#   repeat     ten calls in one request give one line, the next request one more.
#   quiet      other variables, a removal, a command that only mentions a name.
#   block      the calls return false; the variable is not set, nothing runs.
#   coerce     an object argument is converted once and judged.
#   off, mode-off, disabled
#   assign-*   the unexpected_binary rule logs only the name of a variable that a
#              command starts with, with a list and with observe.
#
# Arg 1: cargo feature for this image's PHP generation (php5|php7|php8).
# Arg 2: fpm (default), or apache for the setenv rows on mod_php.
set -u
FEATURE="${1:-php8}"
MODE="${2:-fpm}"
WORK=/work; APP=$WORK/app; [ "$MODE" = apache ] && APP=/var/www/html
LOG=$WORK/events.log; RAN=$WORK/ran; T=$APP/t.php
mkdir -p "$APP" "$WORK/control"
: > "$LOG"; chmod 777 "$WORK"; chmod 666 "$LOG"
PHPID=$(php -r 'echo PHP_VERSION_ID;')
VER=$(php -r 'echo PHP_VERSION;')
FAILS=0
pass() { echo "PASS [$VER] $1"; }
fail() { echo "FAIL [$VER] $1"; FAILS=$((FAILS+1)); }
skip() { echo "SKIP [$VER] $1"; }

export CARGO_TARGET_DIR=/tmp/t
cd /src || exit 1
if ! cargo build -p howdah-ext --features "$FEATURE" --release > "$WORK/build.log" 2>&1; then
  tail -30 "$WORK/build.log"; fail "build"; exit 1
fi
cp /tmp/t/release/libhowdah_ext.so "$WORK/howdah.so"

# ------------------------------------------------------------------ fixtures
# Each guarded call sits alone on a line that ends in its case name, so the
# expected line number is looked up, not hard-coded.
cat > "$T" <<'PHP'
<?php
$case = isset($_GET['c']) ? $_GET['c'] : '';
$io = array(1 => array('pipe', 'w'));
function done($h, $p) {
    if ($h === false) { return 'false'; }
    if (!is_resource($h)) { return gettype($h); }
    $out = stream_get_contents($p[1]);
    fclose($p[1]);
    return var_export($out, true) . ' rc=' . proc_close($h);
}
class Name {
    public $n = 0;
    function __toString() { return $this->n++ === 0 ? 'OUTPUT_CHARSET=UTF-7' : 'LANGUAGE=de'; }
}
$p = array();
$o = null;
$rc = null;
// The worker's own environment. Before 7.1, and for Apache's SetEnv on any
// version, getenv() has no whole array that holds the variable.
$own = PHP_VERSION_ID >= 70100 ? getenv() : array('PATH' => '/usr/bin:/bin');
if (!isset($own['OUTPUT_CHARSET'])) { $own['OUTPUT_CHARSET'] = getenv('OUTPUT_CHARSET'); }
switch ($case) {
case 'ping': echo 'PONG'; break;
case 'putenv':
    $r = @putenv('OUTPUT_CHARSET=UTF-7'); // putenv
    echo var_export($r, true), ' ', var_export(getenv('OUTPUT_CHARSET'), true), ' ', trim((string) shell_exec('printenv OUTPUT_CHARSET')); break;
case 'inline':
    $r = exec('LD_PRELOAD= printenv x', $o, $rc); // inline
    echo var_export($r, true), ' ', var_export($rc, true); break;
case 'cmd-exec':
    $r = exec('OUTPUT_CHARSET=UTF-7 printenv OUTPUT_CHARSET | tee -a /work/ran'); // cmd-exec
    echo var_export($r, true); break;
case 'cmd-system':
    $r = system('OUTPUT_CHARSET=UTF-7 printenv OUTPUT_CHARSET | tee -a /work/ran'); // cmd-system
    echo var_export($r, true); break;
case 'cmd-shell_exec':
    $r = shell_exec('OUTPUT_CHARSET=UTF-7 printenv OUTPUT_CHARSET | tee -a /work/ran'); // cmd-shell_exec
    echo var_export($r, true); break;
case 'cmd-backtick':
    $r = `OUTPUT_CHARSET=UTF-7 printenv OUTPUT_CHARSET | tee -a /work/ran`; // cmd-backtick
    echo var_export($r, true); break;
case 'cmd-passthru':
    $r = passthru('OUTPUT_CHARSET=UTF-7 printenv OUTPUT_CHARSET | tee -a /work/ran', $rc); // cmd-passthru
    echo var_export($rc, true); break;
case 'cmd-popen':
    $r = popen('OUTPUT_CHARSET=UTF-7 printenv OUTPUT_CHARSET | tee -a /work/ran', 'r'); // cmd-popen
    if ($r) { echo stream_get_contents($r), pclose($r); } else { echo var_export($r, true); } break;
case 'cmd-proc_open':
    $r = proc_open('OUTPUT_CHARSET=UTF-7 printenv OUTPUT_CHARSET | tee -a /work/ran', $io, $p); // cmd-proc_open
    echo done($r, $p); break;
case 'proc-env':
    $r = proc_open('printenv OUTPUT_CHARSET | tee -a /work/ran', $io, $p, null, array('OUTPUT_CHARSET' => 'UTF-7')); // proc-env
    echo done($r, $p); break;
case 'proc-env-list':
    $r = proc_open('printenv OUTPUT_CHARSET | tee -a /work/ran', $io, $p, null, array('A=1', 'OUTPUT_CHARSET=UTF-7')); // proc-env-list
    echo done($r, $p); break;
case 'proc-argv':
    $r = proc_open(array('sh', '-c', 'OUTPUT_CHARSET=UTF-7 printenv OUTPUT_CHARSET | tee -a /work/ran'), $io, $p); // proc-argv
    echo done($r, $p); break;
case 'proc-argv-env':
    $r = proc_open(array('sh', '-c', 'printenv OUTPUT_CHARSET | tee -a /work/ran'), $io, $p, null, array('OUTPUT_CHARSET' => 'UTF-7')); // proc-argv-env
    echo done($r, $p); break;
case 'proc-env-types':
    // An int, a reference and an ordinary entry; the caller's array is printed after the call.
    $s = 'ref';
    $env = array('B' => 1.5, 'OUTPUT_CHARSET' => 7, 'R' => &$s, 5 => 'Z=1', '' => '');
    $r = proc_open('printenv OUTPUT_CHARSET R B Z', $io, $p, null, $env); // proc-env-types
    echo done($r, $p), ' ', serialize($env), ' ', $s; break;
case 'proc-env-oddkey':
    // The name ends at the first '=', also inside a key.
    $r = proc_open('printenv OUTPUT_CHARSET', $io, $p, null, array('OUTPUT_CHARSET=UTF-7' => 'x')); // proc-env-oddkey
    echo done($r, $p); break;
case 'proc-env-nokey':
    // From 7.4 on, PHP treats an empty key like a missing one.
    $r = proc_open('printenv OUTPUT_CHARSET', $io, $p, null, array('' => 'OUTPUT_CHARSET=UTF-7')); // proc-env-nokey
    echo done($r, $p); break;
// PHP does not pass "", null and false on: the child must not see the variable.
case 'proc-env-empty':
    $r = proc_open('printenv OUTPUT_CHARSET; echo end', $io, $p, null, array('OUTPUT_CHARSET' => ''));
    echo done($r, $p); break;
case 'proc-env-null':
    $r = proc_open('printenv OUTPUT_CHARSET; echo end', $io, $p, null, array('OUTPUT_CHARSET' => null));
    echo done($r, $p); break;
case 'proc-env-false':
    $r = proc_open('printenv OUTPUT_CHARSET; echo end', $io, $p, null, array('OUTPUT_CHARSET' => false));
    echo done($r, $p); break;
case 'proc-env-true':
    $r = proc_open('printenv OUTPUT_CHARSET | tee -a /work/ran', $io, $p, null, array('OUTPUT_CHARSET' => true)); // proc-env-true
    echo done($r, $p); break;
case 'proc-env-named':
    $r = NAMED_CALL; // proc-env-named
    echo done($r, $p); break;
case 'proc-env-many':
    $env = array('OUTPUT_CHARSET' => 'UTF-7');
    for ($i = 0; $i < 3000; $i++) { $env["V$i"] = "$i"; }
    $r = proc_open('printenv OUTPUT_CHARSET V2999', $io, $p, null, $env); // proc-env-many
    echo done($r, $p); break;
case 'inherited':
    $r = proc_open('printenv OUTPUT_CHARSET', $io, $p, null, $own);
    echo done($r, $p); break;
case 'inherited-list':
    $list = array();
    foreach ($own as $k => $v) { $list[] = "$k=$v"; }
    $r = proc_open('printenv OUTPUT_CHARSET', $io, $p, null, $list);
    echo done($r, $p); break;
case 'inherited-changed':
    $own['OUTPUT_CHARSET'] = 'UTF-7';
    $r = proc_open('printenv OUTPUT_CHARSET', $io, $p, null, $own); // inherited-changed
    echo done($r, $p); break;
case 'inherited-list-changed':
    $r = proc_open('printenv OUTPUT_CHARSET', $io, $p, null, array('OUTPUT_CHARSET=UTF-7')); // inherited-list-changed
    echo done($r, $p); break;
case 'repeat':
    for ($i = 0; $i < 10; $i++) { putenv('OUTPUT_CHARSET=UTF-7'); } // repeat
    echo getenv('OUTPUT_CHARSET'); break;
case 'quiet':
    putenv('LANGUAGE=de');
    putenv('OUTPUT_CHARSET');
    exec('echo MY_LD_PRELOAD=1', $o);
    $r = proc_open('printenv LANGUAGE', $io, $p, null, array('LANGUAGE' => 'de', 'LANG=C'));
    echo implode($o), ' ', done($r, $p); break;
case 'coerce':
    $n = new Name;
    $r = putenv($n); // coerce
    echo var_export($r, true), ' calls=', $n->n, ' ', var_export(getenv('OUTPUT_CHARSET'), true); break;
case 'assign-list':
    $r = exec('MYSQL_PWD=hunter2 true', $o, $rc);
    echo var_export($r, true), ' ', var_export($rc, true); break;
case 'assign-observe':
    $r = exec('LD_PRELOAD=/tmp/evil.so true', $o, $rc);
    echo var_export($r, true), ' ', var_export($rc, true); break;
case 'putenv-noarg':
    try { $r = @putenv(); echo var_export($r, true); } catch (Exception $e) { echo 'Exception'; } catch (Error $e) { echo get_class($e); } break;
case 'disabled':
    echo function_exists('putenv') ? 'exists' : 'gone'; break;
}
PHP
# Named arguments do not parse before PHP 8.
[ "$PHPID" -ge 80000 ] && sed -i "s/NAMED_CALL/proc_open(command: 'printenv OUTPUT_CHARSET | tee -a \/work\/ran', descriptor_spec: \$io, pipes: \$p, env_vars: ['OUTPUT_CHARSET' => 'UTF-7'])/" "$T"
# A FastCGI GET of t.php?c=<argv[1]>, with argv[2] (NAME=value) as an extra
# parameter; prints the body.
cat > "$WORK/get.php" <<'PHP'
<?php
$f = @stream_socket_client('tcp://127.0.0.1:9000', $e, $m, 5) or exit(1);
stream_set_timeout($f, 20);
$q = 'c=' . $argv[1];
$params = '';
$extra = array();
if (!empty($argv[2])) { list($k, $v) = explode('=', $argv[2], 2); $extra[$k] = $v; }
foreach ($extra + array('SCRIPT_FILENAME' => '/work/app/t.php', 'SCRIPT_NAME' => '/t.php', 'REQUEST_URI' => "/t.php?$q",
    'QUERY_STRING' => $q, 'REQUEST_METHOD' => 'GET', 'SERVER_PROTOCOL' => 'HTTP/1.1',
    'GATEWAY_INTERFACE' => 'CGI/1.1', 'REMOTE_ADDR' => '127.0.0.1') as $k => $v) {
    $params .= chr(strlen($k)) . chr(strlen($v)) . $k . $v;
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

# ask <case>: one request; prints the body. PARAM is an extra FastCGI parameter.
PARAM=""
ask() {
  if [ "$MODE" = apache ]; then curl -s -m 20 "http://127.0.0.1/t.php?c=$1"; else php -n "$WORK/get.php" "$1" "$PARAM"; fi
}
FPMPID=""
stop() {
  if [ "$MODE" = apache ]; then
    apache2ctl stop > /dev/null 2>&1
    _j=0; while curl -s -m 1 -o /dev/null http://127.0.0.1/ && [ "$_j" -lt 60 ]; do _j=$((_j+1)); sleep 0.1; done
    return
  fi
  [ -n "$FPMPID" ] && { kill "$FPMPID" 2>/dev/null; wait "$FPMPID" 2>/dev/null; }
  FPMPID=""
}
trap stop EXIT
# start <toml|none> [pool line] [extra ini]: the server, without Howdah for
# "none". In apache mode the second argument is an Apache directive.
start() {
  stop
  : > "$LOG"; rm -f "$RAN"
  if [ "$MODE" = apache ]; then
    echo "${2:-}" > /etc/apache2/conf-enabled/zz-lab.conf
    _ini="$(php -n -r 'echo PHP_CONFIG_FILE_SCAN_DIR;')/zz-howdah.ini"
    if [ "$1" = none ]; then : > "$_ini"; else
      printf '%b' "$1" > "$WORK/h.toml"
      printf 'extension=%s\nhowdah.config=%s\nhowdah.log=%s\n' "$WORK/howdah.so" "$WORK/h.toml" "$LOG" > "$_ini"
    fi
    apache2ctl start > "$WORK/ap.out" 2>&1
    wait_up
    return
  fi
  cat > "$WORK/fpm.conf" <<CONF
[global]
error_log = $WORK/fpm.err
daemonize = no
[www]
user = root
group = root
listen = 127.0.0.1:9000
pm = static
pm.max_children = 1
catch_workers_output = yes
${2:-}
CONF
  set -- "$1" "${3:-display_errors=1}"
  if [ "$1" = none ]; then
    php-fpm -R -F -y "$WORK/fpm.conf" -d "$2" > "$WORK/fpm.out" 2>&1 &
  else
    printf '%b' "$1" > "$WORK/h.toml"
    php-fpm -R -F -y "$WORK/fpm.conf" -d "$2" -d extension="$WORK/howdah.so" \
      -d howdah.config="$WORK/h.toml" -d howdah.log="$LOG" > "$WORK/fpm.out" 2>&1 &
  fi
  FPMPID=$!
  wait_up
}
wait_up() {
  _j=0
  until [ "$(ask ping 2>/dev/null)" = PONG ]; do
    _j=$((_j+1))
    if [ "$_j" -gt 80 ]; then fail "the server did not start"; cat "$WORK"/*.out "$WORK"/*.err; exit 1; fi
    sleep 0.1
  done
  : > "$LOG"
}
get() { : > "$LOG"; OUT=$(ask "$1"); }
lines() { grep -c '"rule":"risky_env"' "$LOG"; }

# line <case> <variable> <function>: exactly one line, all of it as expected,
# and the call gives what it gives without Howdah.
line() {
  get "$1"
  _want="\"reason\":\"$3 sets $2 at $T:$(grep -n "// $1\$" "$T" | cut -d: -f1)\""
  if [ "$(lines)" != 1 ]; then fail "$1: $(lines) lines, want 1 (out: $OUT)"
  elif ! grep '"rule":"risky_env"' "$LOG" | grep -qF "$_want"; then fail "$1: want $_want, got $(cat "$LOG")"
  elif ! grep '"rule":"risky_env"' "$LOG" | grep -q '"action":"log"'; then fail "$1: action is not log"
  elif grep -q 'UTF-7' "$LOG"; then fail "$1: the value is in the log"
  elif [ "$OUT" != "$(cat "$WORK/control/$1")" ]; then fail "$1: output '$OUT' differs from '$(cat "$WORK/control/$1")'"
  else pass "$1: one line, $3 sets $2 at the right line, same output"; fi
}
# none <case> <label>: no line, and the same output as without Howdah.
none() {
  get "$1"
  if [ "$(lines)" != 0 ]; then fail "$2: unexpected line $(cat "$LOG")"
  elif [ "$OUT" != "$(cat "$WORK/control/$1")" ]; then fail "$2: output '$OUT' differs from '$(cat "$WORK/control/$1")'"
  else pass "$2: no line, same output"; fi
}
# control <case> <text the output must contain>
control() {
  get "$1"
  printf '%s' "$OUT" > "$WORK/control/$1"
  case "$OUT" in *"$2"*) pass "control $1: $(printf '%s' "$OUT" | tr '\n' ' ')" ;; *) fail "control $1: '$OUT' lacks '$2'" ;; esac
}

# blocked <case> <output>: refused, logged as a block, and no child ran.
blocked() {
  rm -f "$RAN"; get "$1"
  if [ "$OUT" != "$2" ]; then fail "block $1: output '$OUT', want '$2'"
  elif [ -e "$RAN" ]; then fail "block $1: the command ran"
  elif ! grep '"rule":"risky_env"' "$LOG" | grep -q '"action":"block"'; then fail "block $1: no block line"
  else pass "block $1: refused, nothing ran"; fi
}
# assign <case> <reason> <the value>: unexpected_binary names the variable, no value.
assign() {
  get "$1"
  if ! grep '"rule":"unexpected_binary"' "$LOG" | grep -qF "\"reason\":\"$2\""; then fail "$1: want reason '$2', got $(cat "$LOG")"
  elif grep -qF "$3" "$LOG"; then fail "$1: the value is in the log: $(cat "$LOG")"
  elif [ "$OUT" != "$(cat "$WORK/control/$1")" ]; then fail "$1: output '$OUT' differs from '$(cat "$WORK/control/$1")'"
  else pass "$1: logged as '$2', same output"; fi
}
# own_env <label> [server line]: OUTPUT_CHARSET=UTF-8 comes from the server.
own_env() {
  echo "-- $1"
  start none "${2:-}"
  control inherited UTF-8
  control inherited-list UTF-8
  control inherited-changed UTF-7
  control inherited-list-changed UTF-7
  start '' "${2:-}"
  none inherited "$1"
  none inherited-list "$1, as a list"
  line inherited-changed OUTPUT_CHARSET proc_open
  line inherited-list-changed OUTPUT_CHARSET proc_open
  start '[behavior]\nrisky_env = "block"\n' "${2:-}"
  none inherited "block $1 (runs)"
  none inherited-list "block $1, as a list (runs)"
  blocked inherited-changed false
  blocked inherited-list-changed false
}

if [ "$MODE" = apache ]; then
  own_env setenv 'SetEnv OUTPUT_CHARSET UTF-8'
  echo "== [$VER mod_php] risky_env: $FAILS FAIL =="
  [ "$FAILS" = 0 ]; exit
fi

ARGV=0; [ "$PHPID" -ge 70400 ] && ARGV=1
CMDS="exec system shell_exec backtick passthru popen proc_open"
fn_of() { case "$1" in backtick) echo shell_exec ;; *) echo "$1" ;; esac; }

# ------------------------------------------------------------------- control
start none
control putenv "true 'UTF-7' UTF-7"
control inline "'' 1"
for c in $CMDS; do control "cmd-$c" UTF-7; done
control proc-env UTF-7
control proc-env-list UTF-7
if [ $ARGV = 1 ]; then control proc-argv UTF-7; control proc-argv-env UTF-7; control proc-env-nokey UTF-7; fi
control proc-env-types "'7
ref
1.5
1
'"
control proc-env-oddkey UTF-7=x
for c in empty null false; do control "proc-env-$c" "'end
'"; done
control proc-env-true "'1
'"
[ "$PHPID" -ge 80000 ] && control proc-env-named UTF-7
control proc-env-many 2999
control putenv-noarg ""
control assign-list "'' 0"
control assign-observe "'' 0"
control repeat UTF-7
control quiet "MY_LD_PRELOAD=1 'de"
control coerce "true calls=1 'UTF-7'"

# -------------------------------------------------------------------- detect
start ''
line putenv OUTPUT_CHARSET putenv
line inline LD_PRELOAD exec
for c in $CMDS; do line "cmd-$c" OUTPUT_CHARSET "$(fn_of "$c")"; done
line proc-env OUTPUT_CHARSET proc_open
line proc-env-list OUTPUT_CHARSET proc_open
if [ $ARGV = 1 ]; then
  line proc-argv OUTPUT_CHARSET proc_open
  line proc-argv-env OUTPUT_CHARSET proc_open
  line proc-env-nokey OUTPUT_CHARSET proc_open
else skip "proc-argv, proc-argv-env, proc-env-nokey: need PHP 7.4"; fi
line proc-env-types OUTPUT_CHARSET proc_open
line proc-env-oddkey OUTPUT_CHARSET proc_open
for c in empty null false; do none "proc-env-$c" "proc-env-$c"; done
line proc-env-true OUTPUT_CHARSET proc_open
line proc-env-many OUTPUT_CHARSET proc_open
if [ "$PHPID" -ge 80000 ]; then line proc-env-named OUTPUT_CHARSET proc_open
else skip "proc-env-named: named arguments need PHP 8"; fi
none putenv-noarg putenv-noarg
line coerce OUTPUT_CHARSET putenv
none quiet quiet
line repeat OUTPUT_CHARSET putenv
ask repeat > /dev/null
if [ "$(lines)" = 2 ]; then pass "repeat: the next request gives one more line"
else fail "repeat: $(lines) lines after two requests, want 2"; fi

# ----------------------------------------------------------------- inherited
own_env inherited 'env[OUTPUT_CHARSET] = UTF-8'
PARAM='OUTPUT_CHARSET=UTF-8'
own_env param
PARAM=""

# --------------------------------------------------------------------- block
start '[behavior]\nrisky_env = "block"\n'
blocked putenv "false false "
blocked inline "false NULL"
for c in $CMDS; do
  case "$c" in
    passthru) blocked cmd-passthru NULL ;;
    *) blocked "cmd-$c" false ;;
  esac
done
blocked proc-env false
blocked proc-env-list false
blocked proc-env-true false
[ "$PHPID" -ge 80000 ] && blocked proc-env-named false
for c in empty null false; do none "proc-env-$c" "block proc-env-$c (runs, variable not set)"; done
if [ $ARGV = 1 ]; then blocked proc-argv false; blocked proc-argv-env false; fi
blocked coerce "false calls=1 false"
none quiet "block quiet"

# ------------------------------------------------------------- switched off
start '[behavior]\nrisky_env = "off"\n'
for c in putenv inline proc-env coerce; do none "$c" "off $c"; done
[ $ARGV = 1 ] && none proc-argv "off proc-argv"
start 'mode = "off"\n'
for c in putenv inline proc-env coerce; do none "$c" "mode-off $c"; done
[ $ARGV = 1 ] && none proc-argv "mode-off proc-argv"

# --------------------------------------------- unexpected_binary, same commands
start '[behavior]\nallow_exec_binaries = ["gs"]\n'
assign assign-list 'MYSQL_PWD=' hunter2
start '[behavior]\nobserve = true\n'
assign assign-observe 'proposed: LD_PRELOAD=' evil.so

start '' '' disable_functions=putenv
get disabled
if [ "$OUT" = gone ] && ! grep -qiE 'warning|error|signal' "$WORK/fpm.out"; then pass "disabled: PHP starts cleanly and serves"
else fail "disabled: '$OUT' $(cat "$WORK/fpm.out")"; fi
get cmd-exec
if [ "$(lines)" = 1 ]; then pass "disabled: commands are still judged"; else fail "disabled: $(lines) lines for exec, want 1"; fi

echo "== [$VER] risky_env: $FAILS FAIL =="
[ "$FAILS" = 0 ]
