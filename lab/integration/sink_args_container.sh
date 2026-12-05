#!/bin/sh
# In-container half of the sink-argument test (see sink_args.sh): guarded sinks
# called with an argument that is not a plain string, and proc_open's array form.
# Runs inside a howdah-dev-php<ver> image with the CLI.
#
# Fixtures are harmless shapes only: `true`, `/bin/echo MARKER`, a class whose
# __toString returns a fixed string and counts its calls.
#
# Arg 1: cargo feature for this image's PHP generation (php5|php7|php8).
set -eu

FEATURE="${1:-php8}"
WORK=/tmp/howdah-sa
LOG="$WORK/events.log"
rm -rf "$WORK"; mkdir -p "$WORK/app" "$WORK/uploads" "$WORK/leak" "$WORK/my dir"
SA_DIR="$WORK/app"; export SA_DIR

PHPID=$(php -r 'echo PHP_VERSION_ID;')
echo "== php $(php -r 'echo PHP_VERSION;') / building howdah-ext ($FEATURE) =="
export CARGO_TARGET_DIR=/tmp/t
cd /src
cargo build -p howdah-ext --features "$FEATURE" --release 2>&1 | tail -3
cp /tmp/t/release/libhowdah_ext.so "$WORK/howdah.so"

printf '<?php echo "INC_RAN\\n";' > "$SA_DIR/inc.php"
printf 'line one\nline two\n' > "$SA_DIR/data.txt"
cp /bin/true "$WORK/my dir/true"

# ---- fixture: one case per run, chosen by $CASE -----------------------------
cat > "$SA_DIR/cases.php" <<'PHP'
<?php
class S {
    public static $n = 0;
    public $v;
    function __construct($v) { $this->v = $v; }
    function __toString() { self::$n++; return $this->v; }
}
function ret($r) { echo "\nRET[" . var_export($r, true) . "] N=" . S::$n . "\n"; }
// proc_open, echoing the child's stdout; the raw return value when it fails.
function po($cmd) {
    $p = proc_open($cmd, array(1 => array('pipe', 'w')), $pipes);
    if (!is_resource($p)) { return $p; }
    echo stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    proc_close($p);
    return true;
}
$D = getenv('SA_DIR');
switch (getenv('CASE')) {
    case 'system_obj': ret(system(new S('echo NS_RAN'))); break;
    case 'true_obj':   ret(system(new S('true'))); break;
    case 'family_obj':
        $o = array(); exec(new S('echo NS_EXEC'), $o); echo implode("\n", (array) $o), "\n";
        echo shell_exec(new S('echo NS_SHELL'));
        passthru(new S('echo NS_PASSTHRU'));
        $h = popen(new S('echo NS_POPEN'), 'r'); if ($h) { echo fgets($h); pclose($h); }
        po(new S('echo NS_PROC'));
        ret(null); break;
    case 'scalars':    system(7); exec(1.5); passthru(true); ret(null); break;
    case 'unser_obj':  ret(unserialize(new S('O:8:"stdClass":0:{}')) !== false); break;
    case 'null_array':
        try { @system(null); } catch (Exception $e) {} catch (Error $e) {}
        try { @system(array('true')); } catch (Exception $e) {} catch (Error $e) {}
        ret(null); break;
    // ---- proc_open array form (PHP 7.4+) ----
    case 'argv':       ret(po(json_decode(getenv('ARGV'), true))); break;
    case 'argv_obj':
        $a = array(new S('/bin/echo'), new S('ARGV_OBJ'), 5, 1.5, true);
        $r = po($a);
        echo (is_object($a[0]) && is_object($a[1]) && $a[2] === 5 && $a[3] === 1.5 && $a[4] === true) ? "KEPT\n" : "MUTATED\n";
        ret($r); break;
    case 'argv_sh_obj': ret(po(array(new S('/bin/sh'), '-c', 'echo ARGV_SH'))); break;
    case 'argv_edge':
        try { @po(array()); } catch (Exception $e) {} catch (Error $e) {}
        @po(array('/bin/echo', array('nested')));
        $big = array('/bin/echo'); for ($i = 0; $i < 200; $i++) { $big[] = 'a'; } $big[] = 'ARGV_BIG_TAIL'; po($big);
        po(array('/bin/echo', str_repeat('z', 20000) . 'ARGV_LONG_TAIL'));
        try { @po(array('/bin/echo', "nul\0byte")); } catch (Exception $e) {} catch (Error $e) {}
        @po(array(str_repeat('/', 9000)));
        // The second element fills the 8192-byte packing buffer exactly
        // (1 flag + 9 + NUL + 8180 + NUL); the ones after it must not be
        // copied past its end.
        po(array('/bin/echo', str_repeat('y', 8180), str_repeat('w', 6000), 'ARGV_FIT_TAIL'));
        $x = 'ARGV_REF'; $b = array('/bin/echo', &$x); po($b); echo "REF[$x]\n";
        ret(null); break;
    // ---- include / eval ----
    case 'eval_cv':    $o = new S('echo "EV_RAN\n";'); eval($o); ret(null); break;
    case 'eval_tmp':   eval(new S('echo "EV_RAN\n";')); ret(null); break;
    case 'inc_cv':     $o = new S($D . '/inc.php'); include $o; ret(null); break;
    case 'inc_tmp':    include new S($D . '/inc.php'); ret(null); break;
    case 'inc_ref':    $p = $D . '/inc.php'; $r = &$p; include $r; ret(null); break;
    case 'inc_global':
        function g() { global $gp; include $gp; }
        $gp = $D . '/inc.php'; g(); ret(null); break;
    case 'inc_stale':  $o = new S($D . '/missing.php'); @include $o; include $D . '/inc.php'; ret(null); break;
    // ---- file guards, legacy sinks, ssrf ----
    case 'unlink_obj': ret(@unlink(new S(getenv('T')))); break;
    case 'fpc_obj':    ret(@file_put_contents(new S(getenv('T')), 'x')); break;
    case 'fopen_obj':  $f = @fopen(new S(getenv('T')), new S('w')); ret($f !== false); break;
    case 'cf_obj':     $f = @create_function('', new S('echo "CF_RAN\n";')); if ($f) { $f(); } ret($f !== false); break;
    case 'mail_obj':   ret(@mail('a@b.c', 's', 'body', 'From: a@b.c', new S('-OQueueDirectory=/tmp/sa-q'))); break;
    case 'preg_obj':   ret(@preg_replace(new S('/(a)/e'), 'strtoupper("$1")', 'a')); break;
    case 'ssrf_obj':
        ret(@file_get_contents(new S('http://127.0.0.1:9/')));
        ret(@fsockopen(new S('127.0.0.1'), 9, $en, $es, 0.2));
        break;
}
echo "CONT\n";
PHP

# ---- fixture: strict_types caller (PHP 7.0+) --------------------------------
cat > "$SA_DIR/strict.php" <<'PHP'
<?php
declare(strict_types=1);
class S {
    public static $n = 0;
    public $v;
    function __construct($v) { $this->v = $v; }
    function __toString() { self::$n++; return $this->v; }
}
try { system(new S('echo STRICT_RAN')); } catch (TypeError $e) { echo "TYPEERROR\n"; }
try { exec(7); } catch (TypeError $e) { echo "TYPEERROR\n"; }
echo "N=" . S::$n . "\nCONT\n";
PHP

# ---- fixture: parity. Everything a sink can be handed, nothing blocked; the
# output (values, warnings, __toString counts) must not depend on Howdah. -----
cat > "$SA_DIR/parity.php" <<'PHP'
<?php
class S {
    public static $n = 0;
    public $v;
    function __construct($v) { $this->v = $v; }
    function __toString() { self::$n++; return $this->v; }
}
class T {
    function __toString() { S::$n++; throw new Exception('boom'); }
}
function n($label) { echo $label, ": __toString calls=", S::$n, "\n"; S::$n = 0; }
function t($f) {
    try { $f(); }
    catch (Exception $e) { echo get_class($e), ': ', $e->getMessage(), "\n"; }
    catch (Error $e) { echo get_class($e), ': ', $e->getMessage(), "\n"; }
}
function po($cmd) {
    $p = proc_open($cmd, array(1 => array('pipe', 'w')), $pipes);
    if (!is_resource($p)) { echo 'proc_open=', var_export($p, true), "\n"; return; }
    echo stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    echo 'exit=', proc_close($p), "\n";
}
$D = getenv('SA_DIR');

// command sinks: a Stringable, then scalars
var_dump(system(new S('echo P_SYSTEM'))); n('system');
exec(new S('echo P_EXEC'), $o); echo implode(',', $o), "\n"; n('exec');
echo shell_exec(new S('echo P_SHELL')); n('shell_exec');
passthru(new S('echo P_PASSTHRU')); n('passthru');
$h = popen(new S('echo P_POPEN'), 'r'); echo fgets($h); pclose($h); n('popen');
po(new S('echo P_PROC')); n('proc_open string');
exec(7, $o2, $rc); echo "rc=$rc\n";
exec(1.5, $o3, $rc); echo "rc=$rc\n";
exec(true, $o4, $rc); echo "rc=$rc\n";
t(function () { var_dump(system(null)); });
t(function () { var_dump(system(array('true'))); });
t(function () { var_dump(system(new stdClass)); });
t(function () { var_dump(system()); });
n('scalars and rejects');

if (PHP_VERSION_ID >= 70400) {
    t(function () { system(new T); }); n('system throwing');
    po(array('true')); n('argv true');
    po(array('/bin/echo', 'P_ARGV')); n('argv echo');
    $a = array(new S('/bin/echo'), new S('P_ARGV_OBJ'), 5, 1.5, true, null);
    po($a); n('argv stringable');
    echo 'caller array kept: ', (is_object($a[0]) && is_object($a[1]) && $a[2] === 5 && $a[5] === null) ? 'yes' : 'NO', "\n";
    $x = 'P_REF'; $b = array('/bin/echo', &$x); po($b); echo "ref kept: $x\n";
    $y = new S('P_REFOBJ'); $c = array('/bin/echo', &$y); po($c);
    echo 'ref object kept: ', is_object($y) ? 'yes' : 'NO', "\n"; n('argv reference to object');
    t(function () { po(array()); });
    po(array('/bin/echo', array('nested')));
    $big = array('/bin/echo'); for ($i = 0; $i < 200; $i++) { $big[] = 'a' . $i; } $big[] = new S('P_TAIL');
    po($big); n('argv 200 elements');
    po(array('/bin/echo', str_repeat('z', 20000)));
    t(function () { po(array('/bin/echo', "nul\0byte")); });
    t(function () { po(array('/bin/echo', new T, new S('after'))); }); n('argv throwing');
    t(function () { po(array('/bin/echo', new stdClass)); });
}

// unserialize
var_dump(unserialize(new S('a:1:{i:0;s:1:"x";}'))); n('unserialize');
var_dump(unserialize(5));

// eval / include: object in a variable, object temporary, reference to a string
$code = new S('echo "P_EVAL\n";'); eval($code); n('eval cv');
eval(new S('echo "P_EVAL_TMP\n";')); n('eval tmp');
$inc = new S($D . '/inc.php'); include $inc; n('include cv');
include new S($D . '/inc.php'); n('include tmp');
require new S($D . '/inc.php'); n('require tmp');
$ps = $D . '/inc.php'; $ref = &$ps; include $ref;
function g() { global $gp; include $gp; }
$gp = $D . '/inc.php'; g();
$miss = new S($D . '/missing.php'); var_dump(@include $miss); n('include missing');
include $D . '/inc.php';

// files
echo count(file(new S($D . '/data.txt'))), "\n"; n('file');
readfile(new S($D . '/data.txt')); n('readfile');
echo file_get_contents(new S($D . '/data.txt')); n('file_get_contents');
$f = fopen(new S($D . '/data.txt'), new S('r')); echo fgets($f); fclose($f); n('fopen');
var_dump(file_put_contents(new S($D . '/out1.txt'), 'x')); n('file_put_contents');
var_dump(copy(new S($D . '/out1.txt'), new S($D . '/out2.txt'))); n('copy');
var_dump(rename(new S($D . '/out2.txt'), new S($D . '/out3.txt'))); n('rename');
var_dump(unlink(new S($D . '/out3.txt'))); n('unlink');
mkdir($D . '/d1'); var_dump(rmdir(new S($D . '/d1'))); n('rmdir');
unlink($D . '/out1.txt');

// sockets / URLs (nothing listens on the discard port)
var_dump(@fsockopen(new S('127.0.0.1'), 9, $en, $es, 0.2)); n('fsockopen');
var_dump(@file_get_contents(new S('http://127.0.0.1:9/'))); n('file_get_contents url');

// Phar constructor (its archive path is read by the signature guard)
if (class_exists('Phar')) {
    t(function () use ($D) { new Phar(new S($D . '/missing-archive.phar')); echo "phar constructed\n"; });
    n('Phar::__construct');
}

// legacy sinks
echo preg_replace(new S('/(a)/'), 'b', 'a'), "\n"; n('preg_replace');
var_dump(@mail(new S('a@b.c'), new S('subject'), new S('body'), new S('From: a@b.c'), new S('-fa@b.c'))); n('mail');
if (PHP_VERSION_ID < 80000) {
    $fn = @create_function(new S(''), new S('echo "P_CF\n";')); $fn(); n('create_function');
}
if (function_exists('simplexml_load_string')) {
    $xml = simplexml_load_string(new S('<r><a>P_XML</a></r>'), 'SimpleXMLElement', LIBXML_NOENT);
    echo $xml->a, "\n"; n('simplexml_load_string');
}
echo "PARITY_DONE\n";
PHP

fail() {
  echo "FAIL: $1"
  echo "--- stdout ---"; cat "$WORK/out.txt" 2>/dev/null
  echo "--- stderr ---"; cat "$WORK/err.txt" 2>/dev/null
  echo "--- event log ---"; cat "$LOG" 2>/dev/null
  exit 1
}
ok() { echo "  ok   - $1"; }

# run <toml-content> <case> [extra php args...]; stdout -> out.txt, stderr -> err.txt
run() {
  printf '%b' "$1" > "$WORK/sa.toml"
  CASE="$2"; export CASE; shift 2
  : > "$LOG"
  php -d extension="$WORK/howdah.so" -d howdah.config="$WORK/sa.toml" -d howdah.log="$LOG" \
      -d display_errors=1 -d error_reporting=-1 -d sendmail_path=/bin/true "$@" \
      "$SA_DIR/cases.php" > "$WORK/out.txt" 2>"$WORK/err.txt" || true
  grep -q '^CONT$' "$WORK/out.txt" || fail "$CASE: the script did not run to its end"
}
out_has() { grep -q "$1" "$WORK/out.txt"; }
events() { grep -c "\"rule\":\"$1\"" "$LOG" || true; }
blocks() { grep "\"rule\":\"$1\"" "$LOG" | grep -c '"action":"block"' || true; }
no_events() { [ ! -s "$LOG" ]; }
no_leak() { if grep -qE "$1" "$LOG"; then fail "$2: the log leaked the sink argument"; fi; }

CMD_BLOCK='[sinks.command_exec]\nmode="block"\n'

# ============================================ 1. Stringable / scalar arguments
run "$CMD_BLOCK" system_obj
if out_has 'NS_RAN'; then fail "1a: system(Stringable) ran despite block"; fi
out_has 'RET\[false\] N=1$' || fail "1a: expected false and exactly one __toString call"
[ "$(blocks command_exec)" = 1 ] || fail "1a: expected one command_exec block event"
no_leak 'NS_RAN|echo' 1a
ok "1a system(Stringable), block: refused (false), __toString ran once, argument not logged"

run "$CMD_BLOCK" family_obj
if grep -q 'NS_' "$WORK/out.txt"; then fail "1b: a Stringable command ran despite block"; fi
[ "$(blocks command_exec)" = 5 ] || fail "1b: expected 5 block events (exec, shell_exec, passthru, popen, proc_open), got $(blocks command_exec)"
out_has 'N=5$' || fail "1b: expected one __toString call per sink"
ok "1b exec / shell_exec / passthru / popen / proc_open(Stringable), block: all five refused"

run "$CMD_BLOCK" scalars
[ "$(blocks command_exec)" = 3 ] || fail "1c: expected 3 block events for int / float / bool commands, got $(blocks command_exec)"
if grep -q 'not found' "$WORK/err.txt"; then fail "1c: a scalar command reached the shell despite block"; fi
ok "1c system(7) / exec(1.5) / passthru(true), block: refused as the strings PHP would run"

run '[sinks.command_exec]\nmode="block"\nallow=["true"]\n' true_obj
out_has 'N=1$' || fail "1d: expected one __toString call"
no_events || fail "1d: an allow-listed Stringable command produced an event"
run '[sinks.command_exec]\nmode="block"\nallow=["true"]\n' system_obj
if out_has 'NS_RAN'; then fail "1d: a non-allow-listed Stringable command ran"; fi
ok "1d allow=[\"true\"]: system(Stringable 'true') runs silently, another Stringable command is refused"

run '' system_obj
out_has 'NS_RAN' || fail "1e: detect must not stop the command"
[ "$(events command_exec)" = 1 ] || fail "1e: expected one command_exec event in detect"
grep '"rule":"command_exec"' "$LOG" | grep -q '"action":"log"' || fail "1e: expected action log"
no_leak 'NS_RAN' 1e
ok "1e system(Stringable), default detect: logged, command ran"

run '[sinks.unserialize]\nmode="block"\n' unser_obj
out_has 'RET\[false\] N=1$' || fail "1f: unserialize(Stringable) was not refused"
[ "$(blocks unserialize)" = 1 ] || fail "1f: expected one unserialize block event"
ok "1f unserialize(Stringable), block: refused, class scan saw the payload"

run "$CMD_BLOCK" null_array
no_events || fail "1g: NULL / array to system() produced an event"
ok "1g system(NULL) / system(array): left to PHP (nothing runs), no event"

if [ "$PHPID" -ge 70000 ]; then
  printf '%b' "$CMD_BLOCK" > "$WORK/sa.toml"; : > "$LOG"
  php -d extension="$WORK/howdah.so" -d howdah.config="$WORK/sa.toml" -d howdah.log="$LOG" \
      "$SA_DIR/strict.php" > "$WORK/out.txt" 2>"$WORK/err.txt" || true
  grep -q '^CONT$' "$WORK/out.txt" || fail "1h: strict script did not finish"
  [ "$(grep -c TYPEERROR "$WORK/out.txt")" = 2 ] || fail "1h: PHP's own TypeError did not surface twice"
  grep -q '^N=0$' "$WORK/out.txt" || fail "1h: __toString ran under strict_types (PHP would not call it)"
  if out_has 'STRICT_RAN'; then fail "1h: the command ran"; fi
  no_events || fail "1h: an event for a call PHP itself rejected"
  ok "1h strict_types caller: PHP's TypeError as without Howdah, __toString not called, no event"
else
  echo "  skip - 1h strict_types: PHP 7.0+"
fi

# ================================================ 2. proc_open array command
if [ "$PHPID" -ge 70400 ]; then
  ARGV='["/bin/echo","ARGV_RAN"]'; export ARGV
  run "$CMD_BLOCK" argv
  if out_has 'ARGV_RAN'; then fail "2a: array command ran despite block"; fi
  out_has 'RET\[false\]' || fail "2a: proc_open did not return false"
  [ "$(blocks command_exec)" = 1 ] || fail "2a: expected one command_exec block event"
  grep '"rule":"command_exec"' "$LOG" | grep -q 'via proc_open' || fail "2a: event does not name proc_open"
  no_leak 'ARGV_RAN|echo' 2a
  ok "2a proc_open(['/bin/echo','ARGV_RAN']), block: refused (false), array not logged"

  run '' argv
  out_has 'ARGV_RAN' || fail "2b: detect must not stop the array command"
  [ "$(events command_exec)" = 1 ] || fail "2b: expected one command_exec event"
  no_leak 'ARGV_RAN' 2b
  ok "2b default detect: logged, command ran"

  ALLOW_TRUE='[sinks.command_exec]\nmode="block"\nallow=["true"]\n'
  ARGV='["true"]'; export ARGV
  run "$ALLOW_TRUE" argv
  out_has 'RET\[true\]' || fail "2c: allow-listed ['true'] did not run"
  no_events || fail "2c: allow-listed array command produced an event"
  ARGV='["/bin/echo","true"]'; export ARGV
  run "$ALLOW_TRUE" argv
  if out_has '^true$'; then fail "2c: ['/bin/echo','true'] ran: the allowlist judged a later element"; fi
  [ "$(blocks command_exec)" = 1 ] || fail "2c: expected a block for ['/bin/echo','true']"
  ARGV='["true","--version"]'; export ARGV
  run "$ALLOW_TRUE" argv
  [ "$(blocks command_exec)" = 1 ] || fail "2c: an exact pattern allowed a command with an extra argument"
  ok "2c allow=[\"true\"]: ['true'] runs silently; ['/bin/echo','true'] and ['true','--version'] are refused (argv[0] first, whole line for an exact pattern)"

  ALLOW_ECHO='[sinks.command_exec]\nmode="block"\nallow=["/bin/echo *"]\n'
  ARGV='["/bin/echo","ARGV_OK"]'; export ARGV
  run "$ALLOW_ECHO" argv
  out_has 'ARGV_OK' || fail "2d: \"/bin/echo *\" did not allow ['/bin/echo','ARGV_OK']"
  no_events || fail "2d: allow-listed array command produced an event"
  run "$ALLOW_ECHO" argv_obj
  out_has '^ARGV_OBJ 5 1.5 1$' || fail "2d: Stringable/scalar elements did not reach the child as PHP converts them"
  out_has '^KEPT$' || fail "2d: the caller's array was modified"
  out_has 'RET\[true\] N=2$' || fail "2d: expected exactly one __toString call per Stringable element"
  no_events || fail "2d: allow-listed Stringable array command produced an event"
  run "$ALLOW_ECHO" argv_sh_obj
  if out_has 'ARGV_SH'; then fail "2d: a Stringable argv[0] slipped past the allowlist"; fi
  out_has 'RET\[false\] N=1$' || fail "2d: expected a refusal and one __toString call"
  ok "2d allow=[\"/bin/echo *\"]: string and Stringable arrays run (one __toString each, caller's array untouched); Stringable argv[0] '/bin/sh' is refused"

  run "$ALLOW_ECHO" argv_edge
  out_has 'ARGV_BIG_TAIL' || fail "2e: 200-element command did not run"
  out_has 'ARGV_LONG_TAIL' || fail "2e: 20000-byte element command did not run"
  out_has 'ARGV_FIT_TAIL' || fail "2e: the exact-fit command did not run"
  out_has '^ARGV_REF$' || fail "2e: reference element command did not run"
  out_has '^REF\[ARGV_REF\]$' || fail "2e: the referenced variable was modified"
  ok "2e empty array, nested array, 200 elements, a 20000-byte element, a NUL byte, a 9000-byte argv[0], a reference: no crash, bounds hold"
  run "$CMD_BLOCK" argv_edge
  if grep -qE '^ARGV_REF$|_TAIL|^Array$|^nul' "$WORK/out.txt"; then fail "2e: an edge-case array command ran despite block"; fi
  [ "$(blocks command_exec)" = 7 ] || fail "2e: expected 7 block events (every shape but the empty array), got $(blocks command_exec)"
  ok "2e the same shapes under block with no allowlist: none runs"

  # Layer 4 expected-binaries facet: the program is argv[0], whole.
  L4='[sinks.command_exec]\nmode="off"\n[behavior]\nmode="block"\nallow_exec_binaries=["true"]\n'
  ARGV='["/bin/echo","L4_RAN"]'; export ARGV
  run "$L4" argv
  if out_has 'L4_RAN'; then fail "2f: unexpected binary ran despite behavior block"; fi
  [ "$(blocks unexpected_binary)" = 1 ] || fail "2f: expected one unexpected_binary block event"
  no_leak 'L4_RAN' 2f
  for A in '["true"]' '["/bin/true","x"]' "[\"$WORK/my dir/true\"]"; do
    ARGV="$A"; export ARGV
    run "$L4" argv
    out_has 'RET\[true\]' || fail "2f: allow-listed binary $A did not run"
    no_events || fail "2f: allow-listed binary $A produced an event"
  done
  ARGV='["true x"]'; export ARGV
  run "$L4" argv
  [ "$(blocks unexpected_binary)" = 1 ] || fail "2f: a program NAMED 'true x' passed as 'true'"
  ok "2f allow_exec_binaries=[\"true\"]: ['/bin/echo',..] refused (unexpected_binary); 'true', '/bin/true', '<dir with a space>/true' run; a program named 'true x' is refused"
else
  echo "  skip - 2 proc_open array command: PHP 7.4+"
  # The string form must be untouched there.
  run "$CMD_BLOCK" system_obj
  [ "$(blocks command_exec)" = 1 ] || fail "2: string-form guard broken on this PHP"
fi

run '[sinks.command_exec]\nmode="off"\n[behavior]\nmode="block"\nallow_exec_binaries=["true"]\n' system_obj
if out_has 'NS_RAN'; then fail "2g: Stringable command ran despite behavior block"; fi
[ "$(blocks unexpected_binary)" = 1 ] || fail "2g: expected one unexpected_binary block event"
ok "2g Layer 4 binary facet sees system(Stringable)"

# ===================================================== 3. include / eval
INC_BLOCK='[sinks.include]\nmode="block"\nallow_paths=["/var/www/app"]\n'
for HOOK in '' '[sinks]\nhook="opcode"\n' '[sinks]\nhook="compile"\n'; do
  case "$HOOK" in '') HN=auto ;; *opcode*) HN=opcode ;; *) HN=compile ;; esac
  for C in eval_cv eval_tmp; do
    run "$HOOK"'[sinks.eval]\nmode="block"\n' "$C"
    if out_has 'EV_RAN'; then fail "3a($HN,$C): eval(Stringable) ran despite block"; fi
    out_has 'N=1$' || fail "3a($HN,$C): expected one __toString call"
    [ "$(blocks eval)" = 1 ] || fail "3a($HN,$C): expected one eval block event, got $(blocks eval)"
  done
  for C in inc_cv inc_tmp inc_ref inc_global; do
    run "$HOOK$INC_BLOCK" "$C"
    if out_has 'INC_RAN'; then fail "3b($HN,$C): include ran despite block"; fi
    [ "$(blocks include)" = 1 ] || fail "3b($HN,$C): expected one include block event, got $(blocks include)"
    no_leak 'inc\.php' "3b($HN,$C)"
  done
  run "$HOOK"'[sinks.include]\nmode="block"\nallow_paths=["'"$SA_DIR"'"]\n' inc_cv
  out_has 'INC_RAN' || fail "3c($HN): an allow-listed include(Stringable) did not run"
  out_has 'N=1$' || fail "3c($HN): expected one __toString call"
  no_events || fail "3c($HN): allow-listed include produced an event"
  run "$HOOK"'[sinks.include]\nmode="detect"\nallow_paths=["/var/www/app"]\n' inc_stale
  out_has 'INC_RAN' || fail "3d($HN): the second include did not run"
  [ "$(events include)" = 2 ] || fail "3d($HN): expected one include event each for a failed include(Stringable) and the string include after it, got $(events include)"
  ok "3 hook=$HN: eval(Stringable) and include of a Stringable / a reference / a global are refused under block, each judged once; allow-listed runs"
done

# ===================================================== 4. file guards
T="$WORK/leak/wp-config.php"; export T
printf 'x' > "$T"
run '' unlink_obj
out_has 'RET\[false\] N=1$' || fail "4a: unlink(Stringable wp-config.php) was not refused"
[ -f "$T" ] || fail "4a: the file is gone"
[ "$(blocks file_delete)" = 1 ] || fail "4a: expected one file_delete block event"
ok "4a default delete guard: unlink(Stringable '…/wp-config.php') refused, file kept"

PW='[behavior]\nmode="block"\ndeny_php_writes=true\ndeny_exec_dirs=["'"$WORK/uploads"'"]\n'
T="$WORK/uploads/x.php"; export T
for C in fpc_obj fopen_obj; do
  rm -f "$T"
  run "$PW" "$C"
  out_has 'RET\[false\]' || fail "4b($C): write of a .php file into a denied directory was not refused"
  [ ! -e "$T" ] || fail "4b($C): the file was created"
  [ "$(blocks php_write)" = 1 ] || fail "4b($C): expected one php_write block event"
done
ok "4b deny_php_writes: file_put_contents(Stringable) and fopen(Stringable, Stringable 'w') refused"

# ===================================================== 5. legacy sinks, ssrf
if [ "$PHPID" -lt 80000 ]; then
  run '[sinks.create_function]\nmode="block"\n' cf_obj
  if out_has 'CF_RAN'; then fail "5a: create_function(Stringable body) ran despite block"; fi
  [ "$(blocks create_function)" = 1 ] || fail "5a: expected one create_function block event"
  ok "5a create_function('', Stringable), block: refused"
else
  echo "  skip - 5a create_function: gone in PHP 8"
fi
run '[sinks.mail]\nmode="block"\n' mail_obj
out_has 'RET\[false\] N=1$' || fail "5b: mail() with Stringable additional_parameters was not refused"
[ "$(blocks mail_injection)" = 1 ] || fail "5b: expected one mail_injection block event"
ok "5b mail(.., Stringable additional_parameters), block: refused"
if [ "$PHPID" -lt 70000 ]; then
  run '[sinks.preg_eval]\nmode="block"\n' preg_obj
  out_has 'RET\[NULL\] N=1$' || fail "5c: preg_replace(Stringable /e) was not refused"
  [ "$(blocks preg_eval)" = 1 ] || fail "5c: expected one preg_eval block event"
  ok "5c preg_replace(Stringable '/e' pattern), block: refused"
else
  echo "  skip - 5c preg /e: PHP 5.x only"
fi
run '[sinks.ssrf]\nmode="block"\n' ssrf_obj
[ "$(grep -c 'RET\[false\]' "$WORK/out.txt")" = 2 ] || fail "5d: expected both calls to return false"
[ "$(blocks ssrf)" = 2 ] || fail "5d: expected two ssrf block events (file_get_contents, fsockopen), got $(blocks ssrf)"
ok "5d ssrf block: file_get_contents(Stringable URL) and fsockopen(Stringable host) refused"

# ===================================================== 6. parity with no Howdah
# Everything above the guard armed in detect, nothing blocked: the script's
# output (return values, PHP's own warnings, the number of __toString calls
# after every sink) must be byte-identical to a run without the extension.
PARGS="-d display_errors=1 -d error_reporting=-1 -d log_errors=0 -d html_errors=0 -d sendmail_path=/bin/true"
# shellcheck disable=SC2086
php $PARGS "$SA_DIR/parity.php" > "$WORK/parity.base" 2>/dev/null || true
grep -q '^PARITY_DONE$' "$WORK/parity.base" || { cat "$WORK/parity.base"; echo "FAIL: 6: parity script did not finish without Howdah"; exit 1; }
grep -q '__toString calls=1$' "$WORK/parity.base" || { echo "FAIL: 6: parity fixture counted nothing"; exit 1; }
ARMED='mode="detect"\n[sinks.unserialize]\nmode="detect"\n[sinks.include]\nmode="detect"\nallow_paths=["/var/www/app"]\n[sinks.ssrf]\nmode="detect"\n[behavior]\nmode="detect"\nallow_exec_binaries=["ls"]\ndeny_exec_dirs=["/var/www/uploads"]\ndeny_php_writes=true\n'
for HOOK in 'hook="opcode"\n' 'hook="compile"\n'; do
  printf '%b' '[sinks]\n'"$HOOK$ARMED" > "$WORK/sa.toml"
  : > "$LOG"
  # shellcheck disable=SC2086
  php -d extension="$WORK/howdah.so" -d howdah.config="$WORK/sa.toml" -d howdah.log="$LOG" \
      $PARGS "$SA_DIR/parity.php" > "$WORK/parity.how" 2>"$WORK/err.txt" || true
  if ! cmp -s "$WORK/parity.base" "$WORK/parity.how"; then
    echo "FAIL: 6($HOOK): output differs from a run without Howdah"
    diff "$WORK/parity.base" "$WORK/parity.how" | head -40
    echo "--- stderr ---"; head -20 "$WORK/err.txt"
    exit 1
  fi
  [ "$(events command_exec)" -ge 9 ] || { cp "$WORK/parity.how" "$WORK/out.txt"; fail "6($HOOK): the guards were not armed (only $(events command_exec) command_exec events)"; }
  if grep -q '"action":"block"' "$LOG"; then fail "6($HOOK): a detect-only run blocked something"; fi
  if grep -qE 'P_[A-Z]+|boom' "$LOG"; then fail "6($HOOK): the log leaked a sink argument"; fi
done
ok "6 parity ($(grep -c '__toString calls=' "$WORK/parity.base") checkpoints, $(wc -l < "$WORK/parity.base") lines): output, warnings and __toString counts identical with and without Howdah, on both include/eval mechanisms"

echo "PASS"
