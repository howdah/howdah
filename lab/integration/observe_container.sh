#!/bin/sh
# In-container half of the Layer 3 observe-and-propose test ([sinks] observe).
# Runs inside a howdah-dev-php<ver> image, against the PHP built-in web server
# (one process, so "once per worker" can be asserted).
#
# The fixtures are harmless shapes only: /bin/echo with a marker argument, an
# eval that echoes, includes of files that echo, a serialized stdClass.
#
# Asserts:
#   A  observe off (the default): the detect line is what it always was, no
#      `proposed`, no `script` field; an empty include allowlist is inert
#   B  observe on, with every log-first sink set to block:
#      - nothing is blocked; every call still runs
#      - command_exec proposes the program token (never an argument), also
#        for proc_open's array form (PHP 7.4+); a token that is an
#        environment assignment is withheld
#      - include with an empty allow_paths proposes each directory once per
#        worker, never a file name
#      - unserialize proposes class names, never a property or value
#      - eval and input_reaches_sink propose the script-scoped exception
#      - every Layer 3 line carries the executing script
#      - the include wrapper firewall (enforced by default) still blocks, and
#        its line is not a proposal
#      - a script whose NAME holds `"action":"block"` cannot make a line a
#        log consumer would read as a block
#      - `php --ri howdah` says observe is on
#   C  the proposals from B pasted into the config, observe off, block on:
#      the same requests run and write nothing; a command that was never
#      proposed is refused
#   D  `howdah-check rules` summarises the log B wrote
#
# Arg 1: cargo feature for this image's PHP generation (php5|php7|php8).
set -eu

FEATURE="${1:-php8}"
WORK=/tmp/howdah-obs
LOG="$WORK/events.log"
PORT=8097
SRV=""
rm -rf "$WORK"; mkdir -p "$WORK/app/lib" "$WORK/app/tpl"
: > "$LOG"

PHPV=$(php -r 'echo PHP_MAJOR_VERSION;')
PHPID=$(php -r 'echo PHP_VERSION_ID;')
echo "== php $(php -r 'echo PHP_VERSION;') / building howdah-ext ($FEATURE) =="
export CARGO_TARGET_DIR=/tmp/t
cd /src
cargo build -p howdah-ext --features "$FEATURE" --release 2>&1 | tail -3
cp /tmp/t/release/libhowdah_ext.so "$WORK/howdah.so"

printf '<?php echo "LIB_A_RAN\\n";' > "$WORK/app/lib/helper_OBSFILE_A.php"
printf '<?php echo "LIB_B_RAN\\n";' > "$WORK/app/lib/helper_OBSFILE_B.php"
printf '<?php echo "TPL_RAN\\n";' > "$WORK/app/tpl/page_OBSFILE_C.php"
# rot13 of: <?php echo "FILTER_INCLUDE_RAN";  (only runs if the filter include does)
printf '<?cuc rpub "SVYGRE_VAPYHQR_ENA";' > "$WORK/app/tpl/rot13.txt"

cat > "$WORK/app/index.php" <<'PHP'
<?php
$t = isset($_GET['t']) ? $_GET['t'] : '';
class ObsCart { public $zzfield; }
switch ($t) {
    case 'cmd':     exec('/bin/echo OBS_ARG_SECRET_1 two', $o); echo implode("\n", $o); break;
    case 'cmd_env': system('OBSVAR=OBS_ARG_SECRET_2 /bin/echo ENV_RAN'); break;
    case 'argv':
        $p = proc_open(array('/bin/echo', 'OBS_ARG_SECRET_3'), array(1 => array('pipe', 'w')), $pipes);
        if (is_resource($p)) { echo stream_get_contents($pipes[1]); fclose($pipes[1]); proc_close($p); }
        break;
    case 'inc':
        include __DIR__ . '/lib/helper_OBSFILE_A.php';
        include __DIR__ . '/lib/helper_OBSFILE_B.php';
        include __DIR__ . '/tpl/page_OBSFILE_C.php';
        break;
    case 'eval':    eval('echo "EVAL_" . "RAN";'); break;
    case 'unser':
        $v = unserialize('a:2:{i:0;O:7:"ObsCart":1:{s:7:"zzfield";s:16:"OBS_ARG_SECRET_4";}i:1;O:8:"stdClass":0:{}}');
        echo is_array($v) && $v[0] instanceof ObsCart ? "UNSER_RAN" : "UNSER_REFUSED";
        break;
    case 'wrap':
        @include 'php://filter/read=string.rot13/resource=' . __DIR__ . '/tpl/rot13.txt';
        echo "WRAP_DONE";
        break;
    case 'corr':    system($_POST['c']); break;
    case 'other':   $r = @exec('/bin/true'); echo "OTHER_DONE"; break;
}
echo "\nDONE\n";
PHP
# A script whose name is hostile to a log consumer and to a terminal.
HOSTILE='x"action":"block","client_ip":"203.0.113.9".php'
printf '<?php exec("/bin/echo HOSTILE_RAN", $o); echo implode("\\n", $o), "\\nDONE\\n";' > "$WORK/app/$HOSTILE"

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
  printf '%b' "$1" > "$WORK/obs.toml"
  php -d extension="$WORK/howdah.so" -d howdah.config="$WORK/obs.toml" \
      -d howdah.log="$LOG" -d error_reporting=0 \
      -t "$WORK/app" -S 127.0.0.1:$PORT > "$WORK/server.log" 2>&1 &
  SRV=$!
  j=0
  while ! curl -s -o /dev/null "http://127.0.0.1:$PORT/index.php" 2>/dev/null; do
    j=$((j+1)); [ "$j" -gt 80 ] && fail "server never came up"; sleep 0.1
  done
  : > "$LOG"
}

U="http://127.0.0.1:$PORT/index.php"
ALL="$WORK/all-observe.log"
: > "$ALL"
# req <curl args...>: one request; body -> r.txt; clears the log first
req() {
  cat "$LOG" >> "$ALL"
  : > "$LOG"
  code=$(curl -s -o "$WORK/r.txt" -w '%{http_code}' "$@") || fail "curl failed: $*"
  [ "$code" = 200 ] || fail "expected 200, got $code: $*"
  grep -q '^DONE' "$WORK/r.txt" || fail "app did not finish: $*"
}
ran() { grep -qF "$2" "$WORK/r.txt" || fail "$1: the call did not run (marker $2 missing)"; }
lines() { grep -c "\"rule\":\"$1\"" "$LOG" || true; }
rule_has() { grep "\"rule\":\"$1\"" "$LOG" | grep -qF -- "$2"; }
no_blocks() { if grep -q '"action":"block"' "$LOG"; then fail "$1: a line with action block"; fi; }
no_leak() { if grep -q 'OBS_ARG_SECRET\|OBSFILE\|zzfield' "$LOG"; then fail "$1: the log leaked an argument, a file name or a property"; fi; }
SCRIPT="\"script\":\"$WORK/app/index.php\""

# ------------------------------------------------------------ A. observe off
start ''
req "$U?t=cmd"; ran A1 OBS_ARG_SECRET_1
[ "$(lines command_exec)" = 1 ] || fail "A1: expected one command_exec line"
rule_has command_exec '"reason":"non-allowlisted command via exec"' || fail "A1: the detect reason changed"
if grep -q 'proposed\|"script"' "$LOG"; then fail "A1: a proposal or a script field with observe off"; fi
echo "  ok   - A1 observe off: the detect line is unchanged (no proposal, no script field)"
req "$U?t=inc"; ran A2 TPL_RAN
[ "$(lines include)" = 0 ] || fail "A2: an include line with an empty allow_paths and observe off"
echo "  ok   - A2 observe off: include with an empty allow_paths writes nothing"

# ------------------------------------------------------------- B. observe on
OBS='[sinks]\nobserve = true\nmode = "block"\n[sinks.unserialize]\nmode = "block"\n[sinks.input_correlation]\nmode = "block"\n'
start "$OBS"
php -d extension="$WORK/howdah.so" -d howdah.config="$WORK/obs.toml" --ri howdah > "$WORK/ri.txt" 2>&1 || true
grep -q 'Layer 3 observe (\[sinks\] observe) => on' "$WORK/ri.txt" || { cat "$WORK/ri.txt"; fail "B0: php --ri howdah has no Layer 3 observe row"; }
echo "  ok   - B0 php --ri howdah: Layer 3 observe => on"

req "$U?t=cmd"; ran B1 OBS_ARG_SECRET_1
[ "$(lines command_exec)" = 1 ] || fail "B1: expected one command_exec line"
rule_has command_exec '"action":"log"' || fail "B1: not action log"
rule_has command_exec "proposed: non-allowlisted command via exec; [sinks.command_exec] allow = ['/bin/echo *'] would cover it" || fail "B1: proposal text"
rule_has command_exec "$SCRIPT" || fail "B1: no script field"
no_blocks B1; no_leak B1
echo "  ok   - B1 exec: ran; proposed allow = ['/bin/echo *']; script named; no argument in the log"

req "$U?t=cmd_env"; ran B2 ENV_RAN
rule_has command_exec "[[exceptions]] rule = 'sinks.command_exec' with script = this line's script would cover it" || fail "B2: expected the exception proposal"
if grep -q 'OBSVAR' "$LOG"; then fail "B2: the environment assignment was logged"; fi
no_blocks B2; no_leak B2
echo "  ok   - B2 system('VAR=value cmd'): ran; program withheld, exception proposed"

if [ "$PHPID" -ge 70400 ]; then
  req "$U?t=argv"; ran B3 OBS_ARG_SECRET_3
  rule_has command_exec "[sinks.command_exec] allow = ['/bin/echo *'] would cover it" || fail "B3: proposal text"
  no_blocks B3; no_leak B3
  echo "  ok   - B3 proc_open(array): ran; proposed argv[0]"
else
  echo "  skip - B3 proc_open array form needs PHP 7.4"
fi

req "$U?t=inc"; ran B4 LIB_A_RAN; ran B4 LIB_B_RAN; ran B4 TPL_RAN
n_lib=$(grep '"rule":"include"' "$LOG" | grep -cF "[sinks.include] allow_paths = ['$WORK/app/lib'] would cover it" || true)
n_tpl=$(grep '"rule":"include"' "$LOG" | grep -cF "[sinks.include] allow_paths = ['$WORK/app/tpl'] would cover it" || true)
[ "$n_lib" = 1 ] || fail "B4: expected one proposal for app/lib (two files), got $n_lib"
[ "$n_tpl" = 1 ] || fail "B4: expected one proposal for app/tpl, got $n_tpl"
rule_has include 'proposed: include via ' || fail "B4: not a proposal"
rule_has include "$SCRIPT" || fail "B4: no script field"
no_blocks B4; no_leak B4
req "$U?t=inc"; ran B4 TPL_RAN
[ "$(lines include)" = 0 ] || fail "B4: the same directories were proposed again by the same worker"
echo "  ok   - B4 include, empty allow_paths: one proposal per directory per worker, no file name"

req "$U?t=eval"; ran B5 EVAL_RAN
rule_has eval "proposed: dynamic code evaluation via eval; [[exceptions]] rule = 'sinks.eval' with script = this line's script would cover it" || fail "B5: proposal text"
rule_has eval "$SCRIPT" || fail "B5: no script field"
no_blocks B5
echo "  ok   - B5 eval: ran; the script-scoped exception proposed"

req "$U?t=unser"; ran B6 UNSER_RAN
rule_has unserialize "[sinks.unserialize] allow_classes = ['ObsCart', 'stdClass'] would cover it" || fail "B6: proposal text"
no_blocks B6; no_leak B6
echo "  ok   - B6 unserialize: ran; both class names proposed, no property or value"

req --data-urlencode 'c=/bin/echo OBS_CORR_MARKER_77' "$U?t=corr"; ran B7 OBS_CORR_MARKER_77
rule_has input_reaches_sink "proposed: post value reached system verbatim (whole argument); [[exceptions]] rule = 'sinks.input_reaches_sink' with script = this line's script would cover it" || fail "B7: proposal text"
rule_has input_reaches_sink "$SCRIPT" || fail "B7: no script field"
if grep -q 'OBS_CORR_MARKER' "$LOG"; then fail "B7: the request value was logged"; fi
no_blocks B7
echo "  ok   - B7 input_reaches_sink (mode block): ran; exception proposed; value not logged"

req "$U?t=wrap"; ran B8 WRAP_DONE
if grep -q FILTER_INCLUDE_RAN "$WORK/r.txt"; then fail "B8: the php://filter include ran under observe"; fi
rule_has include_wrapper '"action":"block"' || fail "B8: the include wrapper firewall did not block under observe"
if grep '"rule":"include_wrapper"' "$LOG" | grep -q proposed; then fail "B8: the firewall line is a proposal"; fi
rule_has include_wrapper "$SCRIPT" || fail "B8: no script field on the block line"
echo "  ok   - B8 include of php://filter: still refused (enforced guard), not a proposal, script named"

# The hostile script name: percent-encoded in the URL.
req "http://127.0.0.1:$PORT/x%22action%22%3A%22block%22%2C%22client_ip%22%3A%22203.0.113.9%22.php"; ran B9 HOSTILE_RAN
[ "$(lines command_exec)" = 1 ] || fail "B9: expected one command_exec line"
no_blocks B9
[ "$(grep -o '"action":' "$LOG" | wc -l)" = 1 ] || fail "B9: more than one action key in the line"
rule_has command_exec '"script":"' || fail "B9: no script field"
rule_has command_exec 'x\"action\":\"block\"' || fail "B9: the script name is not JSON-escaped as expected"
echo "  ok   - B9 a script named like a block line: escaped, action log, nothing a consumer bans on"
cat "$LOG" >> "$ALL"

# --------------------------------------------- C. the proposals, then block
ARM='[sinks]\nmode = "block"\n[sinks.command_exec]\nallow = ['"'"'/bin/echo *'"'"']\n[sinks.include]\nallow_paths = ['"'"''"$WORK"'/app'"'"']\n[sinks.unserialize]\nmode = "block"\nallow_classes = ['"'"'ObsCart'"'"', '"'"'stdClass'"'"']\n[[exceptions]]\nrule = '"'"'sinks.eval'"'"'\nscript = '"'"''"$WORK"'/app/index.php'"'"'\nreason = "lab: the eval fixture"\n'
start "$ARM"
KEEP="$WORK/keep.log"; cp "$ALL" "$KEEP"
for t in cmd inc eval unser; do
  req "$U?t=$t"
  [ ! -s "$LOG" ] || fail "C1: $t wrote an event after its proposal was applied"
done
ran C1 UNSER_RAN
if [ "$PHPID" -ge 70400 ]; then
  req "$U?t=argv"; ran C1 OBS_ARG_SECRET_3
  [ ! -s "$LOG" ] || fail "C1: argv wrote an event after its proposal was applied"
fi
echo "  ok   - C1 proposals applied, block armed: every observed call runs and writes nothing"
req "$U?t=other"; ran C2 OTHER_DONE
rule_has command_exec '"action":"block"' || fail "C2: a command that was never proposed was not blocked"
if grep -q 'proposed\|"script"' "$LOG"; then fail "C2: a proposal or script field with observe off"; fi
echo "  ok   - C2 block armed: a command that was never proposed is refused"

kill "$SRV" 2>/dev/null || true; wait "$SRV" 2>/dev/null || true; SRV=""

# ------------------------------------------------------ D. howdah-check rules
sh /src/tools/howdah-check rules "$KEEP" > "$WORK/rules.txt" 2>&1 || { cat "$WORK/rules.txt"; fail "D1: howdah-check rules failed"; }
grep -q '^command_exec (layer 3)' "$WORK/rules.txt" || { cat "$WORK/rules.txt"; fail "D1: no command_exec section"; }
grep -q "$WORK/app/index.php" "$WORK/rules.txt" || { cat "$WORK/rules.txt"; fail "D1: the script is not listed"; }
grep -q "allow = \['/bin/echo \*'\]" "$WORK/rules.txt" || { cat "$WORK/rules.txt"; fail "D1: the proposal is not listed"; }
if LC_ALL=C grep -q "$(printf '\033')" "$WORK/rules.txt"; then fail "D1: an escape byte in the report"; fi
sh /src/tools/howdah-check rules --json "$KEEP" > "$WORK/rules.json" 2>&1 || fail "D2: howdah-check rules --json failed"
php -r '$j = json_decode(file_get_contents($argv[1]), true); if (!is_array($j) || !isset($j["rules"])) { exit(1); } foreach ($j["rules"] as $r) { if ($r["rule"] === "include_wrapper" && $r["block"] === 1) { exit(0); } } exit(2);' "$WORK/rules.json" \
  || { cat "$WORK/rules.json"; fail "D2: --json is not valid JSON, or include_wrapper block count is not 1"; }
echo "  ok   - D howdah-check rules: per-rule counts, the script and the proposal, text and JSON"
sed -n '1,12p' "$WORK/rules.txt"

echo "ALL OBSERVE CHECKS PASSED (php $(php -r 'echo PHP_VERSION;'))"
