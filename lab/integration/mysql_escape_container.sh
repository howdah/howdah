#!/bin/sh
# In-container half of the mysql_escape lab (see mysql_escape.sh).
#   PREBUILT=<so>    load this extension instead of building one
#   EXPECT=patched   this PHP has the upstream fix: Howdah must not act
set -eu
FEATURE="${1:-php8}"
EXPECT="${EXPECT:-vulnerable}"
W=/tmp/howdah-mye; rm -rf "$W"; mkdir -p "$W"
PHPV=$(php -r 'echo PHP_VERSION;')

if [ -n "${PREBUILT:-}" ]; then
  cp "$PREBUILT" "$W/howdah.so"
else
  export CARGO_TARGET_DIR=/tmp/t
  cd /src
  cargo build --locked -q -p howdah-ext --features "$FEATURE" --release > "$W/build.log" 2>&1 || { tail -20 "$W/build.log"; exit 1; }
  cp /tmp/t/release/libhowdah_ext.so "$W/howdah.so"
  cp "$W/howdah.so" /out/howdah.so
fi
for e in mysqli pdo_mysql; do
  php -m | grep -qix "$e" || docker-php-ext-install "$e" > "$W/$e.log" 2>&1 || { tail -5 "$W/$e.log"; echo "FAIL - $PHPV: no $e"; exit 0; }
done

cat > "$W/t.php" <<'PHP'
<?php
// Prints key=value facts; the shell compares them between modes.
mysqli_report(MYSQLI_REPORT_OFF);
$h = getenv('DB_HOST');
function conn($cs) {
    for ($i = 0; $i < 90; $i++) {
        $c = mysqli_init();
        if (@$c->real_connect(getenv('DB_HOST'), 'lab', 'lab', 'lab')) { if ($cs) $c->set_charset($cs); return $c; }
        sleep(1);
    }
    echo "connect=failed\n"; exit(1);
}
$bad = array('quote' => "\x81'", 'cut4' => "\x81\x30\x81'", 'dquote' => "\x81\"", 'backslash' => "\x81\\", 'end' => "ab\x81");
$only = getenv('ONLY');
$broken = 0; $n = 0;
$c = conn('gb18030');
if ($only === 'one') { $c->real_escape_string("\x81'secret-value"); $c->real_escape_string("\x82'"); exit; }
if ($only === 'clean') { $c->real_escape_string("it's \xC4\xE3\xBA\xC3"); conn('utf8mb4')->real_escape_string("\x81'"); exit; }
if ($only === 'nbe') { $c->query("SET sql_mode='NO_BACKSLASH_ESCAPES'"); $e = $c->real_escape_string("\x81'"); echo 'nbe=', bin2hex($e), "\n"; exit; }
$s = conn(''); // charset taken from the server
$p = new PDO("mysql:host=$h;dbname=lab;charset=gb18030", 'lab', 'lab', array(PDO::ATTR_ERRMODE => PDO::ERRMODE_SILENT));
$paths = array('mysqli' => 0, 'server_charset' => 0, 'pdo_quote' => 0, 'pdo_emulated' => 0);
foreach ($bad as $k => $v) {
    if (!$c->query("SELECT '" . $c->real_escape_string($v) . "' AS v")) $paths['mysqli']++;
    if (!$s->query("SELECT '" . $s->real_escape_string($v) . "' AS v")) $paths['server_charset']++;
    if (!$p->query('SELECT ' . $p->quote($v) . ' AS v')) $paths['pdo_quote']++;
    $st = $p->prepare('SELECT ? AS v');
    if (!$st || !$st->execute(array($v))) $paths['pdo_emulated']++;
}
foreach ($paths as $k => $b) echo "broken_$k=$b\n";
// Other charsets and well-formed gb18030 must not change at all.
$ctx = hash_init('sha256');
foreach (array('gbk', 'utf8mb4', 'latin1') as $cs) { $o = conn($cs); foreach ($bad as $v) hash_update($ctx, $o->real_escape_string($v) . '|'); }
echo 'other_charsets=', substr(hash_final($ctx), 0, 16), "\n";
mt_srand(7); $ctx = hash_init('sha256'); $mis = 0;
for ($i = 0; $i < 20000; $i++) {
    $t = '';
    for ($j = mt_rand(0, 12); $j > 0; $j--) switch (mt_rand(0, 3)) {
        case 0: $t .= chr(mt_rand(1, 127)); break;
        case 1: $q = "'\"\\\0\n\r\x1a"; $t .= $q[mt_rand(0, 6)]; break;
        case 2: do { $b = mt_rand(0x40, 0xFE); } while ($b == 0x7F); $t .= chr(mt_rand(0x81, 0xFE)) . chr($b); break;
        case 3: $t .= chr(mt_rand(0x81, 0x83)) . chr(mt_rand(0x30, 0x39)) . chr(mt_rand(0x81, 0xFE)) . chr(mt_rand(0x30, 0x39)); break;
    }
    $e = $c->real_escape_string($t); hash_update($ctx, $e . '|');
    if ($i % 20 == 0) { $r = $c->query("SELECT HEX('$e')"); $x = $r ? $r->fetch_row() : array('?'); if (strcasecmp($x[0], bin2hex($t))) $mis++; }
}
echo 'valid_text=', substr(hash_final($ctx), 0, 16), "\nround_trip_mismatch=$mis\n";
// Arbitrary bytes, broken or not: the value must always stay one literal.
$esc = 0;
for ($i = 0; $i < 3000; $i++) {
    $t = '';
    for ($j = mt_rand(1, 8); $j > 0; $j--) { $q = "\x81\xFE\x30\x39'\"\\\x5c\x40\x7F\x80a"; $t .= $q[mt_rand(0, strlen($q) - 1)]; }
    $r = $c->query("SELECT 7 AS k, '" . $c->real_escape_string($t) . "' AS v");
    $row = $r ? $r->fetch_row() : null;
    // MySQL may reject the bytes as invalid text (1300 / 3854); a syntax error (1064) means the literal ended early.
    if (!$r && $c->errno == 1064) $esc++;
    elseif ($r && (count($row) != 2 || $row[0] != 7)) $esc++;
}
echo "random_escapes=$esc\n";
$v = str_repeat("hello 'x' ", 10); $t0 = microtime(true);
for ($i = 0; $i < 200000; $i++) $c->real_escape_string($v);
echo 'timing_ms=', round((microtime(true) - $t0) * 1000), "\n";
PHP

ok() { echo "PASS - $PHPV: $1"; }
bad() { echo "FAIL - $PHPV: $1"; }
get() { sed -n "s/^$2=//p" "$W/$1.out"; }
same() { if [ "$(get "$1" "$2")" = "$(get "$3" "$2")" ] && [ -n "$(get "$1" "$2")" ]; then ok "$4"; else bad "$4 ($(get "$1" "$2") vs $(get "$3" "$2"))"; fi; }
run() { # name config [ONLY]
  printf '%s\n' "$2" > "$W/$1.toml"; : > "$W/$1.log"
  ONLY="${3:-}" php -d extension="$W/howdah.so" -d howdah.config="$W/$1.toml" -d howdah.log="$W/$1.log" "$W/t.php" > "$W/$1.out" 2>&1 \
    || bad "$1: php exited $? ($(tail -1 "$W/$1.out"))"
}
events() { grep -c '"rule":"mysql_escape"' "$W/$1.log" || true; }
row() { php -d extension="$W/howdah.so" -d howdah.config="$W/$1.toml" --ri howdah | grep -i 'gb18030' || true; }

ONLY='' php "$W/t.php" > "$W/none.out" 2>&1 || bad "without Howdah: php exited non-zero"
run fix '' &
run detect '[sinks.mysql_escape]
mode = "detect"' &
run off '[sinks.mysql_escape]
mode = "off"' &
wait
run one '' one; run clean '' clean; run nbe '' nbe; run nbeoff 'mode = "off"' nbe
run exc '[[exceptions]]
rule = "sinks.mysql_escape"
script = "/tmp/howdah-mye/t.php"
reason = "lab"' 

PATHS="mysqli server_charset pdo_quote pdo_emulated"
for k in $PATHS; do
  b=$(get none "broken_$k")
  if [ "$EXPECT" = patched ]; then
    [ "$b" = 0 ] && ok "$k: patched PHP escapes correctly on its own" || bad "$k: expected a patched PHP, $b broken"
  else
    [ "${b:-0}" -gt 0 ] && ok "$k: bug reproduced without Howdah ($b of 5 end the literal)" || bad "$k: bug not reproduced ($b)"
    [ "$(get detect "broken_$k")" = "$b" ] && ok "$k: detect changes nothing" || bad "$k: detect changed the result"
    [ "$(get off "broken_$k")" = "$b" ] && ok "$k: off changes nothing" || bad "$k: off changed the result"
  fi
  [ "$(get fix "broken_$k")" = 0 ] && ok "$k: correct with the default config" || bad "$k: broken with the default config ($(get fix "broken_$k"))"
done
[ "$(get exc broken_mysqli)" = 0 ] && [ "$(events exc)" = 0 ] && ok "an exception silences the line and keeps the fix" || bad "exception: broken=$(get exc broken_mysqli) events=$(events exc)"
[ "$(get fix random_escapes)" = 0 ] && ok "3000 random byte strings all stay one literal (without Howdah: $(get none random_escapes) do not)" || bad "random strings: $(get fix random_escapes) end the literal"
same none valid_text fix "20000 well-formed strings escape identically"
[ "$(get fix round_trip_mismatch)" = 0 ] && ok "round trip through MySQL is exact" || bad "round trip mismatches: $(get fix round_trip_mismatch)"
same none other_charsets fix "gbk, utf8mb4 and latin1 are unchanged"
same nbeoff nbe nbe "NO_BACKSLASH_ESCAPES output is unchanged"

if [ "$EXPECT" = patched ]; then
  [ "$(events fix)$(events one)" = 00 ] && ok "no event on patched PHP" || bad "events on patched PHP"
  row fix | grep -q 'not needed' && ok "phpinfo: not needed" || bad "phpinfo row: $(row fix)"
else
  [ "$(events one)" = 1 ] && ok "one event per request" || bad "events per request: $(events one)"
  [ "$(events detect)" = 1 ] && grep -q 'not fixed' "$W/detect.log" && ok "detect logs and says it is not fixed" || bad "detect events: $(events detect)"
  grep -q '"action":"log"' "$W/one.log" && ! grep -q 'secret-value' "$W/one.log" && ok "action is log, the value is not in the line" || bad "event line: $(cat "$W/one.log")"
  [ "$(events off)" = 0 ] && ok "off is silent" || bad "off logged"
  row fix | grep -q 'corrected' && ok "phpinfo: corrected" || bad "phpinfo row: $(row fix)"
fi
[ "$(events clean)$(events nbe)" = 00 ] && ok "no event for well-formed text, other charsets or NO_BACKSLASH_ESCAPES" || bad "false positives: clean=$(events clean) nbe=$(events nbe)"
echo "INFO - $PHPV: 200k escapes: $(get none timing_ms) ms without Howdah, $(get fix timing_ms) ms with"
