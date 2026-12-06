#!/bin/sh
# Howdah sql_injection_at_query against a LIVE MariaDB server (container half).
# Run by sql_mariadb.sh, which starts the database sidecar and passes its
# address in DB_HOST / DB_USER / DB_PASS / DB_NAME.
#
# sql_query_container.sh proves the rule against SQLite and proves only the
# argument handling of mysqli on an unconnected handle. This lab is the other
# half: the MySQL family against a real server, through mysqli (procedural and
# methods, mysqli_stmt, execute_query on 8.2+), pdo_mysql and, on PHP 5.x, the
# old mysql extension.
#
#   - a request value that changes the structure of the query writes one event
#     and, in detect, the query still runs and returns what MariaDB returns;
#   - the MySQL reading is applied: `#` starts a comment, a backslash escapes;
#   - values passed through mysqli_real_escape_string / PDO::quote, cast or
#     bound write nothing;
#   - in block the query never reaches the server (a refused UPDATE changes no
#     row), the call returns false, and pdo_mysql follows its error mode;
#   - the connection is still usable after a refused call.
# Harmless fixtures only: a three-row toy table and shapes like `1 OR 1=1`.
set -eu

FEATURE="${1:-php8}"
WORK=/tmp/howdah-sqm
LOG="$WORK/events.log"
PORT=18097
SRV=""
rm -rf "$WORK"; mkdir -p "$WORK/app"
: > "$LOG"

PHPID=$(php -r 'echo PHP_VERSION_ID;')
echo "== php $(php -r 'echo PHP_VERSION;') / building howdah-ext ($FEATURE) =="
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/t}"
cd /src
cargo build -p howdah-ext --features "$FEATURE" --release 2>&1 | tail -3
cp "$CARGO_TARGET_DIR/release/libhowdah_ext.so" "$WORK/howdah.so"

has() { php -m 2>/dev/null | grep -qix "$1"; }
# The official php images build these from their bundled source, offline.
if command -v docker-php-ext-install >/dev/null 2>&1; then
  for e in mysqli pdo_mysql; do
    has "$e" || docker-php-ext-install "$e" > "$WORK/$e-build.log" 2>&1 || echo "  note - $e did not build here"
  done
  if [ "$PHPID" -lt 70000 ] && ! has mysql; then
    docker-php-ext-install mysql > "$WORK/mysql-build.log" 2>&1 || echo "  note - mysql did not build here"
  fi
fi
HAVE_MY=0; HAVE_PM=0; HAVE_OLD=0
has mysqli && HAVE_MY=1
has pdo_mysql && HAVE_PM=1
has mysql && HAVE_OLD=1
echo "== database extensions: mysqli=$HAVE_MY pdo_mysql=$HAVE_PM mysql=$HAVE_OLD"
if [ "$HAVE_MY" = 0 ]; then
  echo "SKIP: mysqli is not available in this image; nothing to run against the server"
  exit 0
fi

# Wait for the server, then load the toy table.
cat > "$WORK/seed.php" <<'PHP'
<?php
mysqli_report(MYSQLI_REPORT_OFF);
$m = null;
for ($i = 0; $i < 120; $i++) {
    $m = @mysqli_connect(getenv('DB_HOST'), getenv('DB_USER'), getenv('DB_PASS'), getenv('DB_NAME'));
    if ($m) { break; }
    usleep(500000);
}
if (!$m) { fwrite(STDERR, "no connection: " . mysqli_connect_error() . "\n"); exit(1); }
mysqli_query($m, "DROP TABLE IF EXISTS items");
mysqli_query($m, "CREATE TABLE items (id INT PRIMARY KEY, name VARCHAR(64), owner VARCHAR(64))");
mysqli_query($m, "INSERT INTO items VALUES (1,'alpha','alice'),(2,'beta','bob'),(3,'gamma','carol')");
$r = mysqli_query($m, "SELECT VERSION() AS v");
$row = mysqli_fetch_assoc($r);
echo $row['v'], "\n";
PHP
SERVER_VERSION=$(php "$WORK/seed.php") || { echo "FAIL: could not reach the database at $DB_HOST"; exit 1; }
echo "== server: $SERVER_VERSION"

cat > "$WORK/app/index.php" <<'PHP'
<?php
$t = isset($_GET['t']) ? $_GET['t'] : '';
function g($k) { return isset($_GET[$k]) ? $_GET[$k] : (isset($_POST[$k]) ? $_POST[$k] : ''); }
if (function_exists('mysqli_report')) { mysqli_report(isset($_GET['strict']) ? (MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT) : MYSQLI_REPORT_OFF); }
function my() {
    $m = mysqli_connect(getenv('DB_HOST'), getenv('DB_USER'), getenv('DB_PASS'), getenv('DB_NAME'));
    if (!$m) { echo 'NOCONN'; exit; }
    return $m;
}
function pdo($mode) {
    $p = new PDO('mysql:host=' . getenv('DB_HOST') . ';dbname=' . getenv('DB_NAME'), getenv('DB_USER'), getenv('DB_PASS'));
    $p->setAttribute(PDO::ATTR_ERRMODE, $mode);
    return $p;
}
// rows of a mysqli result (or false)
function mrows($r) {
    if ($r === false) { echo 'RET[false]'; return; }
    if ($r === true) { echo 'RET[true]'; return; }
    echo 'ROWS[' . mysqli_num_rows($r) . ']';
}
function prow($st) {
    if ($st === false) { echo 'RET[false]'; return; }
    echo 'ROWS[' . count($st->fetchAll()) . ']';
}
// what the table holds now: proves whether a write reached the server
function state($m) {
    $r = mysqli_query($m, "SELECT COUNT(*) AS n FROM items WHERE name = 'changed'");
    $row = mysqli_fetch_assoc($r);
    echo 'CHANGED[' . $row['n'] . ']';
}
$v = g('sqvalue');
try {
switch ($t) {
    case 'plain': echo 'PLAIN_OK'; break;
    // ---- mysqli, procedural ----
    case 'q_num':    $m = my(); mrows(mysqli_query($m, "SELECT id FROM items WHERE id = $v")); break;
    case 'q_str':    $m = my(); mrows(mysqli_query($m, "SELECT id FROM items WHERE name = '$v'")); break;
    case 'q_real':   $m = my(); $ok = mysqli_real_query($m, "SELECT id FROM items WHERE id = $v");
                     if ($ok) { mrows(mysqli_store_result($m)); } else { echo 'RET[false]'; } break;
    case 'q_multi':  $m = my(); $ok = mysqli_multi_query($m, "SELECT id FROM items WHERE id = $v");
                     if (!$ok) { echo 'RET[false]'; break; }
                     $sets = 0; do { if ($r = mysqli_store_result($m)) { $sets++; mysqli_free_result($r); } } while (mysqli_more_results($m) && mysqli_next_result($m));
                     echo "SETS[$sets]"; break;
    case 'q_prep':   $m = my(); $st = mysqli_prepare($m, "SELECT id FROM items WHERE name = '$v' AND id > ?");
                     if ($st === false) { echo 'RET[false]'; break; }
                     $z = 0; mysqli_stmt_bind_param($st, 'i', $z); mysqli_stmt_execute($st); mysqli_stmt_store_result($st);
                     echo 'ROWS[' . mysqli_stmt_num_rows($st) . ']'; break;
    case 'q_stmt':   $m = my(); $st = mysqli_stmt_init($m);
                     $ok = mysqli_stmt_prepare($st, "SELECT id FROM items WHERE id = $v");
                     if (!$ok) { echo 'RET[false]'; break; }
                     mysqli_stmt_execute($st); mysqli_stmt_store_result($st);
                     echo 'ROWS[' . mysqli_stmt_num_rows($st) . ']'; break;
    case 'q_exq':    $m = my(); mrows(mysqli_execute_query($m, "SELECT id FROM items WHERE id = $v AND id > ?", array(0))); break;
    // ---- mysqli, methods ----
    case 'm_query':  $m = my(); mrows($m->query("SELECT id FROM items WHERE id = $v")); break;
    case 'm_prep':   $m = my(); $st = $m->prepare("SELECT id FROM items WHERE id = $v");
                     if ($st === false) { echo 'RET[false]'; break; }
                     $st->execute(); $st->store_result(); echo 'ROWS[' . $st->num_rows . ']'; break;
    case 'm_stmt':   $m = my(); $st = $m->stmt_init(); $ok = $st->prepare("SELECT id FROM items WHERE id = $v");
                     if (!$ok) { echo 'RET[false]'; break; }
                     $st->execute(); $st->store_result(); echo 'ROWS[' . $st->num_rows . ']'; break;
    // ---- the MySQL reading ----
    case 'q_hash':   $m = my(); mrows(mysqli_query($m, "SELECT id FROM items WHERE name = '$v' AND owner = 'nobody'")); break;
    case 'q_bslash': $m = my(); $w = g('sqother');
                     mrows(mysqli_query($m, "SELECT id FROM items WHERE name = '$v' AND owner = '$w'")); break;
    // ---- benign: escaped, cast, bound ----
    case 'b_esc':    $m = my(); mrows(mysqli_query($m, "SELECT id FROM items WHERE name = '" . mysqli_real_escape_string($m, $v) . "'")); break;
    case 'b_int':    $m = my(); mrows(mysqli_query($m, "SELECT id FROM items WHERE id = " . intval($v))); break;
    case 'b_bound':  $m = my(); $st = mysqli_prepare($m, "SELECT id FROM items WHERE name = ?");
                     mysqli_stmt_bind_param($st, 's', $v); mysqli_stmt_execute($st); mysqli_stmt_store_result($st);
                     echo 'ROWS[' . mysqli_stmt_num_rows($st) . ']'; break;
    case 'b_order':  $m = my(); mrows(mysqli_query($m, "SELECT id FROM items ORDER BY $v")); break;
    case 'b_in':     $m = my(); mrows(mysqli_query($m, "SELECT id FROM items WHERE id IN ($v)")); break;
    case 'b_like':   $m = my(); mrows(mysqli_query($m, "SELECT id FROM items WHERE name LIKE '%" . mysqli_real_escape_string($m, $v) . "%'")); break;
    // ---- a write: did it reach the server? ----
    case 'w_upd':    $m = my(); $r = mysqli_query($m, "UPDATE items SET name = 'changed' WHERE id = $v");
                     echo $r === false ? 'RET[false]' : 'RET[true]'; state($m); break;
    case 'w_reset':  $m = my(); mysqli_query($m, "UPDATE items SET name = CASE id WHEN 1 THEN 'alpha' WHEN 2 THEN 'beta' ELSE 'gamma' END"); state($m); break;
    // ---- after a refused call the connection still works ----
    case 'k_after':  $m = my(); $r = mysqli_query($m, "SELECT id FROM items WHERE id = $v");
                     echo $r === false ? 'FIRST[false]' : 'FIRST[ran]';
                     echo 'ERRNO[' . mysqli_errno($m) . ']';
                     mrows(mysqli_query($m, "SELECT id FROM items")); break;
    // ---- pdo_mysql ----
    case 'p_num':    $p = pdo(PDO::ERRMODE_SILENT); prow($p->query("SELECT id FROM items WHERE id = $v")); break;
    case 'p_hash':   $p = pdo(PDO::ERRMODE_SILENT); prow($p->query("SELECT id FROM items WHERE name = '$v' AND owner = 'nobody'")); break;
    case 'p_bslash': $p = pdo(PDO::ERRMODE_SILENT); $w = g('sqother');
                     prow($p->query("SELECT id FROM items WHERE name = '$v' AND owner = '$w'")); break;
    case 'p_prep':   $p = pdo(PDO::ERRMODE_SILENT); $st = $p->prepare("SELECT id FROM items WHERE name = '$v' AND id > ?");
                     if ($st === false) { echo 'RET[false]'; break; }
                     $st->execute(array(0)); prow($st); break;
    case 'p_exec':   $p = pdo(PDO::ERRMODE_SILENT); $n = $p->exec("UPDATE items SET owner = owner WHERE id = $v");
                     echo $n === false ? 'RET[false]' : "AFFECTED_OK"; break;
    case 'p_quote':  $p = pdo(PDO::ERRMODE_SILENT); prow($p->query("SELECT id FROM items WHERE name = " . $p->quote($v))); break;
    case 'p_bound':  $p = pdo(PDO::ERRMODE_SILENT); $st = $p->prepare("SELECT id FROM items WHERE name = ?"); $st->execute(array($v)); prow($st); break;
    case 'p_exc':    $p = pdo(PDO::ERRMODE_EXCEPTION);
                     try { prow($p->query("SELECT id FROM items WHERE id = $v")); }
                     catch (PDOException $e) { echo 'EXC[' . $e->getMessage() . ']'; }
                     break;
    // ---- the old mysql extension (PHP 5.x) ----
    case 'o_num':    $c = mysql_connect(getenv('DB_HOST'), getenv('DB_USER'), getenv('DB_PASS')); mysql_select_db(getenv('DB_NAME'), $c);
                     $r = mysql_query("SELECT id FROM items WHERE id = $v", $c);
                     echo $r === false ? 'RET[false]' : 'ROWS[' . mysql_num_rows($r) . ']'; break;
    case 'o_esc':    $c = mysql_connect(getenv('DB_HOST'), getenv('DB_USER'), getenv('DB_PASS')); mysql_select_db(getenv('DB_NAME'), $c);
                     $r = mysql_query("SELECT id FROM items WHERE name = '" . mysql_real_escape_string($v, $c) . "'", $c);
                     echo $r === false ? 'RET[false]' : 'ROWS[' . mysql_num_rows($r) . ']'; break;
}
} catch (Exception $e) { echo 'THROWN[' . get_class($e) . ']'; }
echo "\nDONE\n";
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
  printf '%b' "$1" > "$WORK/sq.toml"
  php -d extension="$WORK/howdah.so" -d howdah.config="$WORK/sq.toml" \
      -d howdah.log="$LOG" -d error_reporting=0 -d display_errors=0 \
      -t "$WORK/app" -S 127.0.0.1:$PORT > "$WORK/server.log" 2>&1 &
  SRV=$!
  j=0
  while ! curl -s -o /dev/null "http://127.0.0.1:$PORT/index.php?t=plain" 2>/dev/null; do
    j=$((j+1)); [ "$j" -gt 80 ] && fail "server never came up"; sleep 0.1
  done
  : > "$LOG"
}

U="http://127.0.0.1:$PORT/index.php"
req() {
  : > "$LOG"
  code=$(curl -s -o "$WORK/r.txt" -w '%{http_code}' "$@") || fail "curl failed: $*"
  [ "$code" = 200 ] || fail "expected 200, got $code: $*"
  grep -q '^DONE' "$WORK/r.txt" || fail "app did not finish: $*"
  if grep -q 'NOCONN' "$WORK/r.txt"; then fail "the app could not connect to the database: $*"; fi
}
RULE='"rule":"sql_injection_at_query"'
sq() { grep -c "$RULE" "$LOG" || true; }
noleak() {
  for w in '1=1' "'1'" 'sqvalue' 'items' 'owner' 'SELECT' 'UPDATE' 'WHERE' 'nobody'; do
    if grep "$RULE" "$LOG" | grep -qF -- "$w"; then fail "$1: the event leaked '$w'"; fi
  done
}
# hit <label> <reason substring> <output marker> [action]
hit() {
  act="${4:-log}"
  [ "$(sq)" = 1 ] || fail "$1: expected exactly one sql_injection_at_query event, got $(sq)"
  grep "$RULE" "$LOG" | grep -q "\"action\":\"$act\"" || fail "$1: expected action $act"
  grep "$RULE" "$LOG" | grep -qF "$2" || fail "$1: reason lacks '$2'"
  grep -qF "$3" "$WORK/r.txt" || fail "$1: response lacks '$3'"
  noleak "$1"
  echo "  ok   - $1: one event ($2), response $3"
}
quiet() {
  [ "$(sq)" = 0 ] || fail "$1: unexpected sql_injection_at_query event"
  grep -qF "$2" "$WORK/r.txt" || fail "$1: response lacks '$2'"
  echo "  ok   - $1: no event, response $2"
}
P='changes the structure of the query passed to'
TAUT_N='1 OR 1=1'
TAUT_S="x' OR '1'='1"

# ================================================================ detect (default)
start ''
echo "-- detect: the query runs, MariaDB answers, one event"

req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=q_num"
hit "D1 mysqli_query, numeric context" "get value $P mysqli_query (adds tokens in a numeric context)" 'ROWS[3]'
req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=q_str"
hit "D2 mysqli_query, string context" "get value $P mysqli_query (breaks out of a string literal)" 'ROWS[3]'
req --data-urlencode "sqvalue=$TAUT_N" "$U?t=q_real"
hit "D3 mysqli_real_query, POST value" "post value $P mysqli_real_query" 'ROWS[3]'
req -G --data-urlencode 'sqvalue=1; SELECT 2' "$U?t=q_multi"
hit "D4 mysqli_multi_query, stacked shape: the server runs both statements" "get value $P mysqli_multi_query" 'SETS[2]'
req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=q_prep"
hit "D5 a value concatenated into a mysqli_prepare template" "get value $P mysqli_prepare (breaks out of a string literal)" 'ROWS[3]'
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=q_stmt"
hit "D6 mysqli_stmt_prepare" "get value $P mysqli_stmt_prepare" 'ROWS[3]'
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=m_query"
hit "D7 mysqli::query" "get value $P mysqli::query" 'ROWS[3]'
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=m_prep"
hit "D8 mysqli::prepare" "get value $P mysqli::prepare" 'ROWS[3]'
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=m_stmt"
hit "D9 mysqli_stmt::prepare" "get value $P mysqli_stmt::prepare" 'ROWS[3]'
if [ "$PHPID" -ge 80200 ]; then
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=q_exq"
  hit "D10 mysqli_execute_query: the SQL text, not the parameter array" "get value $P mysqli_execute_query" 'ROWS[3]'
else
  echo "  skip - D10 mysqli_execute_query: PHP 8.2+"
fi

echo "-- the MySQL reading"
# `#` starts a comment in MySQL: the rest of the application's query is cut
# off, and the server agrees (the row is found although owner <> 'nobody').
req -G --data-urlencode "sqvalue=alpha'#xx" "$U?t=q_hash"
hit "D11 '#' comment truncation through mysqli (the value leaves its literal, then comments out the rest)" "get value $P mysqli_query (breaks out of a string literal)" 'ROWS[1]'
# A trailing backslash eats the application's closing quote, so the NEXT
# value lands outside the literal. The server runs it as such.
req -G --data-urlencode 'sqvalue=abcdefgh\' --data-urlencode 'sqother= OR 1=1 -- ' "$U?t=q_bslash"
[ "$(sq)" -ge 1 ] || fail "D12: the backslash-eats-quote shape wrote no event"
grep -q 'ROWS\[3\]' "$WORK/r.txt" || fail "D12: MariaDB did not read the query the way the rule assumes (expected 3 rows)"
noleak "D12"
echo "  ok   - D12 a trailing backslash that eats the closing quote: $(sq) event(s), MariaDB returns ROWS[3]"

echo "-- benign: escaped, cast, bound, whitelisted shapes"
req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=b_esc"
quiet "B1 mysqli_real_escape_string (attack-shaped value)" 'ROWS[0]'
req -G --data-urlencode "sqvalue=O'Reilly \\ Media \"quoted\"" "$U?t=b_esc"
quiet "B2 mysqli_real_escape_string (quotes and a backslash)" 'ROWS[0]'
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=b_int"
quiet "B3 intval()" 'ROWS[1]'
req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=b_bound"
quiet "B4 a bound parameter" 'ROWS[0]'
req -G --data-urlencode 'sqvalue=name DESC, id ASC' "$U?t=b_order"
quiet "B5 ORDER BY list from the request" 'ROWS[3]'
req -G --data-urlencode 'sqvalue=1, 2, 3, 4, 5' "$U?t=b_in"
quiet "B6 IN list of integers" 'ROWS[3]'
req -G --data-urlencode "sqvalue=100%_al'pha" "$U?t=b_like"
quiet "B7 LIKE with wildcards and an escaped quote" 'ROWS[0]'
req -G --data-urlencode 'sqvalue=select * from users where 1=1' "$U?t=b_esc"
quiet "B8 SQL words inside an escaped literal" 'ROWS[0]'

if [ "$HAVE_PM" = 1 ]; then
  echo "-- pdo_mysql"
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=p_num"
  hit "E1 PDO::query through pdo_mysql" "get value $P PDO::query (adds tokens in a numeric context)" 'ROWS[3]'
  req -G --data-urlencode "sqvalue=alpha'#xx" "$U?t=p_hash"
  hit "E2 '#' comment truncation through pdo_mysql" "get value $P PDO::query (breaks out of a string literal)" 'ROWS[1]'
  # The dialect is read from the object's driver name: the backslash rule is
  # MySQL-only, so this shape is an event through pdo_mysql.
  req -G --data-urlencode 'sqvalue=abcdefgh\' --data-urlencode 'sqother= OR 1=1 -- ' "$U?t=p_bslash"
  [ "$(sq)" -ge 1 ] || fail "E2b: the backslash-eats-quote shape wrote no event through pdo_mysql"
  grep -q 'ROWS\[3\]' "$WORK/r.txt" || fail "E2b: expected MariaDB to return 3 rows"
  echo "  ok   - E2b dialect from the driver name: the MySQL backslash shape is an event through pdo_mysql, ROWS[3]"
  req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=p_prep"
  hit "E3 a value concatenated into a PDO::prepare template" "get value $P PDO::prepare" 'ROWS[3]'
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=p_exec"
  hit "E4 PDO::exec" "get value $P PDO::exec" 'AFFECTED_OK'
  req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=p_quote"
  quiet "E5 PDO::quote" 'ROWS[0]'
  req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=p_bound"
  quiet "E6 a bound parameter" 'ROWS[0]'
else
  echo "  skip - E pdo_mysql: not available in this image"
fi

if [ "$HAVE_OLD" = 1 ]; then
  echo "-- the old mysql extension"
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=o_num"
  hit "F1 mysql_query" "get value $P mysql_query" 'ROWS[3]'
  req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=o_esc"
  quiet "F2 mysql_real_escape_string" 'ROWS[0]'
else
  echo "  skip - F mysql_query: the mysql extension is not in this image (removed in PHP 7.0)"
fi

# ================================================================ block
start '[sinks.sql_query]\nmode = "block"\n'
echo "-- block: nothing reaches the server"

req "$U?t=w_reset"
grep -q 'CHANGED\[0\]' "$WORK/r.txt" || fail "K0: the toy table is not in its starting state"
# The UPDATE would rewrite all three rows. Refused, it changes none.
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=w_upd"
hit "K1 a refused UPDATE returns false" "get value $P mysqli_query" 'RET[false]' block
grep -q 'CHANGED\[0\]' "$WORK/r.txt" || fail "K1: the refused UPDATE changed rows: it reached the server"
echo "  ok   - K1b no row changed: the query never reached MariaDB"
# The same request shape with a plain id runs, proving the path is live.
req -G --data-urlencode 'sqvalue=2' "$U?t=w_upd"
quiet "K2 a plain id still updates" 'RET[true]'
grep -q 'CHANGED\[1\]' "$WORK/r.txt" || fail "K2: the benign UPDATE did not reach the server"
req "$U?t=w_reset"

for f in q_num q_real q_multi q_stmt m_query m_prep m_stmt; do
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=$f"
  [ "$(sq)" = 1 ] || fail "K3-$f: expected one event"
  grep -q 'RET\[false\]' "$WORK/r.txt" || fail "K3-$f: a refused call must return false"
done
echo "  ok   - K3 block: mysqli_query, real_query, multi_query, stmt_prepare and the methods return false"
req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=q_prep"
hit "K4 block: mysqli_prepare returns false" "get value $P mysqli_prepare" 'RET[false]' block

# No exception is invented under MYSQLI_REPORT_STRICT: the call returns false.
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=q_num&strict=1"
hit "K5 block under MYSQLI_REPORT_STRICT: false, no exception" "get value $P mysqli_query" 'RET[false]' block
if grep -q 'THROWN' "$WORK/r.txt"; then fail "K5: an exception was thrown"; fi

# The connection is still usable, and no driver error is fabricated.
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=k_after"
[ "$(sq)" = 1 ] || fail "K6: expected one event"
grep -q 'FIRST\[false\]ERRNO\[0\]ROWS\[3\]' "$WORK/r.txt" || fail "K6: after a refused call the connection must still work, with errno 0"
echo "  ok   - K6 after a refused call: errno 0, and the next query on the same connection returns ROWS[3]"

req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=b_esc"
quiet "K7 block: an escaped value still runs" 'ROWS[0]'
req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=b_bound"
quiet "K8 block: a bound parameter still runs" 'ROWS[0]'
req -G --data-urlencode 'sqvalue=name DESC, id ASC' "$U?t=b_order"
quiet "K9 block: ORDER BY list still runs" 'ROWS[3]'

if [ "$HAVE_PM" = 1 ]; then
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=p_num"
  hit "K10 block: PDO::query (silent mode) returns false" "get value $P PDO::query" 'RET[false]' block
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=p_exc"
  hit "K11 block: pdo_mysql in ERRMODE_EXCEPTION throws PDOException" "get value $P PDO::query" 'EXC[Howdah: query refused (sql_injection_at_query)]' block
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=p_exec"
  hit "K12 block: PDO::exec returns false" "get value $P PDO::exec" 'RET[false]' block
fi
if [ "$HAVE_OLD" = 1 ]; then
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=o_num"
  hit "K13 block: mysql_query returns false" "get value $P mysql_query" 'RET[false]' block
fi

kill "$SRV" 2>/dev/null || true
echo "sql_mariadb ($FEATURE, php $(php -r 'echo PHP_VERSION;'), server $SERVER_VERSION, mysqli=$HAVE_MY pdo_mysql=$HAVE_PM mysql=$HAVE_OLD): all checks passed"
