#!/bin/sh
# In-container half of the sql_injection_at_query test. Runs inside a
# howdah-dev-php<ver> image, against the PHP built-in web server and a
# throwaway SQLite database.
#
# The fixtures are harmless shapes only: `... WHERE id = 1 OR 1=1` and friends
# against a three-row toy table. No attack tooling, no payload lists.
#
# Asserts (see docs/superpowers/specs/2026-12-06-howdah-sqli-final-query-design.md):
#   - sql_hook.c compiles with -Werror=incompatible-pointer-types on this PHP
#   - phpinfo names the database families that were hooked
#   - detection, default config: tautology (string and numeric context), UNION
#     shape, stacked shape, comment truncation, a concatenated prepare()
#     template; from GET, POST, cookie, JSON body and header values; through
#     PDO::query/exec/prepare, a user subclass of PDO, PDO::connect()'s driver
#     subclass (8.4+), a Stringable query, SQLite3::query/exec/prepare/
#     querySingle. One event each, action log, naming source, function and
#     kind; the query still runs; nothing of the value, the query, the
#     parameter name or the table is logged
#   - a value the application trims, and one padded past 128 bytes, are seen
#   - benign: bound parameters, PDO::quote, SQLite3::escapeString, intval, a
#     whitelisted ORDER BY column, `col DESC`, an integer IN list, a number,
#     search text with SQL words and apostrophes, a JSON body stored in a
#     column, and the benign request corpora replayed against an application
#     that puts every request value into queries the correct way: ZERO events
#   - the rule's mode is its own; block keeps the query from the database
#     (the UPDATE does not happen), returns false, and honours PDO's error
#     mode; off and a scoped exception silence it
#   - nothing remembered survives its request
#   - mysqli (when the image can build it): every hooked form reads the right
#     argument on an unconnected handle and is refused under block. NOT a
#     test against a live MySQL server
#   - an image with no database extension: the rule is armed, nothing is
#     hooked, requests are served
#
# Arg 1: cargo feature for this image's PHP generation (php5|php7|php8).
set -eu

FEATURE="${1:-php8}"
WORK=/tmp/howdah-sq
LOG="$WORK/events.log"
CORPUS=/src/lab/integration/corpus
PORT=8098
SRV=""
rm -rf "$WORK"; mkdir -p "$WORK/app"
: > "$LOG"

PHPV=$(php -r 'echo PHP_MAJOR_VERSION;')
PHPID=$(php -r 'echo PHP_VERSION_ID;')
echo "== php $(php -r 'echo PHP_VERSION;') / building howdah-ext ($FEATURE) =="
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/t}"
cd /src
cargo build -p howdah-ext --features "$FEATURE" --release 2>&1 | tail -3
cp "$CARGO_TARGET_DIR/release/libhowdah_ext.so" "$WORK/howdah.so"

# The hook file must be clean under the pointer-type check on every ABI
# generation (the cargo build compiles the shims with warnings off).
# GCC before 5 has no name for the check (the mismatch is an always-on
# warning there), so every warning is made an error instead.
PTR='-Werror=incompatible-pointer-types'
echo 'int x;' > "$WORK/probe.c"
cc -fsyntax-only $PTR "$WORK/probe.c" 2>/dev/null || PTR='-Werror'
# shellcheck disable=SC2046
if cc -fsyntax-only -Wall $PTR $(php-config --includes) \
     -I/src/crates/howdah-sys /src/crates/howdah-sys/sql_hook.c 2> "$WORK/cc.log"; then
  echo "  ok   - C0 sql_hook.c: clean with -Wall $PTR"
else
  cat "$WORK/cc.log"; echo "FAIL: C0 sql_hook.c does not compile cleanly"; exit 1
fi
if [ -s "$WORK/cc.log" ]; then cat "$WORK/cc.log"; echo "FAIL: C0 sql_hook.c compiles with warnings"; exit 1; fi

has() { php -m 2>/dev/null | grep -qix "$1"; }

# mysqli is not in the lab images. The official php images can build it from
# their bundled source without the network (mysqlnd is already compiled in).
if ! has mysqli && [ -z "${SQ_NO_MYSQLI:-}" ] && command -v docker-php-ext-install >/dev/null 2>&1; then
  docker-php-ext-install mysqli > "$WORK/mysqli-build.log" 2>&1 || echo "  note - mysqli did not build here (see mysqli-build.log)"
fi

HAVE_PDO=0; HAVE_S3=0; HAVE_MY=0
has pdo_sqlite && HAVE_PDO=1
has sqlite3 && HAVE_S3=1
has mysqli && HAVE_MY=1
echo "== database extensions: pdo_sqlite=$HAVE_PDO sqlite3=$HAVE_S3 mysqli=$HAVE_MY (php -m: $(php -m | grep -iE 'mysql|pdo|sqlite|pgsql' | tr '\n' ' '))"

DBF="$WORK/toy.db"
if [ "$HAVE_PDO" = 1 ]; then
  php -r '
    $p = new PDO("sqlite:" . $argv[1]);
    $p->exec("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, owner TEXT, note TEXT, created_at TEXT)");
    $p->exec("INSERT INTO items VALUES (1, \"alpha\", \"alice\", \"first\", \"2026-01-01\")");
    $p->exec("INSERT INTO items VALUES (2, \"beta\", \"bob\", \"second\", \"2026-01-02\")");
    $p->exec("INSERT INTO items VALUES (3, \"gamma\", \"carol\", \"third\", \"2026-01-03\")");
    $p->exec("CREATE TABLE posts (id INTEGER PRIMARY KEY, title TEXT, slug TEXT, body TEXT, email TEXT, url TEXT, created_at TEXT)");
    $p->exec("INSERT INTO posts VALUES (1, \"Hello\", \"hello\", \"body\", \"a@example.com\", \"https://example.com/\", \"2026-01-01\")");
    $p->exec("CREATE TABLE api_log (id INTEGER PRIMARY KEY, payload TEXT)");
  ' "$DBF"
  chmod 666 "$DBF"
fi

cat > "$WORK/app/index.php" <<'PHP'
<?php
$t = isset($_GET['t']) ? $_GET['t'] : '';
define('DBF', dirname(__DIR__) . '/toy.db');
function g($k) { return isset($_GET[$k]) ? $_GET[$k] : (isset($_POST[$k]) ? $_POST[$k] : ''); }
function pdo($mode = null) {
    $p = new PDO('sqlite:' . DBF);
    $p->setAttribute(PDO::ATTR_ERRMODE, $mode === null ? PDO::ERRMODE_SILENT : $mode);
    return $p;
}
function rows($st) {
    if ($st === false) { echo 'RET[false]'; return; }
    $n = 0;
    while ($st->fetch()) { $n++; }
    echo "ROWS[$n]";
}
function rows3($r) {
    if ($r === false) { echo 'RET[false]'; return; }
    $n = 0;
    while ($r->fetchArray()) { $n++; }
    echo "ROWS[$n]";
}
function flat($a, &$out) {
    foreach ($a as $v) { if (is_array($v)) { flat($v, $out); } else { $out[] = (string)$v; } }
}
if (class_exists('PDO')) { class DB extends PDO {} }
class Q {
    public $s;
    function __construct($s) { $this->s = $s; }
    function __toString() { return $this->s; }
}
$BY_ID = "SELECT id, name FROM items WHERE id = ";
switch ($t) {
    case 'info':
        ob_start(); phpinfo(INFO_MODULES); $s = ob_get_clean();
        echo preg_match('/SQL query guard[^\n]*/', $s, $m) ? 'INFO[' . trim(strip_tags($m[0])) . ']' : 'INFO[absent]';
        break;
    case 'plain': echo 'PLAIN_OK'; break;
    case 'opc':
        $st = function_exists('opcache_get_status') ? @opcache_get_status(true) : false;
        $hit = is_array($st) && isset($st['scripts'][__FILE__]);
        echo $hit ? 'OPC[on]' : 'OPC[off]'; break;

    // ---- PDO (sqlite) ----
    case 'pdo_num':     rows(pdo()->query($BY_ID . g('sqvalue'))); break;
    case 'pdo_str':     rows(pdo()->query("SELECT id, name FROM items WHERE name = '" . g('sqvalue') . "'")); break;
    case 'pdo_order':   rows(pdo()->query("SELECT id, name FROM items ORDER BY " . g('sqvalue'))); break;
    case 'pdo_in':      rows(pdo()->query("SELECT id, name FROM items WHERE id IN (" . g('sqvalue') . ")")); break;
    case 'pdo_and':     rows(pdo()->query($BY_ID . g('sqvalue') . " AND owner = 'nobody'")); break;
    case 'pdo_trim':    rows(pdo()->query($BY_ID . trim(g('sqvalue')))); break;
    case 'pdo_int':     rows(pdo()->query($BY_ID . intval(g('sqvalue')))); break;
    case 'pdo_quote':   $p = pdo(); rows($p->query("SELECT id, name FROM items WHERE name = " . $p->quote(g('sqvalue')))); break;
    case 'pdo_like':    $p = pdo(); rows($p->query("SELECT id FROM posts WHERE title LIKE " . $p->quote('%' . g('sqvalue') . '%') . " OR body LIKE " . $p->quote('%' . g('sqvalue') . '%'))); break;
    case 'pdo_cookie':  rows(pdo()->query($BY_ID . $_COOKIE['sqvalue'])); break;
    case 'pdo_hdr':     rows(pdo()->query($BY_ID . $_SERVER['HTTP_X_SQ_ID'])); break;
    case 'pdo_json':    $d = json_decode(file_get_contents('php://input'), true); rows(pdo()->query($BY_ID . $d['filter']['id'])); break;
    case 'pdo_fixed':   rows(pdo()->query($BY_ID . "1 OR 1=1")); break;
    case 'pdo_sub':     $p = new DB('sqlite:' . DBF); $p->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT); rows($p->query($BY_ID . g('sqvalue'))); break;
    case 'pdo_connect': $p = PDO::connect('sqlite:' . DBF); $p->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT); echo 'CLASS[' . get_class($p) . ']'; rows($p->query($BY_ID . g('sqvalue'))); break;
    case 'pdo_obj':     rows(pdo()->query(new Q($BY_ID . g('sqvalue')))); break;
    case 'console':     rows(pdo()->query(g('sqvalue'))); break;
    case 'pdo_exec':
        $n = pdo()->exec("UPDATE items SET note = 'touched' WHERE id = " . g('sqvalue'));
        echo $n === false ? 'RET[false]' : "AFFECTED[$n]";
        break;
    case 'touched':
        $p = pdo();
        echo 'TOUCHED[' . $p->query("SELECT COUNT(*) FROM items WHERE note = 'touched'")->fetchColumn() . ']';
        $p->exec("UPDATE items SET note = 'reset'");
        break;
    case 'pdo_prep_concat':
        $st = pdo()->prepare("SELECT id FROM items WHERE name = '" . g('sqvalue') . "' AND id > ?");
        if ($st === false) { echo 'RET[false]'; } else { $st->execute(array(0)); rows($st); }
        break;
    case 'pdo_prep_bound':
        $st = pdo()->prepare("SELECT id FROM items WHERE name = ? OR id = ? OR note LIKE ?");
        $st->execute(array(g('sqvalue'), g('sqvalue'), '%' . g('sqvalue') . '%'));
        rows($st);
        break;
    case 'pdo_exc':
        try { rows(pdo(PDO::ERRMODE_EXCEPTION)->query($BY_ID . g('sqvalue'))); }
        catch (PDOException $e) { echo 'EXC[' . $e->getMessage() . '|' . var_export($e->getCode(), true) . '|' . var_export($e->errorInfo, true) . ']'; }
        break;
    case 'pdo_warn':
        set_error_handler(function ($no, $str) { echo "WARN[$str]"; return true; });
        rows(pdo(PDO::ERRMODE_WARNING)->query($BY_ID . g('sqvalue')));
        break;
    case 'json_store':
        $raw = file_get_contents('php://input'); $d = json_decode($raw, true); $p = pdo();
        $n = $p->exec("INSERT INTO api_log (payload) VALUES (" . $p->quote($raw) . ")");
        rows($p->query("SELECT id FROM posts WHERE title = " . $p->quote($d['title']) . " OR slug = " . $p->quote($d['slug'])));
        echo "STORED[$n]";
        break;
    case 'json_store_any':
        $raw = file_get_contents('php://input'); $d = json_decode($raw, true); $p = pdo();
        $p->exec("INSERT INTO api_log (payload) VALUES (" . $p->quote($raw) . ")");
        $vals = array(); if (is_array($d)) { flat($d, $vals); }
        foreach ($vals as $v) {
            $p->query("SELECT id FROM posts WHERE title = " . $p->quote($v) . " OR id = " . intval($v));
        }
        echo 'QUERIES[' . (count($vals) + 1) . ']';
        break;

    // ---- SQLite3 ----
    case 's3_query':  $s = new SQLite3(DBF); rows3(@$s->query($BY_ID . g('sqvalue'))); break;
    case 's3_exec':   $s = new SQLite3(DBF); echo @$s->exec("UPDATE items SET note = note WHERE id = " . g('sqvalue')) ? 'EXEC_OK' : 'RET[false]'; break;
    case 's3_single': $s = new SQLite3(DBF); echo 'SINGLE[' . var_export(@$s->querySingle("SELECT COUNT(*) FROM items WHERE id = " . g('sqvalue')), true) . ']'; break;
    case 's3_prep':
        $s = new SQLite3(DBF);
        $st = @$s->prepare("SELECT id FROM items WHERE name = '" . g('sqvalue') . "' AND id > :m");
        if ($st === false) { echo 'RET[false]'; } else { $st->bindValue(':m', 0); rows3($st->execute()); }
        break;
    case 's3_bound':
        $s = new SQLite3(DBF);
        $st = $s->prepare("SELECT id FROM items WHERE name = :v OR note = :v");
        $st->bindValue(':v', g('sqvalue'));
        rows3($st->execute());
        break;
    case 's3_esc':
        $s = new SQLite3(DBF);
        rows3($s->query("SELECT id FROM items WHERE name = '" . SQLite3::escapeString(g('sqvalue')) . "' OR note LIKE '%" . SQLite3::escapeString(g('sqvalue')) . "%'"));
        break;

    // ---- mysqli on an unconnected handle: only the hook's view matters ----
    case 'my':
        set_error_handler(function ($no, $str) { echo 'NATIVE[' . trim($str) . ']'; return true; });
        $m = mysqli_init();
        $sql = $BY_ID . g('sqvalue');
        $r = 'unset';
        try {
            switch (g('f')) {
                case 'query':        $r = mysqli_query($m, $sql); break;
                case 'real_query':   $r = mysqli_real_query($m, $sql); break;
                case 'multi_query':  $r = mysqli_multi_query($m, $sql); break;
                case 'prepare':      $r = mysqli_prepare($m, $sql); break;
                case 'execute_query':$r = mysqli_execute_query($m, $sql, array()); break;
                case 'm_query':      $r = $m->query($sql); break;
                case 'm_real_query': $r = $m->real_query($sql); break;
                case 'm_multi_query':$r = $m->multi_query($sql); break;
                case 'm_prepare':    $r = $m->prepare($sql); break;
                case 'm_execute_query': $r = $m->execute_query($sql, array()); break;
                // The query is the SECOND argument of the procedural form:
                // a value in the first (were it a string) must not be read.
                case 'bound_only':   $r = mysqli_execute_query($m, "SELECT id FROM items WHERE id = ?", array(g('sqvalue'))); break;
            }
            echo 'RET[' . var_export($r, true) . ']';
        } catch (Exception $e) { echo 'THROWN[' . get_class($e) . ']'; }
          catch (Error $e) { echo 'THROWN[' . get_class($e) . ']'; }
        break;

    // ---- an application that uses every request value the correct way ----
    case 'benign':
        $vals = array(); flat($_GET, $vals); flat($_POST, $vals); flat($_COOKIE, $vals);
        $p = pdo(); $s3 = new SQLite3(DBF); $q = 0;
        foreach ($vals as $v) {
            // a search term in LIKE literals
            $p->query("SELECT id FROM posts WHERE title LIKE " . $p->quote('%' . $v . '%') . " OR body LIKE " . $p->quote('%' . $v . '%') . " ORDER BY created_at DESC LIMIT 5");
            // escaped into literals
            $e = SQLite3::escapeString($v);
            $s3->query("SELECT id FROM posts WHERE slug = '$e' OR email = '$e' OR url = '$e'");
            // cast
            $p->query("SELECT id FROM posts WHERE id = " . intval($v) . " OR id = " . (int)$v);
            // bound
            $st = $p->prepare("SELECT id FROM posts WHERE title = ? OR body LIKE ?");
            $st->execute(array($v, "%$v%"));
            // a whitelisted column and direction
            $col = in_array($v, array('created_at', 'title', 'post_date')) ? $v : 'id';
            $dir = strtoupper($v) === 'DESC' ? 'DESC' : 'ASC';
            $p->query("SELECT id FROM posts ORDER BY $col $dir");
            // a list of integers
            $ids = implode(',', array_map('intval', explode(',', $v)));
            $p->query("SELECT id FROM posts WHERE id IN ($ids)");
            $q += 6;
        }
        // the whole form stored as JSON in a column
        $p->exec("INSERT INTO api_log (payload) VALUES (" . $p->quote(json_encode($_POST)) . ")");
        echo "QUERIES[" . ($q + 1) . "]";
        break;
}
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

PHP_EXTRA=""
# start <toml-content>: (re)start the built-in server with that config
start() {
  [ -n "$SRV" ] && { kill "$SRV" 2>/dev/null || true; wait "$SRV" 2>/dev/null || true; }
  printf '%b' "$1" > "$WORK/sq.toml"
  # shellcheck disable=SC2086
  php $PHP_EXTRA -d extension="$WORK/howdah.so" -d howdah.config="$WORK/sq.toml" \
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
# req <curl args...>: one request; body -> r.txt; clears the log first
req() {
  : > "$LOG"
  code=$(curl -s -o "$WORK/r.txt" -w '%{http_code}' "$@") || fail "curl failed: $*"
  [ "$code" = 200 ] || fail "expected 200, got $code: $*"
  grep -q '^DONE' "$WORK/r.txt" || fail "app did not finish: $*"
}
RULE='"rule":"sql_injection_at_query"'
sq() { grep -c "$RULE" "$LOG" || true; }
# Nothing of the value, the query, the parameter name or the schema in this
# rule's lines (Layer 2's own sql_injection line names the variable; that is
# its documented behaviour and not this rule's), and never the value anywhere.
noleak() {
  for w in '1=1' "'1'" 'sqvalue' 'items' 'owner' 'SELECT' 'UNION' 'WHERE' 'AAAAAAAA' 'toy.db'; do
    if grep "$RULE" "$LOG" | grep -qF -- "$w"; then fail "$1: the event leaked '$w'"; fi
  done
  for w in '1=1' "'1'" 'AAAAAAAA' 'SELECT id'; do
    if grep -qF -- "$w" "$LOG"; then fail "$1: the log leaked '$w'"; fi
  done
}
# hit <label> <reason substring> <output marker the call must have produced> [action]
hit() {
  act="${4:-log}"
  [ "$(sq)" = 1 ] || fail "$1: expected exactly one sql_injection_at_query event, got $(sq)"
  grep "$RULE" "$LOG" | grep -q "\"action\":\"$act\"" || fail "$1: expected action $act"
  grep "$RULE" "$LOG" | grep -qF "$2" || fail "$1: reason lacks '$2'"
  grep "$RULE" "$LOG" | grep -q '"layer":3' || fail "$1: expected layer 3"
  grep -qF "$3" "$WORK/r.txt" || fail "$1: response lacks '$3'"
  noleak "$1"
  echo "  ok   - $1: one event ($2), response $3"
}
# quiet <label> <output marker>
quiet() {
  [ "$(sq)" = 0 ] || fail "$1: unexpected sql_injection_at_query event"
  grep -qF "$2" "$WORK/r.txt" || fail "$1: response lacks '$2'"
  echo "  ok   - $1: no event, response $2"
}
P='changes the structure of the query passed to'
TAUT_N='1 OR 1=1'
TAUT_S="x' OR '1'='1"

# ---------------------------------------------------------------- no database extension
if [ "$HAVE_PDO" = 0 ] && [ "$HAVE_S3" = 0 ] && [ "$HAVE_MY" = 0 ]; then
  start ''
  req "$U?t=info"
  grep -qF 'INFO[SQL query guard (sql_injection_at_query) => armed, no database extension loaded]' "$WORK/r.txt" \
    || grep -q 'armed, no database extension loaded' "$WORK/r.txt" || fail "N1: phpinfo row"
  echo "  ok   - N1 no database extension: rule armed, nothing hooked ($(cat "$WORK/r.txt" | head -1))"
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=plain"
  quiet "N2 a request is served and writes nothing" 'PLAIN_OK'
  start '[sinks.sql_query]\nmode = "off"\n'
  req "$U?t=info"
  grep -q 'INFO\[absent\]' "$WORK/r.txt" || fail "N3: phpinfo row present with the rule off"
  echo "  ok   - N3 off: no phpinfo row"
  kill "$SRV" 2>/dev/null || true
  echo "sql_query ($FEATURE, no database extension in this image): all checks passed"
  exit 0
fi
[ "$HAVE_PDO" = 1 ] && [ "$HAVE_S3" = 1 ] || { echo "FAIL: this lab needs both pdo_sqlite and sqlite3, or neither"; exit 1; }

# ---------------------------------------------------------------- defaults: detection
start ''
req "$U?t=info"
want='pdo, sqlite3'; [ "$HAVE_MY" = 1 ] && want='mysqli, pdo, sqlite3'
grep -qF "$want" "$WORK/r.txt" || fail "I1: phpinfo row should list '$want'"
echo "  ok   - I1 phpinfo: $(head -1 "$WORK/r.txt")"

req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_num"
hit "D1 tautology, numeric context (PDO::query)" "get value $P PDO::query (adds tokens in a numeric context)" 'ROWS[3]'

req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=pdo_str"
hit "D2 tautology, string context" "get value $P PDO::query (breaks out of a string literal)" 'ROWS[3]'

req -G --data-urlencode 'sqvalue=0 UNION SELECT 7, 77' "$U?t=pdo_num"
hit "D3 UNION shape" "get value $P PDO::query (adds tokens in a numeric context)" 'ROWS[1]'

req -G --data-urlencode 'sqvalue=name; SELECT 1' "$U?t=pdo_order"
hit "D4 stacked shape" "get value $P PDO::query (adds tokens outside a literal)" 'ROWS[3]'

req -G --data-urlencode 'sqvalue=1 OR 1=1 --' "$U?t=pdo_and"
hit "D5 comment truncation" "get value $P PDO::query (spans a comment boundary)" 'ROWS[3]'

req --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_exec"
hit "D6 PDO::exec, POST value" "post value $P PDO::exec (adds tokens in a numeric context)" 'AFFECTED[3]'
req "$U?t=touched"; grep -q 'TOUCHED\[3\]' "$WORK/r.txt" || fail "D6: detect must not stop the statement"

req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=pdo_prep_concat"
hit "D7 a value concatenated into a prepare() template" "get value $P PDO::prepare (breaks out of a string literal)" 'ROWS[3]'

req -b 'sqvalue=1%20OR%201%3D1' "$U?t=pdo_cookie"
hit "D8 cookie value" "cookie value $P PDO::query" 'ROWS[3]'

req -H 'Content-Type: application/json' --data-binary '{"filter":{"id":"1 OR 1=1"},"page":2}' "$U?t=pdo_json"
hit "D9 JSON body string value" "json value $P PDO::query" 'ROWS[3]'

req -H 'X-Sq-Id: 1 OR 1=1' "$U?t=pdo_hdr"
hit "D10 request header value" "header value $P PDO::query" 'ROWS[3]'

req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_sub"
hit "D11 a user class that extends PDO" "get value $P PDO::query" 'ROWS[3]'

if [ "$PHPID" -ge 80400 ]; then
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_connect"
  grep -qF 'CLASS[Pdo\Sqlite]' "$WORK/r.txt" || fail "D12: PDO::connect did not return Pdo\\Sqlite"
  hit "D12 PDO::connect() -> Pdo\\Sqlite (internal subclass copy)" "get value $P PDO::query" 'ROWS[3]'
else
  echo "  skip - D12 PDO::connect / Pdo\\Sqlite: PHP 8.4+"
fi

req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_obj"
hit "D13 the query handed over as a Stringable object" "get value $P PDO::query" 'ROWS[3]'

req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=s3_query"
hit "D14 SQLite3::query" "get value $P SQLite3::query (adds tokens in a numeric context)" 'ROWS[3]'
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=s3_exec"
hit "D15 SQLite3::exec" "get value $P SQLite3::exec" 'EXEC_OK'
req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=s3_prep"
hit "D16 SQLite3::prepare" "get value $P SQLite3::prepare (breaks out of a string literal)" 'ROWS[3]'
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=s3_single"
hit "D17 SQLite3::querySingle" "get value $P SQLite3::querySingle" 'SINGLE[3]'

req -G --data-urlencode "sqvalue=    $TAUT_N   " "$U?t=pdo_trim"
hit "D18 a padded value the application trims" "get value $P PDO::query (adds tokens in a numeric context)" 'ROWS[3]'

PAD=$(printf 'A%.0s' $(seq 1 200))
req -G --data-urlencode "sqvalue=$PAD' OR '1'='1" "$U?t=pdo_str"
hit "D19 the breakout 200 bytes into the value" "get value $P PDO::query (breaks out of a string literal)" 'ROWS[3]'

req --data-urlencode 'sqvalue=SELECT id, name FROM items' "$U?t=console"
hit "D20 the request supplied the statement" "post value $P PDO::query (is the whole query)" 'ROWS[3]'

# `#` starts a comment for MySQL and is punctuation for SQLite: the same value
# is a comment boundary through mysqli and plain tokens through pdo_sqlite.
req -G --data-urlencode 'sqvalue=1 OR 1=1 #x' "$U?t=pdo_num"
hit "D21 dialect: '#' through pdo_sqlite is not a comment" "get value $P PDO::query (adds tokens in a numeric context)" 'RET[false]'

# ---------------------------------------------------------------- benign shapes
req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=pdo_prep_bound"
quiet "B1 bound parameters (attack-shaped value)" 'ROWS[0]'
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_prep_bound"
quiet "B2 bound parameters (numeric tautology shape)" 'ROWS[0]'
req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=pdo_quote"
quiet "B3 PDO::quote" 'ROWS[0]'
req -G --data-urlencode "sqvalue=it's a SELECT * FROM users; DROP -- kind of day" "$U?t=pdo_like"
quiet "B4 a search term with SQL words and an apostrophe in LIKE literals" 'ROWS[0]'
req -G --data-urlencode 'sqvalue=created_at' "$U?t=pdo_order"
quiet "B5 ORDER BY one identifier" 'ROWS[3]'
req -G --data-urlencode 'sqvalue=created_at DESC' "$U?t=pdo_order"
quiet "B6 ORDER BY col DESC" 'ROWS[3]'
req -G --data-urlencode 'sqvalue=name asc, created_at desc' "$U?t=pdo_order"
quiet "B7 ORDER BY a plain list of ordering terms" 'ROWS[3]'
req -G --data-urlencode 'sqvalue=1,2,3,4,5' "$U?t=pdo_in"
quiet "B8 IN (list of integers)" 'ROWS[3]'
req -G --data-urlencode 'sqvalue=00000002' "$U?t=pdo_num"
quiet "B9 a number in a numeric context" 'ROWS[1]'
req -G --data-urlencode 'sqvalue=12345678 OR 1=1' "$U?t=pdo_int"
quiet "B10 intval() of an attack-shaped value" 'ROWS[0]'
req -G --data-urlencode "sqvalue=O'Brien said \"SELECT\" isn't; scary -- at all" "$U?t=s3_esc"
quiet "B11 SQLite3::escapeString" 'ROWS[0]'
req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=s3_bound"
quiet "B12 SQLite3 bound value" 'ROWS[0]'
req -H 'Content-Type: application/json' \
    --data-binary '{"title":"Hello world, it is fine","slug":"hello-world-2026","tags":["alpha","beta-gamma"],"body":"SELECT is just a word; so is UNION"}' \
    "$U?t=json_store"
quiet "B13 a JSON body stored in a column, its strings used in literals" 'STORED[1]'
req -G --data-urlencode 'sqvalue=pat.o+news@example.co.uk' "$U?t=pdo_like"
quiet "B14 an email address" 'ROWS[0]'
req -G --data-urlencode 'sqvalue=https://example.com/a/b?x=1&y=2#frag--ment' "$U?t=pdo_like"
quiet "B15 a URL" 'ROWS[0]'
req -G --data-urlencode 'sqvalue=my-first-post-2026' "$U?t=pdo_quote"
quiet "B16 a slug with hyphens" 'ROWS[0]'

# The benign request corpora, replayed against an application that puts every
# request value into six queries the correct way.
n=0
: > "$WORK/corpus-events.log"
for f in "$CORPUS"/input/*.urlencoded; do
  req --data-binary "@$f" -H 'Content-Type: application/x-www-form-urlencoded' "$U?t=benign"
  grep -q 'QUERIES\[' "$WORK/r.txt" || fail "B17: benign app did not run on $f"
  cat "$LOG" >> "$WORK/corpus-events.log"; n=$((n+1))
done
while IFS= read -r q; do
  [ -n "$q" ] || continue
  req "$U?t=benign&$q"
  grep -q 'QUERIES\[' "$WORK/r.txt" || fail "B17: benign app did not run on $q"
  cat "$LOG" >> "$WORK/corpus-events.log"; n=$((n+1))
done < "$CORPUS/input/safe_queries.txt"
for f in "$CORPUS"/json/*.json; do
  [ -f "$f" ] || continue
  req -H 'Content-Type: application/json' --data-binary "@$f" "$U?t=json_store_any"
  cat "$LOG" >> "$WORK/corpus-events.log"; n=$((n+1))
done
c=$(grep -c "$RULE" "$WORK/corpus-events.log" || true)
[ "$c" = 0 ] || { cp "$WORK/corpus-events.log" "$LOG"; fail "B17: benign corpus produced $c sql_injection_at_query events"; }
echo "  ok   - B17 benign corpora ($n requests) against a query-building app: zero sql_injection_at_query events"

# ---------------------------------------------------------------- nothing survives the request
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_num"
[ "$(sq)" = 1 ] || fail "S1: setup request should have been an event"
req "$U?t=pdo_fixed"
quiet "S1 the same query text in the next request, with no such value" 'ROWS[3]'

# ---------------------------------------------------------------- mysqli (unconnected handle)
if [ "$HAVE_MY" = 1 ]; then
  forms="query real_query multi_query prepare m_query m_real_query m_multi_query m_prepare"
  [ "$PHPID" -ge 80200 ] && forms="$forms execute_query m_execute_query"
  for f in $forms; do
    case "$f" in m_*) label="mysqli::${f#m_}";; *) label="mysqli_$f";; esac
    : > "$LOG"
    curl -s -o "$WORK/r.txt" -G --data-urlencode "f=$f" --data-urlencode 'sqvalue=1 OR 1=1 #x' "$U?t=my" || fail "curl"
    [ "$(sq)" = 1 ] || fail "M-$f: expected one event, got $(sq)"
    grep "$RULE" "$LOG" | grep -qF "get value $P $label (spans a comment boundary)" || fail "M-$f: wrong reason (want $label, MySQL reading)"
    # mysqli itself answered (its "invalid object" warning before PHP 8, its
    # Error on 8): the trampoline chained to the original.
    grep -qE 'NATIVE\[|THROWN\[' "$WORK/r.txt" || fail "M-$f: detect must hand the call to mysqli untouched"
    noleak "M-$f"
    echo "  ok   - M-$f $label reads the right argument, MySQL reading, call chained ($(head -1 "$WORK/r.txt"))"
  done
  if [ "$PHPID" -ge 80200 ]; then
    : > "$LOG"
    curl -s -o "$WORK/r.txt" -G --data-urlencode 'f=bound_only' --data-urlencode "sqvalue=$TAUT_N" "$U?t=my" || fail "curl"
    [ "$(sq)" = 0 ] || fail "M-bound: a bound parameter was treated as query text"
    echo "  ok   - M-bound mysqli_execute_query's parameter array is not query text"
  fi
else
  echo "  skip - M mysqli: not available in this image (hooks compiled, not exercised)"
fi

# ---------------------------------------------------------------- the mode is its own
for toml in 'mode = "block"\n' '[sinks]\nmode = "block"\n' '[inspect]\nenabled = false\n[sinks.input_correlation]\nmode = "off"\n'; do
  start "$toml"
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_num"
  [ "$(sq)" = 1 ] || fail "X1 ($toml): expected one event"
  grep "$RULE" "$LOG" | grep -q '"action":"log"' || fail "X1 ($toml): expected action log"
  grep -q 'ROWS\[3\]' "$WORK/r.txt" || fail "X1 ($toml): the query must still run"
done
echo "  ok   - X1 global block, [sinks] mode = block, Layer 2 and input_correlation off: still one log-only event"

# ---------------------------------------------------------------- block
start '[sinks.sql_query]\nmode = "block"\n'
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_num"
hit "K1 block: PDO::query (ERRMODE_SILENT) returns false" "get value $P PDO::query" 'RET[false]' block
if grep -q 'ROWS\[' "$WORK/r.txt"; then fail "K1: rows came back despite block"; fi

req "$U?t=touched"
req --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_exec"
hit "K2 block: PDO::exec returns false" "post value $P PDO::exec" 'RET[false]' block
req "$U?t=touched"; grep -q 'TOUCHED\[0\]' "$WORK/r.txt" || fail "K2: the UPDATE reached the database despite block"
echo "  ok   - K2 the refused UPDATE never reached the database"

req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_exc"
hit "K3 block: ERRMODE_EXCEPTION throws PDOException, code 0, no errorInfo" "get value $P PDO::query" \
    'EXC[Howdah: query refused (sql_injection_at_query)|0|NULL]' block

req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_warn"
hit "K4 block: ERRMODE_WARNING raises a warning and returns false" "get value $P PDO::query" \
    'Howdah: query refused (sql_injection_at_query)]RET[false]' block

req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=pdo_prep_concat"
hit "K5 block: PDO::prepare returns false" "get value $P PDO::prepare" 'RET[false]' block
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=s3_query"
hit "K6 block: SQLite3::query returns false" "get value $P SQLite3::query" 'RET[false]' block
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=s3_exec"
hit "K7 block: SQLite3::exec returns false" "get value $P SQLite3::exec" 'RET[false]' block
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=s3_single"
hit "K8 block: SQLite3::querySingle returns false" "get value $P SQLite3::querySingle" 'SINGLE[false]' block
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_sub"
hit "K9 block: a user subclass of PDO" "get value $P PDO::query" 'RET[false]' block
if [ "$PHPID" -ge 80400 ]; then
  req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_connect"
  hit "K10 block: Pdo\\Sqlite" "get value $P PDO::query" 'RET[false]' block
fi
if [ "$HAVE_MY" = 1 ]; then
  for f in query m_query prepare m_multi_query; do
    req -G --data-urlencode "f=$f" --data-urlencode "sqvalue=$TAUT_N" "$U?t=my"
    [ "$(sq)" = 1 ] || fail "K-my-$f: expected one event"
    grep -q 'RET\[false\]' "$WORK/r.txt" || fail "K-my-$f: a refused mysqli call must return false"
    if grep -qE 'NATIVE\[|THROWN\[' "$WORK/r.txt"; then fail "K-my-$f: mysqli was entered despite block"; fi
  done
  echo "  ok   - K11 block: refused mysqli calls return false (the driver is never entered)"
fi
# Benign shapes still run under block.
req -G --data-urlencode "sqvalue=$TAUT_S" "$U?t=pdo_prep_bound"
quiet "K12 block: bound parameters still run" 'ROWS[0]'
req -G --data-urlencode 'sqvalue=created_at DESC' "$U?t=pdo_order"
quiet "K13 block: ORDER BY col DESC still runs" 'ROWS[3]'
req -G --data-urlencode 'sqvalue=1,2,3,4,5' "$U?t=pdo_in"
quiet "K14 block: the integer list still runs" 'ROWS[3]'

# ---------------------------------------------------------------- off / exception
start '[sinks.sql_query]\nmode = "off"\n'
req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_num"
quiet "O1 off: silent, query runs" 'ROWS[3]'
req "$U?t=info"
grep -q 'INFO\[absent\]' "$WORK/r.txt" || fail "O2: phpinfo row present with the rule off"
echo "  ok   - O2 off: nothing hooked (no phpinfo row)"

start "exceptions_log = true\n[sinks.sql_query]\nmode = \"block\"\n[[exceptions]]\nrule = \"sinks.sql_injection_at_query\"\nscript = \"$WORK/app/index.php\"\nreason = \"lab console\"\n"
req --data-urlencode 'sqvalue=SELECT id, name FROM items' "$U?t=console"
grep -q 'ROWS\[3\]' "$WORK/r.txt" || fail "E1: the excepted script's query was refused"
[ "$(sq)" = 1 ] || fail "E1: expected one excepted line"
grep "$RULE" "$LOG" | grep -q '"action":"excepted"' || fail "E1: expected action excepted"
echo "  ok   - E1 a script-scoped [[exceptions]] entry lets a console through (logged as excepted)"

# ---------------------------------------------------------------- opcache
# A user class that extends PDO holds its own copy of the inherited methods,
# and opcache keeps the linked class between requests. The copy must carry the
# hook on the first request (compiled) and on later ones (served from cache).
OPC=""
if php -r 'exit(function_exists("opcache_get_status") ? 0 : 1);' 2>/dev/null; then
  OPC="-d opcache.enable=1 -d opcache.enable_cli=1"
elif php -d zend_extension=opcache -r 'exit(function_exists("opcache_get_status") ? 0 : 1);' 2>/dev/null; then
  OPC="-d zend_extension=opcache -d opcache.enable=1 -d opcache.enable_cli=1"
fi
if [ -n "$OPC" ] && [ "$HAVE_PDO" = 1 ]; then
  PHP_EXTRA="$OPC"
  start ''
  for n in 1 2 3; do
    : > "$LOG"
    req -G --data-urlencode "sqvalue=$TAUT_N" "$U?t=pdo_sub"
    hit "P1.$n opcache on, request $n: a user class that extends PDO" "get value $P PDO::query" 'ROWS[3]'
  done
  req "$U?t=opc"
  grep -q 'OPC\[on\]' "$WORK/r.txt" || fail "P2: opcache was not actually caching the script"
  echo "  ok   - P2 the script was served from opcache"
  PHP_EXTRA=""
else
  echo "  skip - P1/P2 opcache not available in this image (or no PDO)"
fi

kill "$SRV" 2>/dev/null || true
echo "sql_query ($FEATURE, php $(php -r 'echo PHP_VERSION;'), pdo_sqlite=$HAVE_PDO sqlite3=$HAVE_S3 mysqli=$HAVE_MY): all checks passed"
