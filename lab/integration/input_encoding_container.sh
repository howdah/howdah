#!/bin/sh
# In-container half of the input_encoding lab (see input_encoding.sh).
# Args: $1 cargo feature (php5|php7|php8); $2 results TSV.
set -u
FEATURE="$1"; RESULTS="$2"
WORK=/work; APP=$WORK/app; LOG=$WORK/events.log; CORPUS=/src/lab/integration/corpus
mkdir -p "$APP" "$WORK/ini"
: > "$RESULTS"; : > "$LOG"; chmod 666 "$LOG"
PHPVER=$(php -n -r 'echo PHP_VERSION;')
SET=setup
record() { printf '%s\t%s\t%s\t%s\t%s\n' "$PHPVER" "$SET" "$1" "$2" "$3" >> "$RESULTS"; }

echo "== [$PHPVER] building howdah-ext ($FEATURE) ==" >&2
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/t}"
cd /src || exit 1
if ! cargo build -p howdah-ext --features "$FEATURE" --release 2>"$WORK/build.err"; then
  tail -30 "$WORK/build.err" >&2; record build FAIL "cargo build failed"; exit 1
fi
cp "$CARGO_TARGET_DIR/release/libhowdah_ext.so" "$WORK/howdah.so"
if [ "$(php -n -d extension="$WORK/howdah.so" --ri howdah 2>/dev/null | grep -c '^Version => ')" = 1 ]; then
  record loaded PASS "$(php -n -d extension="$WORK/howdah.so" --ri howdah | grep '^Version => ')"
else
  record loaded FAIL "php --ri howdah shows no version"; exit 1
fi

# The one script behind every path. It never names $_SERVER, so PHP does not
# build it, and a request for a bad path carries no variable at all.
cat > "$APP/index.php" <<'PHP'
<?php
if (isset($_GET['info'])) {
    ob_start(); phpinfo(INFO_MODULES); $h = ob_get_clean();
    if (preg_match('/Input encoding check[^<]*<\/td>\s*<td[^>]*>([^<]*)/', $h, $m) || preg_match('/^Input encoding check.* => (.*)$/m', $h, $m)) { echo 'ROW:', trim($m[1]), ';'; }
    else { echo 'ROW:MISSING;'; }
    exit;
}
function hex($a) { $o = array(); foreach ($a as $k => $v) { $o[] = $k . '=' . (is_array($v) ? 'array' : bin2hex($v)); } return implode(',', $o); }
echo 'GET:', hex($_GET), ';POST:', hex($_POST), ';';
foreach ($_FILES as $f) { echo 'FILE:', sha1_file($f['tmp_name']), ';'; }
PHP

FPM_CONF=$WORK/fpm.conf
cat > "$FPM_CONF" <<EOT
[global]
error_log = /out/fpm.err
daemonize = no
[www]
listen = 127.0.0.1:9000
pm = static
pm.max_children = 1
user = root
group = root
catch_workers_output = yes
EOT
export PHP_INI_SCAN_DIR="$WORK/ini"
PID=""; U=""
stop() { kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; PID=""; }
# start <set> <fpm|cli|none> <default_charset> [toml]: "none" is php-fpm without Howdah.
start() {
  [ -n "$PID" ] && stop
  SET=$1; _kind=$2
  printf '%b' "${4:-}" > "$WORK/howdah.toml"
  {
    [ "$_kind" = none ] || printf 'extension=%s\nhowdah.log=%s\nhowdah.config=%s\n' "$WORK/howdah.so" "$LOG" "$WORK/howdah.toml"
    printf 'default_charset="%s"\nhtml_errors=0\ndisplay_errors=0\nlog_errors=1\nerror_log=%s\n' "$3" "$WORK/php.err"
  } > "$WORK/ini/zz-howdah.ini"
  if [ "$_kind" = cli ]; then
    U=http://127.0.0.1:8000; php -S 127.0.0.1:8000 "$APP/index.php" > "$WORK/cli.out" 2>&1 & PID=$!
  else
    U=http://127.0.0.1:8080; php-fpm -R -F -y "$FPM_CONF" > "$WORK/fpm.out" 2>&1 & PID=$!
  fi
  _j=0
  while [ "$(curl -s -m 2 -o /dev/null -w '%{http_code}' "$U/ready" 2>/dev/null)" != 200 ]; do
    _j=$((_j+1)); [ "$_j" -gt 100 ] && { record server FAIL "never answered 200"; tail -5 /out/fpm.err >&2; exit 1; }
    sleep 0.1
  done
}
events() { grep -c '"rule":"input_encoding"' "$LOG"; }
# req <name> <reason, or - for no event> <text the answer must hold> <curl arg...>
# CODE is the status it must have.
CODE=200
req() {
  _name=$1; _want=$2; _body=$3; shift 3
  : > "$LOG"
  _code=$(curl -s -m 10 -o "$WORK/r.txt" -w '%{http_code}' "$@")
  # One worker serves one request at a time, so the line is written by now.
  curl -s -m 10 -o /dev/null "$U/ready"
  _n=$(events); _why=""
  [ "$_code" = "$CODE" ] || _why="http=$_code"
  grep -qF -- "$_body" "$WORK/r.txt" || _why="$_why answer: $(head -c 200 "$WORK/r.txt" | tr '\n\t' '  ')"
  if [ "$_want" = - ]; then
    [ "$_n" = 0 ] || _why="$_why $_n events: $(grep input_encoding "$LOG" | head -1)"
  else
    [ "$_n" = 1 ] || _why="$_why $_n events"
    grep '"rule":"input_encoding"' "$LOG" | grep '"action":"log"' | grep '"layer":2' | grep -qF "\"reason\":\"$_want\"" \
      || _why="$_why line: $(cat "$LOG")"
    grep -q MARK "$LOG" && _why="$_why the value is in the log"
  fi
  if [ -z "$_why" ]; then record "$_name" PASS "http=$_code events=$_n"; else record "$_name" FAIL "$_why"; fi
}
# path_uri <1 when an event was due> <uri>: the path event of the last req names
# the client's path, not the front controller.
path_uri() {
  [ "$1" = 1 ] || return 0
  if grep '"rule":"input_encoding"' "$LOG" | grep -qF "\"uri\":\"$2\""; then record path-uri PASS "$2"; else record path-uri FAIL "$(cat "$LOG")"; fi
}
row() { req phpinfo - "ROW:$1;" "$U/?info=1"; }

printf 'p=MARK\377' > "$WORK/bad-post"
printf 'p=\303\251\346\274\242' > "$WORK/good-post"
multipart() { printf -- '--CorpusB0\r\nContent-Disposition: form-data; name="p"\r\n\r\n'; printf "$1"; printf '\r\n'; }
{ multipart 'MARK\377'; printf -- '--CorpusB0--\r\n'; } > "$WORK/bad-multipart"
head -c 4096 /dev/urandom > "$WORK/random"; printf '\000\377' >> "$WORK/random"
SHA=$(sha1sum "$WORK/random" | cut -d' ' -f1)
{ multipart 'ok'; printf -- '--CorpusB0\r\nContent-Disposition: form-data; name="f"; filename="a.bin"\r\n\r\n'; cat "$WORK/random"; printf '\r\n--CorpusB0--\r\n'; } > "$WORK/file"
MP='Content-Type: multipart/form-data; boundary=CorpusB0'

# Bad input, on a UTF-8 site. $1 = 1 when Howdah should report it.
bad_utf8() {
  w() { if [ "$1" = 1 ]; then echo "$2"; else echo -; fi; }
  req bad-get "$(w "$1" "GET variable 'q' is not valid utf-8")" 'GET:q=4d41524b8127;' "$U/?q=MARK%81%27"
  req nul-get "$(w "$1" "GET variable 'q' holds a NUL byte")" 'GET:q=4d41524b0078;' "$U/?q=MARK%00x"
  req bad-post "$(w "$1" "POST variable 'p' is not valid utf-8")" 'POST:p=4d41524bff;' --data-binary "@$WORK/bad-post" "$U/"
  req bad-multipart "$(w "$1" "POST variable 'p' is not valid utf-8")" 'POST:p=4d41524bff;' -H "$MP" --data-binary "@$WORK/bad-multipart" "$U/"
  req bad-path "$(w "$1" "request path is not valid utf-8")" 'GET:;' "$U/dir%ff"
  path_uri "$1" /dir%ff
  req three-bad "$(w "$1" "GET variable 'a' is not valid utf-8")" 'GET:a=ff,b=ff;' "$U/dir%ff?a=%ff&b=%ff"
}
# Ordinary input: never an event.
good_utf8() {
  req good-get - 'GET:q=c3a920e6bca220f09f8e84;' "$U/?q=%C3%A9+%E6%BC%A2+%F0%9F%8E%84"
  req good-post - 'POST:p=c3a9e6bca2;' --data-binary "@$WORK/good-post" "$U/"
  req good-path - 'GET:;' "$U/caf%C3%A9/a%20b"
  req bad-cookie - 'GET:;' -b 'c=%ff%00' "$U/"
  req bad-header - 'GET:;' -A "$(printf 'x\377')" "$U/"
  req json-body - 'GET:;' -H 'Content-Type: application/json' --data-binary "$(printf '{"a":"\377"}')" "$U/"
  req random-file - "POST:p=6f6b;FILE:$SHA;" -H "$MP" --data-binary "@$WORK/file" "$U/"
}
# Browsers send a path as UTF-8 whatever the site's charset ($1) is.
gb_paths() {
  req utf8-path - 'GET:;' "$U/%E4%B8%AD"
  req utf8-path-deeper - 'GET:;' "$U/%E4%B8%AD/x"
  req bad-path "request path is not valid $1" 'GET:;' "$U/dir%81'"
  path_uri 1 "/dir%81'"
  req bad-path-and-value "GET variable 'q' is not valid $1" 'GET:q=8127;' "$U/dir%81'?q=%81%27"
}
corpus() {
  _files=$(for f in "$CORPUS"/*.bin; do basename "$f"; done)
  for f in $_files; do req "corpus-$f" - 'POST:' -H "$MP" --data-binary "@$CORPUS/$f" "$U/"; done
  for f in large_form nested_form; do req "corpus-$f" - 'POST:' --data-binary "@$CORPUS/input/$f.urlencoded" "$U/"; done
  _i=0; while read -r q; do [ -n "$q" ] || continue; _i=$((_i+1)); req "corpus-query-$_i" - 'GET:' "$U/?$q"; done < "$CORPUS/input/safe_queries.txt"
}

start without-howdah none UTF-8
bad_utf8 0
start utf-8 fpm UTF-8
row utf-8; bad_utf8 1; good_utf8; corpus
start unset fpm ''
row utf-8; bad_utf8 1

# Nothing is blocked, even where everything else is.
start block-mode fpm UTF-8 'mode = "block"\n[inspect]\nmode = "block"\n'
bad_utf8 1
CODE=403; req with-sql-injection "GET variable 'q' is not valid utf-8" '' "$U/?q=%81%27+OR+1%3D1+--"; CODE=200
if grep -q '"rule":"sql_injection"' "$LOG"; then record both-lines PASS "sql_injection is logged too"; else record both-lines FAIL "$(cat "$LOG")"; fi

start gb18030 fpm gb18030
row gb18030
req good-get - 'GET:q=c4e381308130;' "$U/?q=%C4%E3%81%30%81%30"
req bad-get "GET variable 'q' is not valid gb18030" 'GET:q=4d41524b8127;' "$U/?q=MARK%81%27"
printf 'p=MARK\201\047' > "$WORK/bad-gb"
req bad-post "POST variable 'p' is not valid gb18030" 'POST:p=4d41524b8127;' --data-binary "@$WORK/bad-gb" "$U/"
req nul-get "GET variable 'q' holds a NUL byte" 'GET:q=4d41524b0078;' "$U/?q=MARK%00x"
gb_paths gb18030
start gbk-key fpm UTF-8 '[inspect]\ncharset = "gbk"\n'
row gbk
req good-get - 'GET:q=c4e380;' "$U/?q=%C4%E3%80"
gb_paths gbk
start single-byte fpm UTF-8 '[inspect]\ncharset = "single-byte"\n'
row 'NUL bytes only (single-byte)'
req accent-get - 'GET:q=636166e9;' "$U/?q=caf%E9"
req accent-path - 'GET:;' "$U/caf%E9"
req nul-get "GET variable 'q' holds a NUL byte" 'GET:q=4d41524b0078;' "$U/?q=MARK%00x"
for cs in ISO-8859-1 Windows-1252; do
  start "$cs" fpm "$cs"
  row "NUL bytes only (charset $cs)"
  printf 'p=caf\351' > "$WORK/latin"
  req accent-get - 'GET:q=636166e9;' "$U/?q=caf%E9"
  req accent-post - 'POST:p=636166e9;' --data-binary "@$WORK/latin" "$U/"
  req accent-path - 'GET:;' "$U/caf%E9"
  req nul-get "GET variable 'q' holds a NUL byte" 'GET:q=4d41524b0078;' "$U/?q=MARK%00x"
done

start excepted fpm UTF-8 '[[exceptions]]\nrule = "inspect.input_encoding"\nparam = "q"\nreason = "lab"\n'
req param - 'GET:q=ff;' "$U/?q=%ff"
req other-param "GET variable 'r' is not valid utf-8" 'GET:q=ff,r=ff;' "$U/?q=%ff&r=%ff"
start excepted-client fpm UTF-8 '[[exceptions]]\nrule = "inspect.input_encoding"\nclient_cidr = "127.0.0.1"\nreason = "lab"\n'
req path - 'GET:;' "$U/dir%ff"
start excepted-prefix fpm UTF-8 '[[exceptions]]\nrule = "inspect.input_encoding"\nuri_prefix = "/cb/"\nreason = "lab"\n'
LONG=/cb/$(head -c 520 /dev/zero | tr '\0' a)
req encoded-after-the-log-limit "request path is not valid utf-8" 'GET:;' "$U$LONG%ff"
path_uri 1 "$(printf %s "$LONG" | head -c 512)"
start key-off fpm UTF-8 '[inspect]\nencoding = "off"\n'
row off; bad_utf8 0
start mode-off fpm UTF-8 'mode = "off"\n'
row off; bad_utf8 0

start cli-server cli UTF-8
row utf-8; bad_utf8 1; good_utf8
stop

SET=all
if grep -q panic "$WORK/php.err" "$WORK/cli.out" "$WORK/fpm.out" /out/fpm.err 2>/dev/null; then record no-panic FAIL "a panic was caught"; else record no-panic PASS "no panic note in any log"; fi
if grep -q 'exited on signal' /out/fpm.err; then record no-crash FAIL "$(grep 'exited on signal' /out/fpm.err | head -1)"; else record no-crash PASS "no fpm worker died from a signal"; fi
