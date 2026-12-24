#!/bin/sh
# In-container half of the temp-file cleanup lab (see temp_files.sh): one PHP
# worker (php-fpm behind the nginx sidecar, or Apache mod_php prefork with one
# child) with upload_tmp_dir pointing at an empty directory.
#
# Every row checks that the script ran with the uploads on disk before it looks
# at what is left, so a refused or lost request cannot pass.
#
#   control  oom_exit = false: PHP's own fatal, PHP cleans up, 0 files left.
#   leak     two uploads, then out-of-memory: worker replaced, 0 left.
#   moved    move_uploaded_file() elsewhere first: the moved file is unchanged.
#   renamed  moved to a new name inside upload_tmp_dir: the renamed file stays.
#   recycle  recycle_on_fatal, upload then an uncaught Error (7.0+): 0 left.
#   many     70 uploads, then out-of-memory: exactly 6 left (the table holds 64).
#   startup-fail-php, startup-fail (php-fpm only): a file part, then a field
#            that runs PHP out of memory while it is still parsing the body.
#            Request startup fails and php-fpm shuts the module down and exits.
#            Without Howdah the upload is left on disk; with it (oom_exit =
#            false, so only MSHUTDOWN can act) 0 files are left.
#   kept-in-place-php, kept-in-place (php-fpm only): the script keeps the upload
#            with move_uploaded_file($tmp, $tmp), then pm.max_requests retires
#            the worker. MSHUTDOWN runs and the file must still be there.
#   kept-then-oom (php-fpm only): the same kept upload, then a plain GET on the
#            same worker runs out of memory. Howdah ends the worker for the GET
#            and must not remove the earlier request's file.
#   log-created  not about uploads, but this lab has both servers and a way to end
#            a worker: with no log file yet, in a directory the worker's user
#            owns, the worker creates the file (docs/config.md). An ordinary event
#            and then a worker-ending one both land in it.
#   log-rotated  the log is renamed while the server runs, as logrotate does: the
#            next worker-ending event is in the new file, not in the renamed one.
#   log-fallback  the worker's user cannot open the log file: a worker-ending event
#            still reaches it through the descriptor opened at startup.
#
# Args: $1 cargo feature (php5|php7|php8); $2 results TSV; $3 fpm|apache.
# Rows: phpver <TAB> sapi <TAB> scenario <TAB> PASS|FAIL|SKIP <TAB> detail
set -u
FEATURE="$1"
RESULTS="$2"
MODE="$3"
WORK=/work; LOG=$WORK/events.log; MARK=$WORK/marker/ran
UP=$WORK/up; KEPT=$WORK/kept; FILES=$WORK/files; OUT=/out
if [ "$MODE" = apache ]; then S=apache; APP=/var/www/html; URL=http://127.0.0.1
else S=fpm-nginx; APP=$WORK/app; URL=http://127.0.0.1:8080; fi
mkdir -p "$APP" "$WORK/marker" "$UP" "$KEPT" "$FILES"
: > "$LOG"; : > "$RESULTS"
chmod 755 "$WORK"; chmod 777 "$WORK/marker" "$UP" "$KEPT"; chmod 666 "$LOG"
PHPVER=$(php -r 'echo PHP_VERSION;' 2>/dev/null || echo unknown)
record() { printf '%s\t%s\t%s\t%s\t%s\n' "$PHPVER" "$S" "$1" "$2" "$3" >> "$RESULTS"; echo "  [$PHPVER $S] $1 $2: $3" >&2; }

echo "== [$PHPVER] building howdah-ext ($FEATURE) ==" >&2
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/t}"
cd /src
if ! cargo build -p howdah-ext --features "$FEATURE" --release 2>"$WORK/build.err"; then
  tail -12 "$WORK/build.err" >&2; record build FAIL "cargo build failed"; exit 1
fi
cp "$CARGO_TARGET_DIR/release/libhowdah_ext.so" "$WORK/howdah.so"

cat > "$APP/index.php" <<'PHP'
<?php echo "OK pid=", getmypid(), "\n";
PHP
cat > "$APP/up.php" <<'PHP'
<?php
$dir = ini_get('upload_tmp_dir');
// Proof for the lab that the uploads were on disk when the script ran.
file_put_contents('/work/marker/ran', (string) count(glob($dir . '/*')));
$do = isset($_GET['do']) ? $_GET['do'] : '';
if ($do === 'moved') { move_uploaded_file($_FILES['f1']['tmp_name'], '/work/kept/moved'); }
if ($do === 'renamed') { move_uploaded_file($_FILES['f1']['tmp_name'], $dir . '/renamed'); }
if ($do === 'kept') {
    $tmp = $_FILES['f1']['tmp_name'];
    if (move_uploaded_file($tmp, $tmp)) { echo "KEPT pid=", getmypid(), "\n"; }
    exit;
}
if ($do === 'error') { throw new Error('uncaught for the lab'); }
$a = array(); while (true) { $a[] = str_repeat('x', 1048576); }
PHP
cat > "$APP/info.php" <<'PHP'
<?php ob_start(); phpinfo(INFO_MODULES); $h = ob_get_clean();
if (preg_match('/OOM backstop[^<]*<\/td>\s*<td[^>]*>([^<]*)/', $h, $m)) echo "OOMROW:", trim($m[1]);
else echo "OOMROW:MISSING";
PHP
i=1; while [ "$i" -le 70 ]; do echo "upload $i for the temp-file lab" > "$FILES/f$i"; i=$((i+1)); done

# Howdah's own count limits sit well above the 70-file row, so the request
# reaches the script.
limits() { printf '[limits]\nmax_files = 500\nmax_parts = 5000\n'; }
limits > "$WORK/default.toml"
{ echo 'oom_exit = false'; limits; } > "$WORK/oomoff.toml"
{ echo 'recycle_on_fatal = true'; limits; } > "$WORK/recycle.toml"
# The memory-estimate rule refuses this body even under detect, so it is off:
# PHP, not Howdah, must be what stops the startup-fail request.
{ echo 'oom_exit = false'; limits; printf '[rules]\nparse_memory_estimate = "off"\n'; } > "$WORK/startup.toml"

# ---- the server ---------------------------------------------------------------
INI="memory_limit=32M display_errors=0 log_errors=1 max_file_uploads=100 upload_tmp_dir=$UP
error_log=$WORK/php.err post_max_size=64M
extension=$WORK/howdah.so howdah.log=$LOG"
FPMPID=""
: > "$WORK/fpm.out"; : > "$WORK/ap.err"
if [ "$MODE" = apache ]; then
  CONFD=$(php -r 'echo PHP_CONFIG_FILE_SCAN_DIR;'); [ -z "$CONFD" ] && CONFD=/usr/local/etc/php/conf.d
  mkdir -p "$CONFD"
  # One child, so getmypid() names the worker as it does with one fpm worker.
  MPMCONF=/etc/apache2/conf-enabled/zz-temp.conf
  [ -d /etc/apache2/conf-enabled ] || MPMCONF=/etc/apache2/apache2.conf
  cat >> "$MPMCONF" <<'CONF'
KeepAlive Off
<IfModule mpm_prefork_module>
  StartServers 1
  MinSpareServers 1
  MaxSpareServers 1
  ServerLimit 1
  MaxRequestWorkers 1
  MaxConnectionsPerChild 0
</IfModule>
CONF
  sed -i "s#^ErrorLog .*#ErrorLog $OUT/apache.err#" /etc/apache2/apache2.conf 2>/dev/null || true
fi

wait_up() {
  _j=0
  while [ "$(curl -s -m 2 -o /dev/null -w '%{http_code}' "$URL/" 2>/dev/null)" != 200 ]; do
    _j=$((_j+1)); [ "$_j" -gt 100 ] && return 1; sleep 0.1
  done
}
server_start() { # $1 = howdah.config, or "none" to run without Howdah
  if [ "$MODE" = apache ]; then
    { for kv in $INI; do echo "$kv"; done; echo "howdah.config=$1"; } > "$CONFD/zz-howdah.ini"
    apache2ctl start 2>"$WORK/ap.err"
  else
    cat > "$WORK/fpm.conf" <<CONF
[global]
error_log = $OUT/fpm.err
daemonize = no
[www]
user = ${FPM_USER:-root}
group = ${FPM_USER:-root}
listen = 127.0.0.1:9000
pm = static
pm.max_children = 1
pm.max_requests = ${MAX_REQUESTS:-0}
catch_workers_output = yes
CONF
    _d=""
    for kv in $INI howdah.config="$1"; do
      case "$1:$kv" in none:extension=*|none:howdah.*) ;; *) _d="$_d -d $kv" ;; esac
    done
    # shellcheck disable=SC2086
    php-fpm -R -F -y "$WORK/fpm.conf" $_d > "$WORK/fpm.out" 2>&1 &
    FPMPID=$!
  fi
  wait_up || { record server FAIL "never answered 200 with $1"; cat "$WORK/fpm.out" "$WORK/ap.err" >&2; exit 1; }
}
server_stop() {
  if [ "$MODE" = apache ]; then
    apache2ctl stop 2>/dev/null
    _j=0; while curl -s -m 1 -o /dev/null "$URL/" 2>/dev/null; do _j=$((_j+1)); [ "$_j" -gt 60 ] && break; sleep 0.1; done
  else
    [ -n "$FPMPID" ] && kill "$FPMPID" 2>/dev/null; wait "$FPMPID" 2>/dev/null; FPMPID=""
  fi
}

B="$WORK/resp.txt"
get()     { curl -s -m 30 -o "$B" -w '%{http_code}' "$URL$1" 2>/dev/null || echo 000; }
pid_now() { _p=""; _k=0; while [ -z "$_p" ] && [ "$_k" -lt 50 ]; do get / >/dev/null; _p=$(sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p' "$B" | head -1); [ -z "$_p" ] && sleep 0.1; _k=$((_k+1)); done; echo "$_p"; }
has()     { grep -q "$1" "$LOG"; }

# send <do> <file count>: upload to up.php, then set CODE, P0, P1, SEEN, LEFT.
# The follow-up request inside pid_now is answered only once the single worker
# is done with (or has replaced the one that served) the upload.
send() {
  _do="$1"; _n="$2"
  rm -rf "${UP:?}"/* "${KEPT:?}"/* "${MARK:?}"; : > "$LOG"
  set --
  _i=1; while [ "$_i" -le "$_n" ]; do set -- "$@" -F "f$_i=@$FILES/f$_i"; _i=$((_i+1)); done
  P0=$(pid_now)
  CODE=$(curl -s -m 60 -o "$B" -w '%{http_code}' "$@" "$URL/up.php?do=$_do" 2>/dev/null)
  P1=$(pid_now)
  SEEN=$(cat "$MARK" 2>/dev/null || echo none)
  LEFT=$(ls -A "$UP" | wc -l | tr -d ' ')
}
detail() { echo "http=$CODE pid=$P0->$P1 uploads_in_script=$SEEN files_left=$LEFT log=$(tr -d '\n' < "$LOG" | head -c 160)"; }
replaced() { [ -n "$P0" ] && [ -n "$P1" ] && [ "$P1" != "$P0" ]; }
# The worker was ended for running out of memory, with <n> uploads held.
ended_oom() { [ "$SEEN" = "$1" ] && has '"rule":"out_of_memory"' && replaced; }
check() { # name, condition
  if eval "$2"; then record "$1" PASS "$(detail)"; else record "$1" FAIL "$(detail)"; fi
}

# ---- rows ---------------------------------------------------------------------
VERSION_ROW=$(php -d extension="$WORK/howdah.so" --ri howdah | grep '^Version => ')
if [ -z "$VERSION_ROW" ]; then record loaded FAIL "php --ri howdah shows no version"; exit 1; fi

server_start "$WORK/default.toml"
get /info.php >/dev/null
case "$(cat "$B")" in
  "OOMROW:armed"*) record loaded PASS "$VERSION_ROW; $(cat "$B")" ;;
  *) record loaded FAIL "server phpinfo: $(head -c 120 "$B")" ;;
esac

send leak 2
check leak 'ended_oom 2 && [ "$LEFT" = 0 ]'
send moved 1
check moved 'ended_oom 1 && [ "$LEFT" = 0 ] && cmp -s "$KEPT/moved" "$FILES/f1"'
send renamed 1
check renamed 'ended_oom 1 && [ "$LEFT" = 1 ] && cmp -s "$UP/renamed" "$FILES/f1"'
send many 70
check many 'ended_oom 70 && [ "$LEFT" = 6 ]'
server_stop

server_start "$WORK/oomoff.toml"
send control 2
check control '[ "$SEEN" = 2 ] && [ "$LEFT" = 0 ] && [ "$P1" = "$P0" ] && ! has "\"rule\":\"out_of_memory\""'
server_stop

if [ "$FEATURE" = php5 ]; then
  record recycle SKIP "no Error class before PHP 7.0"
else
  server_start "$WORK/recycle.toml"
  send error 2
  check recycle '[ "$SEEN" = 2 ] && has "\"rule\":\"fatal_recycle\"" && replaced && [ "$LEFT" = 0 ]'
  server_stop
fi
# mod_php does not shut the module down when request startup fails, so this is
# php-fpm only.
if [ "$MODE" = fpm ]; then
  # A field bigger than memory_limit, after the file part.
  head -c 40000000 /dev/zero | tr '\0' a > "$FILES/big"
  startup_send() {
    rm -rf "${UP:?}"/* "${MARK:?}"; : > "$LOG"; : > "$WORK/php.err"
    P0=$(pid_now)
    CODE=$(curl -s -m 60 -o "$B" -w '%{http_code}' -F "f1=@$FILES/f1" -F "big=<$FILES/big" "$URL/up.php" 2>/dev/null)
    P1=$(pid_now)
    SEEN=$(cat "$MARK" 2>/dev/null || echo none)
    LEFT=$(ls -A "$UP" | wc -l | tr -d ' ')
  }
  # PHP ran out of memory before the script, and the worker is gone.
  failed_startup() { [ "$SEEN" = none ] && grep -q 'Allowed memory size' "$WORK/php.err" && replaced; }

  server_start none
  startup_send
  check startup-fail-php 'failed_startup && [ "$LEFT" = 1 ]'
  server_stop

  server_start "$WORK/startup.toml"
  startup_send
  check startup-fail 'failed_startup && [ "$LEFT" = 0 ] && ! has "\"action\":\"block\""'
  server_stop

  # P0 is the worker that took the upload. It serves at most one more request
  # before pm.max_requests = 2 retires it, and a GET leaves Howdah's table as it
  # was. P1 answers only after the retired worker has finished shutting down.
  kept_send() {
    rm -rf "${UP:?}"/* "${MARK:?}"; : > "$LOG"
    CODE=$(curl -s -m 60 -o "$B" -w '%{http_code}' -F "f1=@$FILES/f1" "$URL/up.php?do=kept" 2>/dev/null)
    P0=$(sed -n 's/^KEPT pid=\([0-9][0-9]*\).*/\1/p' "$B")
    SEEN=$(cat "$MARK" 2>/dev/null || echo none)
    get / >/dev/null; get / >/dev/null
    P1=$(pid_now)
    LEFT=$(ls -A "$UP" | wc -l | tr -d ' ')
  }
  kept() { [ "$SEEN" = 1 ] && replaced && [ "$LEFT" = 1 ] && cmp -s "$UP"/* "$FILES/f1"; }

  MAX_REQUESTS=2
  server_start none
  kept_send
  check kept-in-place-php kept
  server_stop

  server_start "$WORK/default.toml"
  kept_send
  check kept-in-place kept
  server_stop
  MAX_REQUESTS=0

  # A GET never reaches the multipart hook, so this shows that the table is
  # cleared for every request.
  server_start "$WORK/default.toml"
  rm -rf "${UP:?}"/*
  curl -s -m 60 -o "$B" -F "f1=@$FILES/f1" "$URL/up.php?do=kept" 2>/dev/null
  P0=$(sed -n 's/^KEPT pid=\([0-9][0-9]*\).*/\1/p' "$B")
  : > "$LOG"; rm -f "${MARK:?}"
  CODE=$(get /up.php)
  P1=$(pid_now)
  SEEN=$(cat "$MARK" 2>/dev/null || echo none)
  LEFT=$(ls -A "$UP" | wc -l | tr -d ' ')
  check kept-then-oom 'ended_oom 1 && [ "$LEFT" = 1 ] && cmp -s "$UP"/* "$FILES/f1"'
  server_stop
fi

LOGD=$WORK/logd; mkdir -p "$LOGD"; chown www-data "$LOGD"; chmod 750 "$LOGD"
rm -rf "${UP:?}"/* "${MARK:?}"
INI_DEFAULT=$INI; INI=$(echo "$INI" | sed "s#howdah.log=.*#howdah.log=$LOGD/events.log#")
FPM_USER=www-data
server_start "$WORK/default.toml"
P0=$(pid_now)
curl -s -m 10 -o "$B" -F "__howdah_selftest__=1" "$URL/index.php" 2>/dev/null
OWNER=$(stat -c %U "$LOGD/events.log" 2>/dev/null || echo none)
FIRST=$(grep -c '"rule":"self_test"' "$LOGD/events.log" 2>/dev/null)
CODE=$(get /up.php)
P1=$(pid_now)
SECOND=$(grep -c '"rule":"out_of_memory"' "$LOGD/events.log" 2>/dev/null)
D="owner=$OWNER self_test_lines=$FIRST out_of_memory_lines=$SECOND http=$CODE pid=$P0->$P1"
if [ "$OWNER" = www-data ] && [ "$FIRST" = 1 ] && [ "$SECOND" = 1 ] && replaced; then record log-created PASS "$D"; else record log-created FAIL "$D"; fi
server_stop

ooms() { grep -c '"rule":"out_of_memory"' "$1" 2>/dev/null || true; }
# A fresh server, so that the file exists when it starts.
rm -f "$LOGD"/*; install -o www-data -m 640 /dev/null "$LOGD/events.log"
server_start "$WORK/default.toml"
P0=$(pid_now)
mv "$LOGD/events.log" "$LOGD/events.log.1"
CODE=$(get /up.php)
P1=$(pid_now)
OLD=$(ooms "$LOGD/events.log.1"); NEW=$(ooms "$LOGD/events.log")
D="old_file_lines=$OLD new_file_lines=${NEW:-no file} http=$CODE pid=$P0->$P1"
if [ "$OLD" = 0 ] && [ "$NEW" = 1 ] && replaced; then record log-rotated PASS "$D"; else record log-rotated FAIL "$D"; fi
server_stop

rm -f "$LOGD"/*; install -o root -m 600 /dev/null "$LOGD/events.log"
server_start "$WORK/default.toml"
P0=$(pid_now)
CODE=$(get /up.php)
P1=$(pid_now)
NEW=$(ooms "$LOGD/events.log")
D="owner=$(stat -c %U:%a "$LOGD/events.log") lines=$NEW http=$CODE pid=$P0->$P1"
if [ "$NEW" = 1 ] && replaced; then record log-fallback PASS "$D"; else record log-fallback FAIL "$D"; fi
server_stop
INI=$INI_DEFAULT; FPM_USER=root
echo "== [$PHPVER] $S rows done ==" >&2
