#!/bin/sh
# In-container half of the no_new_privs lab (see no_new_privs.sh). Runs on
# php-fpm or php-cgi with one worker; for mod_php it takes the server functions
# and the extra rows from no_new_privs_apache_container.sh.
#
# suid-id (root, 4755) and sgid-id (group nnpgrp, 2755) are copies of `id`. Each is
# started with exec, popen, proc_open and backticks.
#
#   control    key off: suid-id reports euid=0 and sgid-id the group; sudo works.
#   on         key on: neither does, sudo refuses; also in mode = detect.
#   workers    the worker keeps its own user; ping and plain programs work.
#   master     the parent process stays clean, the worker has the flag (mod_php:
#              both have it).
#   log-hook   a [log] exec program still runs, and has the flag too.
#   reload, turn-off   see the server's own part below.
#   preload    PHP 7.4+, php-fpm and php-cgi: opcache.preload runs a request in the
#              parent process. The parent must stay clean and the workers covered.
#              FPM: with a non-root master (preload) and with a root master and
#              opcache.preload_user (preload-root).
#   plain-cgi  php-cgi with one process per request: covered, a refused mail warns, and
#              the startup line about the mail program is not written each time.
#   mode-off, invalid-config, cli   the flag is not set.
#   failed     the kernel does not know the call (faked with a preloaded prctl):
#              one line in PHP's error log per process, and the page is served.
#   outside    the container already has the flag (second container).
#
# Arg 1: main | outside. Arg 2: cargo feature. Arg 3: fpm | cgi | apache.
set -u
SCENARIO="${1:-main}"
FEATURE="${2:-php8}"
SAPI="${3:-fpm}"
WORK=/work; APP=$WORK/app; RUNAS=nnplab
LOG=$WORK/events.log; ERR=$WORK/php.err; TOML=$WORK/h.toml
[ "$SAPI" = apache ] && { APP=/var/www/html; RUNAS=www-data; }
mkdir -p "$WORK" "$APP"; chmod 777 "$WORK"
VER=$(php -n -r 'echo PHP_VERSION;')
FAILS=0
pass() { echo "PASS [$VER $SAPI] $1"; }
fail() { echo "FAIL [$VER $SAPI] $1"; FAILS=$((FAILS+1)); }
# is <label> <got> <want>: equal. has <label> <text> <part>.
is()    { if [ "$2" = "$3" ]; then pass "$1: $2"; else fail "$1: '$2', want '$3'"; fi; }
has()   { case "$2" in *"$3"*) pass "$1: has '$3'" ;; *) fail "$1: '$2' lacks '$3'" ;; esac; }

if [ "$SCENARIO" = main ]; then
  export CARGO_TARGET_DIR=/tmp/t
  cd /src || exit 1
  if ! cargo build -p howdah-ext --features "$FEATURE" --release > "$WORK/build.log" 2>&1; then
    tail -30 "$WORK/build.log"; fail "build"; exit 1
  fi
  cp /tmp/t/release/libhowdah_ext.so /so/howdah.so
fi

# ------------------------------------------------------------------ fixtures
useradd nnplab 2>/dev/null; groupadd nnpgrp
cp "$(command -v id)" /usr/local/bin/suid-id; cp "$(command -v id)" /usr/local/bin/sgid-id
chmod 4755 /usr/local/bin/suid-id
chgrp nnpgrp /usr/local/bin/sgid-id; chmod 2755 /usr/local/bin/sgid-id
printf 'Defaults !requiretty\nALL ALL=(root) NOPASSWD: %s\n' "$(command -v id)" > /etc/sudoers.d/nnp
chmod 440 /etc/sudoers.d/nnp
printf '#!/bin/sh\ngrep NoNewPrivs /proc/self/status > %s/hook.ran\n' "$WORK" > /usr/bin/nnp-hook
chmod 755 /usr/bin/nnp-hook

cat > "$APP/t.php" <<'PHP'
<?php
function run($fn, $cmd) {
    switch ($fn) {
    case 'exec': exec($cmd, $o); return implode(' ', $o);
    case 'popen': $h = popen($cmd, 'r'); $s = stream_get_contents($h); pclose($h); return trim($s);
    case 'proc_open':
        $h = proc_open($cmd, array(1 => array('pipe', 'w')), $p);
        $s = stream_get_contents($p[1]); fclose($p[1]); proc_close($h); return trim($s);
    case 'backticks': return trim((string) `$cmd`);
    }
}
switch (isset($_GET['c']) ? $_GET['c'] : '') {
case 'ping': echo 'PONG'; break;
case 'pid': echo getmypid(); break;
case 'preloaded': echo function_exists('nnp_preloaded') ? 'yes' : 'no'; break;
case 'ids':
    foreach (array('exec', 'popen', 'proc_open', 'backticks') as $fn) {
        foreach (array('suid-id', 'sgid-id') as $p) { echo "$fn $p ", run($fn, "/usr/local/bin/$p"), "\n"; }
    }
    break;
case 'sudo': echo run('exec', 'sudo -n ' . trim(run('exec', 'command -v id')) . ' 2>&1'); break;
case 'mail': echo var_export(mail('a@example.invalid', 's', 'b'), true); break;
case 'user': echo run('exec', 'id -un'); break;
case 'plain': echo run('exec', 'echo abc | tr a-c x-z'); break;
case 'icmp': echo run('exec', 'ping -c 1 -w 5 127.0.0.1 2>&1'); break;
case 'event': echo putenv('OUTPUT_CHARSET=UTF-8') ? 'set' : 'refused'; break;
case 'row':
    ob_start(); phpinfo(INFO_MODULES); $h = strip_tags(str_replace('</td><td', '</td> => <td', ob_get_clean()));
    echo preg_match('/No new privileges \(no_new_privs\)\s*=>\s*(.*)/', $h, $m) ? trim($m[1]) : 'no row'; break;
}
PHP

SCAN=$(php -n -r 'echo PHP_CONFIG_FILE_SCAN_DIR;')
mkdir -p "$SCAN"
printf 'extension=/so/howdah.so\nhowdah.config=%s\nhowdah.log=%s\nlog_errors=1\nerror_log=%s\n' \
  "$TOML" "$LOG" "$ERR" > "$SCAN/zz-howdah.ini"

PHPID=$(php -n -r 'echo PHP_VERSION_ID;')
echo '<?php function nnp_preloaded() {}' > "$APP/pre.php"
# preload [ini line]: switch opcache.preload on for the next start.
preload() {
  { php -n -m | grep -qi opcache || echo zend_extension=opcache
    printf 'opcache.enable=1\nopcache.preload=%s\n%s\n' "$APP/pre.php" "${1:-}"; } > "$SCAN/zz-preload.ini"
}
preload_off() { rm -f "$SCAN/zz-preload.ini"; }

# conf <toml>: the config for the next start or reload.
conf() { printf '%b' "$1" > "$TOML"; }
# start [LD_PRELOAD library]: with empty logs.
start() {
  stop
  : > "$LOG"; : > "$ERR"; chmod 666 "$LOG" "$ERR"
  launch "${1:-}"
  wait_up
}
wait_for() { # wait_for <what> <command...>
  _what=$1; shift; _j=0
  until "$@"; do
    _j=$((_j+1))
    if [ "$_j" -gt 100 ]; then fail "$_what"; cat "$WORK"/*.out "$ERR"; exit 1; fi
    sleep 0.1
  done
}
wait_up() { wait_for "the server did not start" up; }
flag_of() { sed -n 's/^NoNewPrivs:[[:space:]]*//p' "/proc/$1/status"; }

# rights <label> yes|no: do the copies of id gain rights, for all four functions?
rights() {
  _o=$(get ids)
  _n=$(echo "$_o" | grep -c ' uid=[1-9]')
  _u=$(echo "$_o" | grep -c ' suid-id .*euid=0(root)')
  _g=$(echo "$_o" | grep -c ' sgid-id .*(nnpgrp)')
  if [ "$2" = yes ]; then _w="8 4 4"; else _w="8 0 0"; fi
  if [ "$_n $_u $_g" = "$_w" ]; then pass "$1: 8 programs ran, $_u gained root, $_g the group"
  else fail "$1: ran, root, group = $_n $_u $_g, want $_w: $_o"; fi
}
# state <label> <flag> <row>: what the kernel and phpinfo say in the worker.
state() { is "$1, worker flag" "$(flag_of "$(get pid)")" "$2"; is "$1, phpinfo" "$(get row)" "$3"; }

if [ "$SAPI" = apache ]; then
  # shellcheck source=lab/integration/no_new_privs_apache_container.sh
  . /src/lab/integration/no_new_privs_apache_container.sh
else
  # A FastCGI GET of t.php?c=<argv[1]>; prints the body (not every image has cgi-fcgi).
  cat > "$WORK/get.php" <<'PHP'
<?php
$f = @stream_socket_client('tcp://127.0.0.1:9000', $e, $m, 5) or exit(1);
stream_set_timeout($f, 20);
$q = 'c=' . $argv[1];
$params = '';
foreach (array('SCRIPT_FILENAME' => '/work/app/t.php', 'SCRIPT_NAME' => '/t.php', 'REQUEST_URI' => "/t.php?$q",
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
  get() { php -n "$WORK/get.php" "$1"; }
  up() { [ "$(get ping 2>/dev/null)" = PONG ]; }
  MASTER_FLAG=0
  cat > "$WORK/fpm.conf" <<CONF
[global]
error_log = $WORK/fpm.out
daemonize = no
[www]
user = nnplab
group = nnplab
listen = 127.0.0.1:9000
pm = static
pm.max_children = 1
CONF
  if [ "$SAPI" = fpm ]; then
    FPM_AS=""
    launch() { LD_PRELOAD="$1" $FPM_AS php-fpm -F -y "$WORK/fpm.conf" > "$WORK/start.out" 2>&1 & }
    master() { pgrep -o -x php-fpm; }
    stop() { pkill -o -x php-fpm; wait; }
  else
    CHILDREN=1
    # As the site's user, with one child. Not through sudo, which fails in the second container.
    launch() {
      chroot --userspec=nnplab / env PHP_FCGI_CHILDREN=$CHILDREN LD_PRELOAD="$1" php-cgi -b 127.0.0.1:9000 > "$WORK/start.out" 2>&1 &
    }
    master() { pgrep -o -x php-cgi; }
    stop() { pkill -o -x php-cgi; wait; }
  fi
  # preload_row <label>: key on and opcache.preload set.
  preload_row() {
    conf 'no_new_privs = true\n'; start
    is "$1, preloaded" "$(get preloaded)" yes
    rights "$1, key on" no; state "$1, key on" 1 on
    [ "${CHILDREN:-1}" = 0 ] || is "$1, master flag" "$(flag_of "$(master)")" 0
    [ "$SAPI" = fpm ] || return 0
    conf ''; reload
    is "$1, key removed and reloaded, master flag" "$(flag_of "$(master)")" 0
    rights "$1, key removed and reloaded" yes; state "$1, key removed and reloaded" 0 off
  }
  preload_rows() {
    [ "$PHPID" -ge 70400 ] || return 0
    echo "-- preload"
    if [ "$SAPI" = fpm ]; then
      preload; FPM_AS="chroot --userspec=nnplab /"; chmod 666 "$WORK/fpm.out"
      preload_row preload
      stop; preload opcache.preload_user=nnplab; FPM_AS=""
      preload_row preload-root
    else
      preload; preload_row "preload, one child"
      CHILDREN=0; preload_row "preload, no children"; CHILDREN=1
    fi
    stop; preload_off
  }
  # once <request>: php-cgi as a web server starts it for plain CGI.
  once() {
    chroot --userspec=nnplab / env GATEWAY_INTERFACE=CGI/1.1 REQUEST_METHOD=GET QUERY_STRING="c=$1" REDIRECT_STATUS=200 \
      SCRIPT_FILENAME="$APP/t.php" php-cgi -d sendmail_path="$WORK/suid-mail" 2>/dev/null | tail -n 1
  }
  cgi_rows() {
    echo "-- plain-cgi"
    stop
    printf '#!/bin/sh\ncat > /dev/null\n' > "$WORK/suid-mail"; chmod 4755 "$WORK/suid-mail"
    conf 'no_new_privs = true\n'; : > "$ERR"
    is "plain-cgi, phpinfo" "$(once row)" on
    is "plain-cgi, mail" "$(once mail)" false
    is "plain-cgi, the mail call warns" "$(grep -c 'mail(): not sent' "$ERR")" 1
    is "plain-cgi, no startup line per request" "$(grep -c 'no_new_privs is on and' "$ERR")" 0
    : > "$ERR"
    php-cgi -d sendmail_path="$WORK/suid-mail" -b 127.0.0.1:9000 > /dev/null 2>&1 &
    wait_up; stop
    is "FastCGI, one startup line" "$(grep -c 'no_new_privs is on and' "$ERR")" 1
  }
  server_rows() {
    preload_rows
    [ "$SAPI" = cgi ] && cgi_rows
    [ "$SAPI" = fpm ] || return 0
    conf 'no_new_privs = true\n'
    has "php-fpm -i" "$(php-fpm -i)" 'No new privileges (no_new_privs) => on'
    echo "-- reload, turn-off"
    conf 'no_new_privs = true\n'; start
    reload; rights "reload, key on" no; state "reload, key on" 1 on
    conf ''; reload
    rights "turn-off, after a reload" yes; state "turn-off, after a reload" 0 off
    conf 'no_new_privs = true\n'; reload
    rights "turned on by a reload" no
  }
  reload() {
    _p=$(get pid); kill -USR2 "$(master)"
    wait_for "the reload did not replace the worker" replaced
  }
  outside_reload() { [ "$SAPI" = fpm ] && reload; }
fi
replaced() { _q=$(get pid 2>/dev/null); [ -n "$_q" ] && [ "$_q" != "$_p" ]; }
trap 'stop > /dev/null 2>&1' EXIT

if [ "$SCENARIO" = outside ]; then
  is "outside: this container has the flag" "$(flag_of self)" 1
  conf 'no_new_privs = true\n'; start
  rights "outside, key on" no; state "outside, key on" 1 "on (set outside Howdah)"
  if outside_reload; then state "outside, key on, after a reload" 1 "on (set outside Howdah)"; fi
  conf ''; start
  state "outside, key off" 1 "on (set outside Howdah)"
  echo "== [$VER $SAPI] no_new_privs outside: $FAILS FAIL =="
  [ "$FAILS" = 0 ]; exit
fi

# ---------------------------------------------------------------------- rows
is "this container starts without the flag" "$(flag_of self)" 0
echo "-- control"
conf ''; start
rights control yes; state control 0 off
has "control, sudo" "$(get sudo)" 'uid=0(root)'
is "control, master flag" "$(flag_of "$(master)")" 0

echo "-- on"
conf 'no_new_privs = true\n'; start
rights on no; state on 1 on
_s=$(get sudo)
case "$_s" in *'uid=0'*|'') fail "on, sudo: '$_s'" ;; *) pass "on, sudo refused: $_s" ;; esac
is "on, master flag" "$(flag_of "$(master)")" "$MASTER_FLAG"
is "workers, user" "$(get user)" "$RUNAS"
is "workers, plain program" "$(get plain)" xyz
has "workers, ping" "$(get icmp)" ' 0% packet loss'
is "on, PHP's error log says nothing" "$(grep -c no_new_privs "$ERR")" 0

conf 'mode = "detect"\nno_new_privs = true\n'; start
rights "mode = detect" no; state "mode = detect" 1 on

echo "-- log-hook"
conf 'no_new_privs = true\n[log]\nexec = "/usr/bin/nnp-hook"\n'; start
is "log-hook, the event's own call" "$(get event)" set
hook_ran() { [ -s "$WORK/hook.ran" ]; }
wait_for "log-hook: the program did not run" hook_ran
has "log-hook, ran with the flag" "$(cat "$WORK/hook.ran")" 1

server_rows

echo "-- not set"
conf 'mode = "off"\nno_new_privs = true\n'; start
rights mode-off yes; state mode-off 0 "off (mode = off)"
conf 'mode = "off"\n'; start
state "mode-off, key off" 0 off
conf 'no_new_privs = true\nno_such_key = 1\n'; start
rights invalid-config yes; state invalid-config 0 off
has "invalid-config, reported" "$(cat "$ERR")" 'is invalid'
stop
conf 'no_new_privs = true\n'
has cli "$(php --ri howdah)" 'No new privileges (no_new_privs) => off (not a web SAPI)'
has "cli, suid-id" "$(sudo -u nnplab php -r 'echo exec("/usr/local/bin/suid-id");')" 'euid=0(root)'

echo "-- failed"
cat > "$WORK/old.c" <<'C'
/* prctl as Linux before 3.5 answers it: EINVAL for PR_SET/GET_NO_NEW_PRIVS. PHP
 * can load extensions with RTLD_DEEPBIND, which would hide it from howdah.so. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdarg.h>
#include <sys/syscall.h>
#include <unistd.h>
int prctl(int op, ...) {
    unsigned long a[4]; int i; va_list v;
    if (op == 38 || op == 39) { errno = EINVAL; return -1; }
    va_start(v, op); for (i = 0; i < 4; i++) { a[i] = va_arg(v, unsigned long); } va_end(v);
    return (int)syscall(SYS_prctl, op, a[0], a[1], a[2], a[3]);
}
void *dlopen(const char *file, int mode) {
    void *(*real)(const char *, int) = (void *(*)(const char *, int))dlsym(RTLD_NEXT, "dlopen");
    return real(file, mode & ~RTLD_DEEPBIND);
}
C
gcc -shared -fPIC -o "$WORK/old.so" "$WORK/old.c" -ldl || fail "old.so"
start "$WORK/old.so"
is "failed, page served" "$(get plain)" xyz
state failed 0 FAILED
is "failed, lines in PHP's error log" \
  "$(grep -c 'howdah: no_new_privs could not be set: Invalid argument$' "$ERR")" 1

echo "== [$VER $SAPI] no_new_privs: $FAILS FAIL =="
[ "$FAILS" = 0 ]
