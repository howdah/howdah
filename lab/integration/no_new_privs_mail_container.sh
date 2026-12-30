#!/bin/sh
# In-container half of the no_new_privs mail lab (see no_new_privs_mail.sh). One
# worker process per pool, no network. Each request may take 10 s at most.
#
#   control    key off: the mail program accepts mail(), mb_send_mail() and
#              error_log() type 1; msmtp too.
#   on         key on: they return false in under 1 s with one PHP warning that
#              names the program, nothing is sent, no mail process is left.
#   error_log  the type is read as PHP reads it ("1", true, 1.0); types that send
#              no mail are unchanged. Odd values (NAN, "1abc", 1e30, ...) give the
#              same result, warnings and exception as PHP without Howdah.
#   bare       the same with a program name that is looked up in PATH.
#   handler    a user error handler that throws, or exits.
#   disabled   a mail() or error_log() removed by disable_functions gives
#              the same result and warning as without Howdah.
#   startup    one line in PHP's error log that names the program; none with the
#              key off or with msmtp.
#   group, root   a worker in Postfix's group, or running as root (php-fpm only),
#              has the rights already: the mail is accepted.
#   msmtp      the mail arrives at the local SMTP sink. Debian 11's msmtp is setgid.
#   pool-path  sendmail_path per pool, or per virtual host in one Apache worker.
#   replaced   the program behind a link changes while the worker lives: the next
#              mail is judged by the new one, both ways.
#   injection  [sinks.mail] mode = "block" still refuses its own case.
#   preload    PHP 7.4+, php-fpm: opcache.preload runs a request in the master, or
#              with a root master in a child as opcache.preload_user (preload-root).
#              mail() must still fail at once in a worker, also from a preloaded
#              function that the JIT compiled (PHP 8).
#
# Arg 1: fpm | apache. Arg 2: postfix | exim.
set -u
SAPI="${1:-fpm}"
MTA="${2:-postfix}"
WORK=/work; APP=/var/www/html; RUNAS=nnplab
[ "$SAPI" = apache ] && RUNAS=www-data
LOG=$WORK/events.log; ERR=$WORK/php.err; TOML=$WORK/h.toml; SINK=$WORK/sink.txt
mkdir -p "$WORK" "$APP"; chmod 777 "$WORK"
useradd nnplab 2>/dev/null
VER=$(php -n -r 'echo PHP_VERSION;'); PHPID=$(php -n -r 'echo PHP_VERSION_ID;')
FAILS=0
pass() { echo "PASS [$VER $SAPI $MTA] $1"; }
fail() { echo "FAIL [$VER $SAPI $MTA] $1"; FAILS=$((FAILS+1)); }
is()   { if [ "$2" = "$3" ]; then pass "$1: $2"; else fail "$1: '$2', want '$3'"; fi; }
wait_for() { # wait_for <what> <command...>
  _what=$1; shift; _j=0
  until "$@"; do
    _j=$((_j+1))
    if [ "$_j" -gt 100 ]; then fail "$_what"; cat "$WORK"/*.out "$ERR"; exit 1; fi
    sleep 0.1
  done
}

# ------------------------------------------------------------ mail programs
SM="/usr/sbin/sendmail -t -i"
PROGRAM=$(readlink -f /usr/sbin/sendmail)
if [ "$MTA" = postfix ]; then
  # Started once so that it makes its queue. Stopped, it still accepts mail.
  postfix start > "$WORK/mta.out" 2>&1; postfix stop >> "$WORK/mta.out" 2>&1
  accepted() { find /var/spool/postfix/maildrop -type f | wc -l; }
else
  sed -i "s/^dc_eximconfig_configtype=.*/dc_eximconfig_configtype='local'/" /etc/exim4/update-exim4.conf.conf
  update-exim4.conf
  accepted() { grep -c ' <= ' /var/log/exim4/mainlog 2>/dev/null || true; }
fi
left() { pgrep -x 'sendmail|sendmail.postfi|postdrop|exim4|exim' | wc -l; }
# A mail process that hangs, or still delivers, keeps the server's port open.
none_left() { ! pkill -x 'sendmail|sendmail.postfi|postdrop|exim4|exim'; }
kill_left() { wait_for "a mail process does not end" none_left; }

cat > "$WORK/sink.php" <<'PHP'
<?php
$s = stream_socket_server('tcp://127.0.0.1:2525') or exit(1);
while ($c = stream_socket_accept($s, -1)) {
    fwrite($c, "220 sink\r\n");
    while (($l = fgets($c)) !== false) {
        $v = strtoupper(substr($l, 0, 4));
        if ($v === 'DATA') {
            fwrite($c, "354 go\r\n");
            while (($l = fgets($c)) !== false && rtrim($l) !== '.') { file_put_contents($argv[1], $l, FILE_APPEND); }
        }
        fwrite($c, $v === 'QUIT' ? "221 bye\r\n" : "250 ok\r\n");
        if ($v === 'QUIT') { break; }
    }
    fclose($c);
}
PHP
MSMTP=""
if command -v msmtp > /dev/null; then
  MSMTP="$(command -v msmtp) -C $WORK/msmtprc -t"
  printf 'account default\nhost 127.0.0.1\nport 2525\nfrom lab@localhost\n' > "$WORK/msmtprc"
  : > "$SINK"
  php -n "$WORK/sink.php" "$SINK" & SINKPID=$!
fi
arrived() { grep -c '^Subject:' "$SINK" || true; }

# --------------------------------------------------------------------- PHP
cat > "$APP/pre.php" <<'PHP'
<?php
function nnp_mail($to, $s, $b, $h) { return mail($to, $s, $b, $h); }
PHP
cat > "$APP/t.php" <<'PHP'
<?php
$c = isset($_GET['c']) ? $_GET['c'] : '';
$GLOBALS['w'] = array();
function note($no, $msg) { $GLOBALS['w'][] = strip_tags($msg); return true; }
function send($fn, $h = 'X-Lab: 1') {
    set_error_handler('note');
    $t = microtime(true);
    $r = $fn('nnplab@localhost', 'lab', 'hello', $h);
    printf('%s|%s|%d|%s', var_export($r, true), microtime(true) - $t < 1 ? 'fast' : 'slow',
        count($GLOBALS['w']), implode(' ', $GLOBALS['w']));
}
function log_mail($to, $s, $b, $h) { return error_log($b, 1, $to, $h); }
function thrower($no, $msg) { throw new ErrorException($msg); }
function quitter($no, $msg) { exit('exit in handler'); }
switch ($c) {
case 'ping': echo 'PONG'; break;
case 'mail': send('mail'); break;
case 'mb': send('mb_send_mail'); break;
case 'log': send('log_mail'); break;
case 'logs':
    // Types that PHP reads as 1.
    foreach (array('1', ' 1', true, 1.0, '1.0') as $type) {
        set_error_handler('note'); $GLOBALS['w'] = array();
        echo error_log('lab', $type, 'nnplab@localhost') ? 'sent ' : 'refused ', count($GLOBALS['w']), ' ';
    }
    break;
case 'logs-other':
    // 0: PHP's error log. 3: a file. An argument must not change, nor be converted.
    set_error_handler('note');
    $zero = '0'; $msg = 12345;
    var_export(array(error_log('plain-lab'), error_log('zero-lab', 0), error_log($msg, $zero, 'x'),
        error_log('null-lab', false), error_log("file-lab\n", 3, '/work/type3.txt'), $zero, $msg, count($GLOBALS['w'])));
    break;
case 'logs-odd':
    // $sendmail_path is a fake that leaves a file. Sent and refused are both "mail".
    set_error_handler('note');
    $odd = array('int 1' => 1, 'int 0' => 0, '"1abc"' => '1abc', '"1 "' => '1 ', 'NAN' => NAN, 'INF' => INF,
        '1e30' => 1e30, '"99999999999999999999"' => '99999999999999999999', '"abc"' => 'abc', '1 without a recipient' => 1);
    foreach ($odd as $name => $type) {
        $to = $name === '1 without a recipient' ? null : 'nnplab@localhost';
        $GLOBALS['w'] = array(); @unlink('/work/fake/sent'); $GLOBALS['w'] = array();
        try { $r = var_export($to ? error_log('odd-lab', $type, $to) : error_log('odd-lab', $type), true); }
        catch (Throwable $e) { $r = get_class($e) . ' ' . $e->getMessage(); }
        clearstatcache();
        $r .= ' ' . implode(' / ', $GLOBALS['w']);
        echo $name, ': ', file_exists('/work/fake/sent') || strpos($r, 'not sent: ') ? 'mail' : $r, "\n";
    }
    break;
case 'logs-strict': include '/work/strict.php'; break;
case 'pid': echo getmypid(); break;
case 'inject': send('mail', "X-Lab: 1\r\n\r\ninjected body"); break;
case 'throw':
    set_error_handler('thrower');
    try { mail('nnplab@localhost', 'lab', 'hello'); echo 'no exception'; }
    catch (ErrorException $e) { echo 'caught ', strip_tags($e->getMessage()); }
    break;
case 'exit': set_error_handler('quitter'); mail('nnplab@localhost', 'lab', 'hello'); echo 'went on'; break;
case 'disabled':
    set_error_handler('note');
    foreach (array('mail', 'error_log') as $f) {
        $GLOBALS['w'] = array();
        try { $r = var_export($f('nnplab@localhost', 1, 'lab'), true); }
        catch (Throwable $e) { $r = get_class($e) . ' ' . $e->getMessage(); }
        echo $f, function_exists($f) ? ' exists ' : ' gone ', $r, ' ', implode(' / ', $GLOBALS['w']), "\n";
    }
    break;
case 'preloaded': send('nnp_mail'); break;
case 'jit':
    $s = function_exists('opcache_get_status') ? opcache_get_status(false) : array();
    echo empty($s['jit']['on']) || $s['jit']['buffer_free'] >= $s['jit']['buffer_size'] ? 'unused' : 'used';
    break;
}
PHP
cat > "$WORK/strict.php" <<'PHP'
<?php
declare(strict_types=1);
try { error_log('lab', '1', 'nnplab@localhost'); echo 'accepted'; } catch (TypeError $e) { echo 'TypeError'; }
PHP
SCAN=$(php -n -r 'echo PHP_CONFIG_FILE_SCAN_DIR;'); mkdir -p "$SCAN"
EXT="extension=/so/howdah.so"
# conf <toml> <sendmail_path> [more php.ini lines]: for the next start. With EXT
# empty, PHP runs without Howdah.
conf() {
  printf '%b' "$1" > "$TOML"
  printf '%s\nhowdah.config=%s\nhowdah.log=%s\nlog_errors=1\nerror_log=%s\nhtml_errors=0\ndate.timezone=UTC\nsendmail_path="%s"\n%b\n' \
    "$EXT" "$TOML" "$LOG" "$ERR" "$2" "${3:-}" > "$SCAN/zz-howdah.ini"
}
start() {
  stop
  : > "$LOG"; : > "$ERR"; chmod 666 "$LOG" "$ERR"
  launch
  wait_for "the server did not start" up
}
up() { [ "$(get ping 2>/dev/null)" = PONG ]; }

# Two entries: 0 is the plain one, 1 has its own sendmail_path (PATH1).
PATH1="$SM"
if [ "$SAPI" = apache ]; then
  get() { curl -s -m 10 "http://127.0.0.1:$((80 + ${2:-0}))/t.php?c=$1"; }
  launch() {
    cat > /etc/apache2/conf-enabled/zz-lab.conf <<CONF
Listen 81
KeepAlive Off
ErrorLog $WORK/apache.out
StartServers 1
MinSpareServers 1
MaxSpareServers 1
ServerLimit 1
MaxRequestWorkers 1
MaxConnectionsPerChild 0
<VirtualHost *:81>
DocumentRoot $APP
php_admin_value sendmail_path "$PATH1"
</VirtualHost>
CONF
    apache2ctl start > "$WORK/start.out" 2>&1
  }
  down() { ! pgrep -x apache2 > /dev/null; }
  stop() {
    down && return
    kill_left; apache2ctl stop > /dev/null 2>&1; wait_for "Apache did not stop" down; kill_left
  }
else
  # A FastCGI GET of t.php?c=<argv[1]> on port 9000 + argv[2]; prints the body.
  cat > "$WORK/get.php" <<'PHP'
<?php
$f = @stream_socket_client('tcp://127.0.0.1:' . (9000 + $argv[2]), $e, $m, 5) or exit(1);
stream_set_timeout($f, 10);
$params = '';
foreach (array('SCRIPT_FILENAME' => '/var/www/html/t.php', 'SCRIPT_NAME' => '/t.php', 'REQUEST_URI' => '/t.php',
    'QUERY_STRING' => 'c=' . $argv[1], 'REQUEST_METHOD' => 'GET', 'SERVER_PROTOCOL' => 'HTTP/1.1',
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
  get() { php -n "$WORK/get.php" "$1" "${2:-0}"; }
  FPM_AS=""; FPM_ARG=""; FPM_USER=nnplab
  launch() {
    printf '[global]\nerror_log = %s/fpm.out\ndaemonize = no\n' "$WORK" > "$WORK/fpm.conf"
    for _i in 0 1; do
      printf '[p%s]\nuser = %s\ngroup = %s\nlisten = 127.0.0.1:900%s\npm = static\npm.max_children = 1\n' \
        "$_i" "$FPM_USER" "$FPM_USER" "$_i"
      if [ "$_i" = 1 ]; then printf 'php_admin_value[sendmail_path] = "%s"\n' "$PATH1"; fi
    done >> "$WORK/fpm.conf"
    : >> "$WORK/fpm.out"; chmod 666 "$WORK/fpm.out"
    # shellcheck disable=SC2086
    $FPM_AS php-fpm -F $FPM_ARG -y "$WORK/fpm.conf" > "$WORK/start.out" 2>&1 & FPMPID=$!
  }
  FPMPID=""
  stop() {
    [ -z "$FPMPID" ] && return
    pkill -o -x php-fpm; wait "$FPMPID"; FPMPID=""; kill_left
  }
fi
trap 'stop > /dev/null 2>&1; [ -n "$MSMTP" ] && kill "$SINKPID"' EXIT

ON='no_new_privs = true\n'
WHY="needs extra rights, which no_new_privs blocks. Use SMTP or another mail program"
# refused <label> <request> <PHP function> [entry]: false, fast, one warning.
refused() {
  _n=$(accepted)
  is "$1" "$(get "$2" "${4:-0}")" "false|fast|1|$3(): not sent: $PROGRAM $WHY"
  is "$1, nothing accepted, processes left" "$(($(accepted) - _n)) $(left)" "0 0"
}
# sends <label> <request> accepted|arrived [entry]: true without a warning, one more mail.
sends() {
  _n=$($3)
  is "$1" "$(get "$2" "${4:-0}" | sed 's/|.*|/|/')" "true|"
  is "$1, mails $3" "$(($($3) - _n))" 1
}
startup_lines() { is "$1" "$(grep -c "howdah: no_new_privs is on and $PROGRAM needs extra rights" "$ERR")" "$2"; }

# plain <request> <sendmail_path> [more php.ini lines]: the answer without Howdah.
plain() { EXT=""; conf '' "$2" "${3:-}"; start; EXT="extension=/so/howdah.so"; PLAIN=$(get "$1"); }

# -------------------------------------------------------------------- rows
is "this container starts without the flag" "$(sed -n 's/^NoNewPrivs:[[:space:]]*//p' /proc/self/status)" 0
echo "-- control"
conf '' "$SM"; start
sends "control, mail" mail accepted; sends "control, mb_send_mail" mb accepted
sends "control, error_log type 1" log accepted
startup_lines "startup, key off" 0
if [ -n "$MSMTP" ]; then conf '' "$MSMTP"; start; sends "control, msmtp" mail arrived; fi

echo "-- on"
conf "$ON" "$SM"; start
startup_lines "startup, key on" 1
refused "on, mail" mail mail
refused "on, mail again" mail mail
refused "on, mb_send_mail" mb mb_send_mail
refused "on, error_log type 1" log error_log
is "error_log, other forms of type 1" "$(get logs)" "refused 1 refused 1 refused 1 refused 1 refused 1 "
[ "$PHPID" -ge 70000 ] && is "error_log, type '1' with strict_types" "$(get logs-strict)" TypeError
rm -f "$WORK/type3.txt"
is "error_log, types 0 and 3" "$(get logs-other | tr -d ' \n')" \
  "array(0=>true,1=>true,2=>true,3=>true,4=>true,5=>'0',6=>12345,7=>0,)"
is "error_log, types 0 and 3, written" \
  "$(grep -cE '(plain-lab|zero-lab|12345|null-lab)$' "$ERR") $(cat "$WORK/type3.txt")" "4 file-lab"
case "$(get throw)" in "caught "*"not sent: $PROGRAM "*) pass "handler that throws: caught" ;; *) fail "handler that throws" ;; esac
is "handler that exits" "$(get exit)" "exit in handler"
refused "handler, the next request" mail mail

conf "$ON" "sendmail -t -i"; start
refused "bare name" mail mail
plain disabled "$SM" 'disable_functions=mail,error_log'
case "$PLAIN" in "mail gone "*"error_log gone "*) ;; *) fail "disabled, without Howdah: $PLAIN" ;; esac
conf "$ON" "$SM" 'disable_functions=mail,error_log'; start
is "disabled" "$(get disabled)" "$PLAIN"

# The setuid bit of a script does nothing, but the guard sees it.
mkdir -p "$WORK/fake"; chmod 777 "$WORK/fake"
printf '#!/bin/sh\ncat > /dev/null\necho x > %s/fake/sent\n' "$WORK" > "$WORK/fakemail"; chmod 4755 "$WORK/fakemail"
plain logs-odd "$WORK/fakemail"
case "$PLAIN" in *'"1 ": mail'*) ;; *) fail "error_log, odd types, without Howdah: $PLAIN" ;; esac
conf "$ON" "$WORK/fakemail"; start
get logs-odd > "$WORK/odd.txt"
while IFS= read -r _p; do
  _o=$(grep -F -- "${_p%%: *}: " "$WORK/odd.txt")
  is "error_log, type ${_p%%: *}" "${_o#*: }" "${_p#*: }"
done <<ODD
$PLAIN
ODD

echo "-- the worker has the rights"
if [ "$MTA" = postfix ]; then
  usermod -a -G postdrop "$RUNAS"
  conf "$ON" "$SM"; start
  sends "group, mail" mail accepted; sends "group, mb_send_mail" mb accepted
  gpasswd -d "$RUNAS" postdrop > /dev/null
fi
if [ "$SAPI" = fpm ]; then
  conf "$ON" "$SM"; FPM_USER=root; FPM_ARG=-R; start
  sends "root, mail" mail accepted
  FPM_USER=nnplab; FPM_ARG=""
fi

if [ -n "$MSMTP" ]; then
  echo "-- msmtp: $(ls -l "$(command -v msmtp)")"
  conf "$ON" "$MSMTP"; start
  is "startup, msmtp" "$(grep -c no_new_privs "$ERR")" 0
  sends "msmtp, mail" mail arrived; sends "msmtp, mb_send_mail" mb arrived
  sends "msmtp, error_log type 1" log arrived
  # Alternating, because one Apache worker serves both.
  for _r in 1 2; do
    sends "pool-path, msmtp ($_r)" mail arrived
    refused "pool-path, $MTA ($_r)" mail mail 1
  done
  ln -sfn /usr/sbin/sendmail "$WORK/mta"
  conf "$ON" "$WORK/mta -C $WORK/msmtprc -t"; start
  _pid=$(get pid)
  refused "replaced, $MTA" mail mail
  ln -sfn "$(command -v msmtp)" "$WORK/mta"
  sends "replaced, now msmtp" mail arrived
  ln -sfn /usr/sbin/sendmail "$WORK/mta"
  refused "replaced, $MTA again" mail mail
  is "replaced, same worker" "$(get pid)" "$_pid"
  conf "$ON[sinks.mail]\nmode = \"block\"\n" "$MSMTP"; start
  _n=$(arrived)
  is "injection, refused" "$(get inject | cut -d'|' -f1)" false
  is "injection, nothing arrived" "$(($(arrived) - _n))" 0
  is "injection, event" "$(grep '"rule":"mail_injection"' "$LOG" | grep -c '"action":"block"')" 1
  sends "injection, clean mail" mail arrived
  refused "injection, $MTA" mail mail 1
else
  echo "SKIP [$VER $SAPI $MTA] msmtp, pool-path, injection: no msmtp package"
fi

if [ "$SAPI" = fpm ] && [ "$PHPID" -ge 70400 ]; then
  echo "-- preload"
  OC=""; php -n -m | grep -qi opcache || OC='zend_extension=opcache\n'
  OC="${OC}opcache.enable=1\nopcache.preload=$APP/pre.php\n"
  for _l in preload preload-root; do
    FPM_AS="chroot --userspec=nnplab /"
    if [ "$_l" = preload-root ]; then FPM_AS=""; OC="${OC}opcache.preload_user=nnplab\n"; fi
    conf "$ON" "$SM" "$OC"; start
    refused "$_l, mail" mail mail
    refused "$_l, preloaded function" preloaded mail
    [ "$PHPID" -ge 80000 ] || continue
    conf "$ON" "$SM" "${OC}opcache.jit=function\nopcache.jit_buffer_size=16M\n"; start
    is "$_l with JIT, JIT" "$(get jit)" used
    refused "$_l with JIT, preloaded function" preloaded mail
  done
  FPM_AS=""
fi

echo "== [$VER $SAPI $MTA] no_new_privs mail: $FAILS FAIL =="
[ "$FAILS" = 0 ]
