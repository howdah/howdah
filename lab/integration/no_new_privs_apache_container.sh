#!/bin/sh
# The mod_php part of the no_new_privs lab, sourced by no_new_privs_container.sh:
# Apache prefork with one worker, and the rows only Apache has.
#
#   cgi        a CGI script that runs suid-id gives the same answer before and
#              after the worker's first PHP page, with the key off and on.
#   reload     after `graceful` and `restart` the parent is the same process and
#              still has the flag: the row must say `on`, not `set outside Howdah`.
#   turn-off   removing the key takes a full stop and start.
AP_CONF=/etc/apache2/conf-enabled/zz-lab.conf
cat > "$AP_CONF" <<CONF
KeepAlive Off
ErrorLog $WORK/apache.out
StartServers 1
MinSpareServers 1
MaxSpareServers 1
ServerLimit 1
MaxRequestWorkers 1
MaxConnectionsPerChild 0
CONF
a2enmod -q cgi
a2enconf -q serve-cgi-bin
mkdir -p /usr/lib/cgi-bin
printf '#!/bin/sh\nprintf "Content-Type: text/plain\\n\\n"\n/usr/local/bin/suid-id\n' > /usr/lib/cgi-bin/i.cgi
chmod 755 /usr/lib/cgi-bin/i.cgi
echo UP > "$APP/up.txt"

MASTER_FLAG=1
url() { curl -s -m 20 "http://127.0.0.1$1"; }
get() { url "/t.php?c=$1"; }
# Not a PHP page: the cgi rows need a worker that has not run PHP yet.
up() { [ "$(url /up.txt)" = UP ]; }
down() { ! pgrep -x apache2 > /dev/null; }
launch() { LD_PRELOAD="$1" apache2ctl start > "$WORK/start.out" 2>&1; }
master() { pgrep -o -x apache2; }
stop() { down && return; apache2ctl stop > /dev/null 2>&1; wait_for "Apache did not stop" down; }
# reload [graceful|restart]: a new worker under the same parent process.
reload() {
  _p=$(get pid); _m=$(master)
  apache2ctl "${1:-graceful}" > /dev/null 2>&1
  wait_for "the ${1:-graceful} did not replace the worker" replaced
  is "${1:-graceful}: same parent process" "$(master)" "$_m"
}
outside_reload() { reload; }

cgi_row() { # cgi_row <label> yes|no
  _a=$(url /cgi-bin/i.cgi); _php=$(get ping); _b=$(url /cgi-bin/i.cgi)
  if [ "$_php" != PONG ] || [ "$_a" != "$_b" ]; then fail "$1: before '$_a', PHP '$_php', after '$_b'"; return; fi
  case "$2 $_a" in
    yes*'euid=0(root)'*) pass "$1: root before and after a PHP page" ;;
    no*'euid='*) fail "$1: gained rights: $_a" ;;
    no*'uid='*) pass "$1: no root before or after a PHP page" ;;
    *) fail "$1: '$_a'" ;;
  esac
}

server_rows() {
  echo "-- cgi"
  conf ''; start; cgi_row "cgi, key off" yes
  conf 'no_new_privs = true\n'; start; cgi_row "cgi, key on" no

  echo "-- reload, turn-off"
  for how in graceful graceful restart; do
    reload $how; rights "$how, key on" no; state "$how, key on" 1 on
  done
  conf ''; reload
  rights "turn-off, after a graceful" no; state "turn-off, after a graceful" 1 on
  start
  rights "turn-off, after stop and start" yes; state "turn-off, after stop and start" 0 off
  conf 'no_new_privs = true\n'; reload
  rights "turned on by a graceful" no; state "turned on by a graceful" 1 on
}
