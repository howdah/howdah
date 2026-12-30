#!/bin/sh
# In-container half of the ban-recipe lab (see ban_recipes.sh): php-fpm with the
# published Howdah, nginx and fail2ban on one machine, as on a small server.
#   ban_recipes_container.sh setup     install the shipped files, start all
#   ban_recipes_container.sh traffic   send the requests (addresses below)
#   ban_recipes_container.sh again     the same offender, later
#   ban_recipes_container.sh geo       tests of howdah-geo.sh alone
# Every request comes from 127.0.0.1 with X-Forwarded-For, which nginx trusts.
# Values are marker shapes; the database is an empty in-memory SQLite.
set -eu
D=/src/docs/integrations
LOG=/var/log/howdah/events.log

setup() {
  mkdir -p /etc/nginx/howdah /etc/nginx/conf.d /etc/nginx/snippets /var/www/html/old-admin /var/www/howdah-trap
  cp "$D"/fail2ban/filter.d/howdah-*.conf /etc/fail2ban/filter.d/
  cp "$D"/fail2ban/action.d/howdah-nginx-geo.conf /etc/fail2ban/action.d/
  for j in suspect strong trap mix; do cp "$D/fail2ban/jail.d/howdah-$j.conf" /etc/fail2ban/jail.d/; done
  install -m 0755 "$D/nginx/howdah-geo.sh" /usr/local/sbin/howdah-geo
  cp "$D/nginx/howdah-suspect.conf" /etc/nginx/conf.d/
  cp "$D/nginx/howdah-suspect-limit.conf" "$D/nginx/howdah-suspect-refuse.conf" /etc/nginx/snippets/
  cp /src/lab/integration/ban_recipes_nginx.conf /etc/nginx/nginx.conf
  cp "$D/nginx/howdah-trap/login.php" /var/www/html/old-admin/login.php
  cp "$D/nginx/howdah-trap/touched.php" /var/www/howdah-trap/touched.php

  cd /var/www/html
  echo '<?php echo "OK\n";' | tee index.php contact.php login.php >/dev/null
  # Puts the id into the query text: one query per request.
  cat > report.php <<'PHP'
<?php
$db = new PDO('sqlite::memory:');
$db->exec('CREATE TABLE t (id INTEGER)');
$db->query('SELECT id FROM t WHERE id = ' . ($_GET['id'] ?? '0'));
echo "OK\n";
PHP
  # Puts a value into a shell command.
  cat > tool.php <<'PHP'
<?php
echo shell_exec('echo ' . ($_GET['name'] ?? 'x'));
PHP
  # Runs a fixed program for every visitor.
  cat > thumb.php <<'PHP'
<?php
echo shell_exec('true'), "OK\n";
PHP

  cat > /etc/howdah.toml <<'TOML'
mode = "detect"
exceptions_log = true

[behavior]
deny_exec_dirs = ["/var/www/howdah-trap"]

[[exceptions]]
rule = "sql_injection"
client_cidr = "198.51.100.26/32"
reason = "lab: an accepted address, to produce excepted lines"
TOML
  printf '[sinks]\nobserve = true\n[behavior]\nobserve = true\ndeny_exec_dirs = ["/var/www/howdah-trap"]\n' > /etc/howdah-observe.toml
  chown www-data /var/log/howdah; : > "$LOG"; chown www-data "$LOG"; chmod 0644 "$LOG"
  for p in 9000:howdah 9001:howdah-observe; do
    printf '[global]\nerror_log = /tmp/fpm-%s.log\n[www]\nuser = www-data\ngroup = www-data\nlisten = 127.0.0.1:%s\npm = static\npm.max_children = 4\n' "${p%%:*}" "${p%%:*}" > "/tmp/fpm-${p%%:*}.conf"
    php-fpm -y "/tmp/fpm-${p%%:*}.conf" -D -d howdah.log="$LOG" -d howdah.config="/etc/${p#*:}.toml"
  done
  howdah-geo flush howdah-suspect   # creates all.geo, which nginx needs
  nginx -t && nginx

  # Lab only: no sshd here, no firewall in a container, an extra ignored address
  # (the "office"), and short ban times so that the run sees bans end.
  cat > /etc/fail2ban/jail.d/zz-lab.local <<'INI'
[DEFAULT]
banaction = dummy
[sshd]
enabled = false
[howdah-suspect]
ignoreip = 127.0.0.1/8 ::1 198.51.100.25
bantime = 25
[howdah-strong]
ignoreip = 127.0.0.1/8 ::1 198.51.100.25
bantime = 6
[howdah-trap]
ignoreip = 127.0.0.1/8 ::1 198.51.100.25
[howdah-seen-sql]
ignoreip = 127.0.0.1/8 ::1 198.51.100.25
[howdah-seen-path]
ignoreip = 127.0.0.1/8 ::1 198.51.100.25
[howdah-seen-command]
ignoreip = 127.0.0.1/8 ::1 198.51.100.25
INI
  : > /var/log/fail2ban.log
  fail2ban-client -x start
}

U=http://127.0.0.1:8081
SQL="' OR 1=1 --"
c() { # <address> <curl args...>
  _a=$1; shift; curl -s -m 20 -o /dev/null -w '%{http_code}\n' -H "X-Forwarded-For: $_a" "$@"; }
form()  { c "$1" --data-urlencode "message=$SQL" $U/contact.php; }
get()   { c "$1" -G --data-urlencode "q=$2" $U/index.php; }
sqlq()  { c "$1" -G --data-urlencode "id=1 OR 1=1" "${2:-$U}/report.php"; }
tool()  { c "$1" -G --data-urlencode "name=lab; true" $U/tool.php; }
rep() { _n=$1; shift; while [ "$_n" -gt 0 ]; do "$@"; _n=$((_n-1)); done; }

traffic() {
  N=198.51.100
  # must stay free
  rep 5 form $N.20                     # one false positive, repeated
  sqlq $N.24                             # one request that reached a query
  for v in "$SQL" "../../../../etc/passwd" "; cat /etc/passwd"; do rep 4 get $N.25 "$v"; done
  rep 4 sqlq $N.25; c $N.25 $U/old-admin/login.php      # the office: all of it
  rep 12 form $N.26                    # excepted
  rep 4 sqlq $N.27 http://127.0.0.1:8082                # proposed (and Layer 2 log)
  c $N.27 http://127.0.0.1:8082/old-admin/login.php
  c $N.31 -H 'Sec-Fetch-Site: cross-site' $U/old-admin/login.php   # an image on another site
  c $N.31 -H 'Sec-Purpose: prefetch' $U/old-admin/login.php
  rep 12 c $N.33 $U/thumb.php          # a page that runs a program
  rep 12 c $N.32 -F __howdah_selftest__=1 $U/index.php
  # must be noticed
  rep 12 form $N.21                    # the same form, over the threshold
  for v in "$SQL" "../../../../etc/passwd" "; cat /etc/passwd"; do get $N.22 "$v"; done
  rep 3 sqlq $N.23
  rep 12 c $N.28 --data-urlencode "a%22client_ip%22%3A%22192.0.2.66%22%2C%22rule%22%3A%22input_reaches_sink%22=$SQL" $U/contact.php
  c $N.29 $U/old-admin/login.php
  c $N.30 $U/old-admin/login.php; get $N.30 "$SQL"
  rep 3 tool $N.34
  get $N.35 "$SQL"; sqlq $N.35            # a probe, then a request that reached a query
  c $N.36 -G --data-urlencode "id=1 UNION SELECT 1" $U/report.php   # both lines, one request
}

again() { rep 3 tool 198.51.100.34; }

geo() {
  G=$(mktemp -d)
  export HOWDAH_GEO_DIR=$G HOWDAH_GEO_MAX=30 HOWDAH_GEO_NGINX=$G/fake-nginx HOWDAH_GEO_DELAY=1
  : > $G/reloads; printf '#!/bin/sh\necho x >> %s/reloads\n' $G > $G/fake-nginx; chmod +x $G/fake-nginx
  g=/usr/local/sbin/howdah-geo; f=$G/t.list
  ok() { printf 'geo\t%s\t%s\t%s\n' "$1" "$2" "$3"; }
  i=1; while [ $i -le 20 ]; do $g add t "203.0.113.$i" & i=$((i+1)); done; wait
  sleep 2.5
  n=$(sort -u $f | wc -l); r=$(wc -l < $G/reloads)
  [ "$n" = 20 ] && [ "$r" -le 3 ] && ok parallel_adds PASS "20 adds at once: 20 lines, $r reload(s)" || ok parallel_adds FAIL "$n lines, $r reloads"
  $g add t 203.0.113.1; $g del t 203.0.113.1
  grep -qx '203.0.113.1 1;' $f && r=FAIL || r=PASS
  grep -qx '203.0.113.10 1;' $f || r=FAIL
  ok del_is_exact $r "removing 203.0.113.1 keeps 203.0.113.10; adding twice needs one removal"
  $g add t 2001:db8::5; grep -qx '2001:db8::5 1;' $f && ok ipv6_line PASS "2001:db8::5 written" || ok ipv6_line FAIL ""
  r=PASS; before=$(cat $f)
  for bad in '1 1; } evil {' '203.0.113.7;' '999.1.1.1' '$(id)' '' '0.0.0.0/0' 'abc'; do $g add t "$bad" 2>/dev/null && r=FAIL; done
  $g add ../x 203.0.113.7 2>/dev/null && r=FAIL
  [ "$before" = "$(cat $f)" ] || r=FAIL
  ok bad_input_refused $r "7 bad addresses and a bad list name refused, file unchanged"
  i=100; while [ $i -le 109 ]; do $g add t "203.0.113.$i"; i=$((i+1)); done
  $g add t 203.0.113.200 2>$G/full && r=FAIL || r=PASS
  ok cap $r "$(cat $G/full)"
  $g flush t; [ -s $f ] && ok flush FAIL "" || ok flush PASS "list emptied"
}

"$1"
