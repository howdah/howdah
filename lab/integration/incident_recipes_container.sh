#!/bin/sh
# Container half of incident_recipes.sh. The "upload" is a PHP file that prints a word.
set -eu
IN=/src/docs/integrations/incident
part=$1; T=/out/$part.tsv; : > "$T"; chmod 666 "$T"
row() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$T"; echo "[$1] $2: $3"; }
# ok NAME DETAIL TEST...: one row from the exit code of a test
ok() { n=$1; d=$2; shift 2; if "$@"; then row PASS "$n" "$d"; else row FAIL "$n" "$d"; fi; }
not() { ! "$@"; }
S=/var/www/site
mkdir -p $S/lib $S/uploads /etc/howdah /var/log/howdah
: > /var/log/howdah/events.log; chown -R www-data /var/log/howdah $S/uploads
cat > $S/index.php <<'P'
<?php require __DIR__ . '/lib/locale.php'; echo 'shop';
P
echo "<?php putenv('LOCPATH=/usr/share/locale'); // gives a risky_env line" > $S/lib/locale.php
echo '<?php echo "check";' > $S/howdah-check.php
cat > /etc/howdah/howdah.toml <<'C'
mode = "detect"
[behavior]
mode = "detect"
deny_exec_dirs = ["/var/www/site/uploads"]
[log]
destination = "file"
path = "/var/log/howdah/events.log"
C
echo 'howdah.config = /etc/howdah/howdah.toml' > /usr/local/etc/php/conf.d/zz-howdah.ini
# X-Lab-Addr stands in for the visitor's address (lab only, never do this)
cat > /etc/nginx/sites-enabled/default <<'C'
server { listen 80; root /var/www/site; index index.php;
  location ~ \.php$ { include fastcgi_params; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    fastcgi_param REMOTE_ADDR $http_x_lab_addr; fastcgi_pass 127.0.0.1:9000; } }
C
nginx; php-fpm -D -g /run/php-fpm.pid; sleep 1
get() { curl -s -H "X-Lab-Addr: $1" "http://127.0.0.1$2"; echo; }
EV=/var/log/howdah/events.log

if [ "$part" = evidence ]; then
  $IN/howdah-manifest.sh make $S > /root/manifest.txt
  get 198.51.100.4 /index.php
  rc=0; $IN/howdah-manifest.sh check /root/manifest.txt $S $EV > /tmp/o || rc=$?; cat /tmp/o
  ok manifest_ours "$(cat /tmp/o)" test "$rc $(cut -c1-4 /tmp/o)" = '0 OURS'
  # The incident: a PHP file appears in uploads (its name needs shell quoting) and is requested.
  F="$S/uploads/it's a note.php"
  echo '<?php echo "lab stand-in";' > "$F"; chown www-data "$F"
  get 203.0.113.7 '/index.php?q=1%27%20OR%20%271%27=%271'
  get 203.0.113.7 '/uploads/it%27s%20a%20note.php'
  get 198.51.100.4 '/index.php?q=1%27%20OR%20%271%27=%271'
  echo '// edited' >> $S/lib/locale.php; get 198.51.100.4 /index.php
  # what a compromised PHP user could add to its own log
  printf '%s\n' 'not json' '{"client_ip":"203.0.113.7","ts":"x","layer":4,"rule":"$(id)","script_sha256":[1]}' >> $EV
  rc=0; $IN/howdah-manifest.sh check /root/manifest.txt $S $EV > /tmp/o || rc=$?; cat /tmp/o
  ok manifest_not_ours "$(grep '^NOT OURS' /tmp/o)" grep -q "^NOT OURS .*upload_exec .*/uploads/it's a note.php" /tmp/o
  ok manifest_changed "$(grep '^CHANGED' /tmp/o)" grep -q '^CHANGED .*risky_env .*/lib/locale.php' /tmp/o
  ok manifest_exit "exit $rc" test $rc = 1

  id=$(jq -Rr 'fromjson? | select(.rule == "upload_exec") | .request_id' $EV)
  before=$(find $S -type f -exec sha256sum {} + | sort | sha256sum)
  rc=0; PATH=$PATH:/src/tools $IN/howdah-evidence.sh --request-id "$id" --docroot $S --upload-dir uploads \
    --quarantine /root/quarantine --out /root/case1 $EV > /tmp/ev || rc=$?; cat /tmp/ev; ls -l /root/case1
  cp /tmp/ev /out/evidence-output.txt; chmod 666 /out/evidence-output.txt
  ok evidence_ran "exit $rc" test $rc = 0
  ok evidence_moved_nothing 'site files unchanged, no quarantine directory' \
    test "$before $(ls -d /root/quarantine 2>/dev/null)" = "$(find $S -type f -exec sha256sum {} + | sort | sha256sum) "
  # Two requests, four lines. Not the other visitor, not the planted line.
  ok evidence_by_address "$(jq -r .rule /root/case1/address.jsonl | tr '\n' ' ')" \
    test "$(jq -r '.client_ip' /root/case1/address.jsonl | sort | uniq -c | tr -s ' ')" = " 4 203.0.113.7"
  # The person agrees and pastes the printed line.
  sh -c "$(sed -n 's/^  \(howdah-check quarantine .*--apply\)/\1/p' /tmp/ev)"
  ok evidence_command_works 'the printed command moved exactly the upload' \
    test "$(find $S -type f | sort | tr '\n' ' ')" = "$S/howdah-check.php $S/index.php $S/lib/locale.php "
  rc=0; $IN/howdah-manifest.sh check /root/manifest.txt $S $EV > /tmp/o || rc=$?
  ok manifest_gone "$(grep upload_exec /tmp/o)" grep -q '^GONE .*upload_exec' /tmp/o
  rc=0; $IN/howdah-evidence.sh --request-id "$id" --docroot $S --upload-dir uploads \
    --quarantine /root/quarantine --out /root/case2 $EV > /tmp/ev || rc=$?
  ok evidence_file_gone "exit $rc, no command printed" test "$rc $(grep -c -- --apply /tmp/ev)" = '1 0'
  exit 0
fi

# ---- shields ----
cp $IN/howdah-shields /usr/local/sbin/; cp $IN/howdah.strict.toml /etc/howdah/
sed -e 's#^FPM=.*#FPM=/usr/local/sbin/php-fpm#' \
    -e "s#^RELOAD=.*#RELOAD='kill -USR2 \$(cat /run/php-fpm.pid)'#" $IN/shields.conf > /etc/howdah/shields.conf
chmod 600 /etc/howdah/shields.conf; chown root:root /etc/howdah/*
cp /etc/howdah/howdah.toml /tmp/normal; cp /etc/howdah/howdah.strict.toml /tmp/strict
L=/etc/howdah/howdah.toml
upload() { curl -s -o /dev/null -w '%{http_code}' -H 'X-Lab-Addr: 198.51.100.4' -F 'f=@/tmp/normal' http://127.0.0.1/index.php; }
is_normal() { cmp -s $L /tmp/normal && [ "$(upload)" = 200 ]; }
is_strict() { cmp -s $L /etc/howdah/howdah.strict.toml && [ "$(upload)" = 403 ]; }
sh_up() { rc=0; howdah-shields "$@" > /tmp/o 2>&1 || rc=$?; cat /tmp/o; }

sh_up up 30m
ok shields_needs_cron "$(tail -n 1 /tmp/o)" test "$rc $(is_normal && echo n)" = '1 n'
cp $IN/shields.cron /etc/cron.d/howdah-shields; chmod 644 /etc/cron.d/howdah-shields
howdah-shields tick
echo 'from_a_newer_version = true' | cat - /tmp/strict > /etc/howdah/howdah.strict.toml; sh_up up 30m
ok shields_refuses_broken_file "$(head -n 1 /tmp/o)" test "$rc $(is_normal && echo n)" = '1 n'
cp /tmp/strict /etc/howdah/howdah.strict.toml; chmod 666 /etc/howdah/howdah.strict.toml; sh_up up 30m
ok shields_refuses_writable_file "$(head -n 1 /tmp/o)" test "$rc $(is_normal && echo n)" = '1 n'
chmod 644 /etc/howdah/howdah.strict.toml; sed -i '/^max_parts/d' /etc/howdah/howdah.strict.toml; sh_up up 30m
ok shields_rolls_back 'a file the check cannot confirm is taken out again' test "$rc $(is_normal && echo n)" = '1 n'
cp /tmp/strict /etc/howdah/howdah.strict.toml
rm -f /var/lib/howdah-shields/last-down
howdah-shields tick
sh_up up 3s; cp /tmp/o /out/shields-output.txt
ok shields_up "$(head -n 1 /tmp/o); upload gets $(upload)" is_strict
sh_up up 24h --from-alert
ok shields_alert_no_extend "$(head -n 1 /tmp/o)" grep -q 'does not extend' /tmp/o
cron; t0=$(date +%s)
while [ -f /var/lib/howdah-shields/until ] && [ $(($(date +%s) - t0)) -lt 90 ]; do sleep 1; done; sleep 2
ok shields_cron_switches_back "after $(($(date +%s) - t0)) s; upload gets $(upload)" is_normal
sh_up up 30m --from-alert
ok shields_alert_cooldown "$(head -n 1 /tmp/o)" test "$(is_normal && grep -c 'ignored an alert' /tmp/o)" = 1
sh_up up 30m; sh_up down; tee -a /out/shields-output.txt < /tmp/o; chmod 666 /out/shields-output.txt
ok shields_down_by_hand "$(head -n 1 /tmp/o)" is_normal
sh_up up 30m; echo '# an admin was here' >> $L; cp $L /tmp/edited; sh_up down
ok shields_keeps_your_edit "$(head -n 1 /tmp/o)" test "$rc $(cmp $L /tmp/edited && echo same)" = '1 same'
