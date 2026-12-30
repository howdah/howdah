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
cp $IN/../prometheus/howdah-check.php $S/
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
mkdir -p /run/php; cp $IN/howdah-check-nginx.conf /etc/nginx/conf.d/
FPMD=/usr/local/etc/php-fpm.d; cp $IN/howdah-check-pool.conf $FPMD/
[ "$part" != samepool ] || { sed -i 's#unix:/run/php/howdah-check.sock#127.0.0.1:9000#' /etc/nginx/conf.d/howdah-check-nginx.conf; rm /usr/local/etc/php-fpm.d/howdah-check-pool.conf; }
case $part in *pool) # two workers, and a reload that waits for running requests
  printf '[global]\nprocess_control_timeout = 10s\n[www]\npm = static\npm.max_children = 2\n' > $FPMD/zzz.conf
  echo '<?php $t = time() + 20; while (time() < $t) { usleep(100000); }' > $S/slow.php ;; esac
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
  mkdir /tmp/stub; printf '#!/bin/sh\necho "$*" >> /tmp/mktemp.log\nexec /usr/bin/mktemp "$@"\n' > /tmp/stub/mktemp; chmod +x /tmp/stub/mktemp
  rc=0; PATH=/tmp/stub:$PATH:/src/tools $IN/howdah-evidence.sh --request-id "$id" --docroot $S --upload-dir uploads \
    --quarantine /root/quarantine --out /root/case2 $EV > /tmp/ev || rc=$?
  ok evidence_file_gone "exit $rc, no command printed" test "$rc $(grep -c -- --apply /tmp/ev)" = '1 0'
  ok evidence_file_gone_report "$(tail -n 1 /tmp/ev)" sh -c 'tail -n 1 /tmp/ev | grep -qx "Evidence: /root/case2" && cd /root/case2 && sha256sum -c --quiet SHA256SUMS'
  ok evidence_snapshot_place 'the snapshot was beside --out, and it is gone' \
    sh -c 'grep -q "/root/case2\.tmp\." /tmp/mktemp.log && ! ls -d /root/case2.tmp.* 2>/dev/null'

  # An event without a digest is an open question, so not exit 0.
  echo '{"action":"log","layer":4,"rule":"upload_exec","reason":"x"}' > /tmp/nodigest
  rc=0; $IN/howdah-manifest.sh check /root/manifest.txt $S /tmp/nodigest > /tmp/o || rc=$?
  ok manifest_no_digest "exit $rc: $(cat /tmp/o)" test "$rc $(cut -c1-9 /tmp/o)" = '1 NO DIGEST'
  # A FIFO instead of a file must not hang either script.
  mkfifo /tmp/fifo
  rc=0; timeout 5 $IN/howdah-manifest.sh check /root/manifest.txt $S /tmp/fifo > /tmp/o 2>&1 || rc=$?
  ok manifest_fifo "exit $rc: $(cat /tmp/o)" test $rc = 2
  rc=0; timeout 5 $IN/howdah-evidence.sh --request-id "$id" --docroot $S --upload-dir uploads \
    --quarantine /root/quarantine --out /root/case3 /tmp/fifo > /tmp/o 2>&1 || rc=$?
  ok evidence_fifo "exit $rc: $(cat /tmp/o)" test $rc = 2
  # Two copies of the upload, and a line of the same request that is not valid UTF-8.
  echo '<?php echo "lab stand-in";' | tee "$S/uploads/a.php" > "$S/uploads/b c.php"
  printf '{"action":"log","client_ip":"","request_id":"%s","rule":"x\377y","ts":"1","uri":"/"}\n' "$id" > /tmp/raw
  rc=0; PATH=$PATH:/src/tools $IN/howdah-evidence.sh --request-id "$id" --docroot $S --upload-dir uploads \
    --quarantine /root/quarantine2 --out /root/case4 $EV /tmp/raw > /tmp/ev || rc=$?
  tail -n 1 /root/case4/request.jsonl > /tmp/copied
  ok evidence_exact_bytes 'a line with a byte that is not UTF-8 is copied exactly' cmp /tmp/copied /tmp/raw
  ok evidence_two_copies "$(grep -e --apply /tmp/ev | tail -n 1)" \
    grep -q -e "--apply -- '$S/uploads/a.php' '$S/uploads/b c.php'\$" /tmp/ev
  exit 0
fi

# ---- shields ----
cp $IN/howdah-shields /usr/local/sbin/; cp $IN/howdah.strict.toml /etc/howdah/
sed -e 's#^FPM=.*#FPM=/usr/local/sbin/php-fpm#' \
    -e "s#^RELOAD=.*#RELOAD='kill -USR2 \$(cat /run/php-fpm.pid)'#" $IN/shields.conf > /etc/howdah/shields.conf
cp /etc/howdah/shields.conf /tmp/hooks.conf
no_hooks() { sed -i "s/^ON_UP=.*/ON_UP=''/; s/^ON_DOWN=.*/ON_DOWN=''/; /^  o=/d; /^  ! fail2ban/d" /etc/howdah/shields.conf; }
hooks() { cp /tmp/hooks.conf /etc/howdah/shields.conf; }
chmod 600 /etc/howdah/shields.conf; chown root:root /etc/howdah/*
cp /etc/howdah/howdah.toml /tmp/normal; cp /etc/howdah/howdah.strict.toml /tmp/strict
L=/etc/howdah/howdah.toml; ST=/var/lib/howdah-shields
upload() { curl -s -o /dev/null -w '%{http_code}' -H 'X-Lab-Addr: 198.51.100.4' -F 'f=@/tmp/normal' http://127.0.0.1/index.php; }
is_normal() { cmp -s $L /tmp/normal && [ "$(upload)" = 200 ]; }
is_strict() { cmp -s $L /etc/howdah/howdah.strict.toml && [ "$(upload)" = 403 ]; }
sh_up() { rc=0; t0=$(date +%s); timeout 100 howdah-shields "$@" > /tmp/o 2>&1 || rc=$?; took=$(($(date +%s) - t0)); cat /tmp/o; }

case $part in *pool)
  no_hooks; howdah-shields tick
  # 40 requests of 20 seconds for 2 workers: the site itself no longer answers
  i=0; while [ $i -lt 40 ]; do curl -s -o /dev/null -m 200 http://127.0.0.1/slow.php & i=$((i+1)); done; sleep 1
  if [ $part = ownpool ]; then
    sh_up up 30m
    ok load_own_pool_up "exit $rc after $took s: $(tail -n 1 /tmp/o)" test "$rc $(cmp $L /tmp/strict && echo strict)" = '0 strict'
    sh_up down
    ok load_own_pool_down "exit $rc after $took s: $(tail -n 1 /tmp/o)" test "$rc $(cmp $L /tmp/normal && echo normal)" = '0 normal'
  else
    sh_up up 30m
    ok load_refuses_soon "exit $rc after $took s: $(tail -n 1 /tmp/o)" \
      test "$rc $(cmp $L /tmp/normal && echo normal) $([ $took -le 20 ] && echo soon)" = '1 normal soon'
    sh_up up 30m --no-check
    ok load_no_answer_stays_up "exit $rc after $took s: $(tail -n 1 /tmp/o)" \
      test "$rc $(cmp $L /tmp/strict && echo strict) $(ls $ST/until)" = "3 strict $ST/until"
  fi
  exit 0 ;;
esac

rm -f /etc/fail2ban/jail.d/*.conf
cp /src/docs/integrations/fail2ban/filter.d/howdah.conf /etc/fail2ban/filter.d/
cp /src/docs/integrations/fail2ban/jail.d/howdah.conf /etc/fail2ban/jail.d/
printf '[howdah]\nbanaction = dummy\n' > /etc/fail2ban/jail.d/zz-lab.local   # no firewall in a container
fail2ban-client start > /dev/null; sleep 1
# three posts of text that looks like SQL, as a visitor may write it in a support form
posts() { for i in 1 2 3; do curl -s -o /dev/null -w '%{http_code} ' -H "X-Lab-Addr: $1" \
  --data-urlencode "text=my query is ' OR '1'='1" http://127.0.0.1/index.php; done; }
blocks() { grep -F "\"client_ip\":\"$1\"" $EV | grep -c '"action":"block"' || true; }
banned() { fail2ban-client get howdah banip | grep -Fq "$1"; }
wait_ban() { i=0; until banned "$1" || [ $i = 10 ]; do sleep 1; i=$((i+1)); done; banned "$1"; }
ignored() { fail2ban-client get howdah ignoreip | grep -cE ' (0\.0\.0\.0|::)(/0)?$' || true; }
expire() { echo 1000000000 > $ST/until; }

if [ $part = state ]; then
  # What a crash, a full disk or a person can leave behind, one damaged file at a time.
  no_hooks; howdah-shields tick
  for bad in empty garbage deleted; do
    sh_up up 30m; expire
    case $bad in empty) : > $ST/strict.sum ;; garbage) echo xx > $ST/strict.sum ;; deleted) rm /var/lib/howdah-shields/strict.sum ;; esac
    sh_up tick
    ok "state_strict_sum_$bad" "$(tail -n 1 /tmp/o)" is_normal
    howdah-shields down > /dev/null 2>&1 || true; cp /tmp/normal $L; kill -USR2 $(cat /run/php-fpm.pid); rm -f /var/lib/howdah-shields/until*; sleep 1
  done
  sh_up up 30m; rm /var/lib/howdah-shields/until; sh_up status
  ok state_until_deleted_status "$(cat /tmp/o)" not grep -qx down /tmp/o
  sh_up tick
  ok state_until_deleted "$(tail -n 1 /tmp/o)" is_normal
  cp /tmp/normal $L; kill -USR2 $(cat /run/php-fpm.pid); sleep 1
  sh_up up 30m; head -c 20 /tmp/normal > $ST/normal.toml; expire; sh_up tick
  ok state_normal_truncated "$(tail -n 1 /tmp/o)" is_normal
  cp /tmp/normal $L; rm -f /var/lib/howdah-shields/until; kill -USR2 $(cat /run/php-fpm.pid); sleep 1
  sh_up up 30m; : > $ST/normal.toml; : > $L.before-shields; expire; sh_up tick
  ok state_no_good_copy "exit $rc: $(tail -n 1 /tmp/o)" test "$rc $(is_strict && echo strict)" = '1 strict'
  sh_up tick; ok state_no_good_copy_repeats "exit $rc" grep -q 'STAYING STRICT' /tmp/o
  sh_up status; ok state_no_good_copy_status "$(tail -n 1 /tmp/o)" grep -q 'NO GOOD COPY' /tmp/o
  sh_up accept; ok state_accept_refuses_strict "exit $rc: $(tail -n 1 /tmp/o)" test $rc = 1
  cp /tmp/normal $L; sh_up accept; sleep 1
  ok state_repaired_by_hand "exit $rc: $(tail -n 1 /tmp/o)" test "$rc $(is_normal && echo n) $(howdah-shields status)" = '0 n down'

  # The ban tool fails at the wrong moment.
  hooks; howdah-shields tick
  sh_up up 30m; pid=$(cat /var/run/fail2ban/fail2ban.pid); kill -STOP $pid; sh_up down
  ok pause_frozen "exit $rc after $took s, the normal file is live, the pause is on record" \
    test "$([ $took -lt 60 ] && echo soon) $(is_normal && echo n) $(ls $ST/paused)" = "soon n $ST/paused"
  kill -CONT $pid; sleep 2; howdah-shields tick
  ok pause_frozen_resumed "entries left: $(ignored)" test "$(ignored) $(ls $ST/paused 2>/dev/null)" = '0 '
  sock=/var/run/fail2ban/fail2ban.sock
  sh_up up 30m; mv $sock $sock.x; sh_up down
  ok pause_unreachable "exit $rc: $(tail -n 1 /tmp/o)" test "$rc $(ls $ST/paused)" = "1 $ST/paused"
  mv $sock.x $sock; howdah-shields tick
  ok pause_unreachable_resumed "entries left: $(ignored)" test "$(ignored) $(ls $ST/paused 2>/dev/null)" = '0 '
  # reload and restart end the pause; the next cron run puts it back
  for how in reload restart; do
    sh_up up 30m
    if [ $how = reload ]; then fail2ban-client reload > /dev/null; else fail2ban-client stop > /dev/null; sleep 1; fail2ban-client start > /dev/null; fi
    sleep 2; lost=$(ignored); howdah-shields tick
    echo "posts: $(posts 198.51.100.8$lost)"; sleep 3
    ok "pause_after_$how" "entries after $how: $lost, after cron: $(ignored)" \
      test "$lost $(ignored) $(banned 198.51.100.8$lost && echo banned)" = '0 2 '
    howdah-shields down
  done
  # all records gone while strict is live: never resume, never say "down"
  sh_up up 30m; rm -f /var/lib/howdah-shields/until /var/lib/howdah-shields/*.sum; sh_up tick
  ok state_no_record "exit $rc: $(tail -n 1 /tmp/o)" test "$rc $(ignored)" = '1 2'
  cp /tmp/normal $L; kill -USR2 $(cat /run/php-fpm.pid); sleep 1; howdah-shields tick
  ok pause_ends_after_repair "entries left: $(ignored)" test "$(ignored)" = 0
  # the jail was paused and resumed many times: it still bans, with its action
  posts 198.51.100.89 > /dev/null; howdah-shields up 5m > /dev/null 2>&1; fail2ban-client set howdah delignoreip 0.0.0.0/0 > /dev/null; posts 198.51.100.89
  ok jail_still_bans "$(fail2ban-client get howdah actions | tail -n 1)" wait_ban 198.51.100.89
  howdah-shields down
  chmod 777 /etc/howdah; sh_up up 30m
  ok shields_refuses_open_directory "exit $rc: $(tail -n 1 /tmp/o)" test $rc = 1
  chmod 755 /etc/howdah
  me=$(hostname -i | cut -d' ' -f1)
  ok check_page_private "from another address: $(curl -s -o /dev/null -w '%{http_code}' "http://$me:8099/howdah-check.php")" \
    test "$(curl -s -o /dev/null -w '%{http_code}' "http://$me:8099/howdah-check.php") $(curl -s http://127.0.0.1:8099/howdah-check.php)" = '000 ok'
  exit 0
fi

sh_up up 30m
ok shields_needs_cron "$(tail -n 1 /tmp/o)" test "$rc $(is_normal && echo n)" = '1 n'
cp $IN/shields.cron /etc/cron.d/howdah-shields; chmod 644 /etc/cron.d/howdah-shields
howdah-shields tick
echo 'from_a_newer_version = true' | cat - /tmp/strict > /etc/howdah/howdah.strict.toml; sh_up up 30m
ok shields_refuses_broken_file "$(head -n 1 /tmp/o)" test "$rc $(is_normal && echo n)" = '1 n'
cp /tmp/strict /etc/howdah/howdah.strict.toml; chmod 666 /etc/howdah/howdah.strict.toml; sh_up up 30m
ok shields_refuses_writable_file "$(head -n 1 /tmp/o)" test "$rc $(is_normal && echo n)" = '1 n'
chmod 644 /etc/howdah/howdah.strict.toml; sed -i '/^max_parts/d' /etc/howdah/howdah.strict.toml; sh_up up 30m
ok shields_rolls_back 'a file the check shows not to be live is taken out again' test "$rc $(is_normal && echo n)" = '1 n'
cp /tmp/strict /etc/howdah/howdah.strict.toml
: > $ST/last-down   # the roll-back above counts as a period, forget it
howdah-shields tick
sh_up up 15s; cp /tmp/o /out/shields-output.txt
ok shields_up "$(head -n 1 /tmp/o); upload gets $(upload)" is_strict
echo "posts: $(posts 198.51.100.77)"
ok strict_blocks_text 'three posts of SQL-looking text gave three block lines' test "$(blocks 198.51.100.77)" = 3
echo '<?php echo "lab stand-in";' > $S/uploads/note.php; get 203.0.113.7 /uploads/note.php
ok strict_keeps_upload_exec 'upload_exec is still logged under the strict file' grep -q '"rule":"upload_exec"' $EV
HOWDAH_CHECK_PARTS=1 howdah-check web http://127.0.0.1/howdah-check.php > /tmp/o || true
ok strict_heartbeat "$(head -n 1 /tmp/o)" grep -q '^selftest marker:   flagged  (HTTP 200' /tmp/o
sh_up up 24h --from-alert
ok shields_alert_no_extend "$(head -n 1 /tmp/o)" grep -q 'does not extend' /tmp/o
cron; t0=$(date +%s)
while [ -f $ST/until ] && [ $(($(date +%s) - t0)) -lt 90 ]; do sleep 1; done; sleep 2
ok shields_cron_switches_back "after $(($(date +%s) - t0)) s; upload gets $(upload)" is_normal
i=0; while [ -f $ST/paused ] && [ $i -lt 20 ]; do sleep 1; i=$((i+1)); done
ok jail_resumed 'fail2ban ignores no more than before' \
  not sh -c 'fail2ban-client get howdah ignoreip | grep -Eq " (0\.0\.0\.0|::)(/0)?$"'
ok jail_paused 'the visitor with three blocks was not banned, and is not banned now' not banned 198.51.100.77
sh_up up 30m --from-alert
ok shields_alert_cooldown "$(head -n 1 /tmp/o)" test "$(is_normal && grep -c 'ignored an alert' /tmp/o)" = 1
no_hooks
sh_up up 30m; sh_up down; tee -a /out/shields-output.txt < /tmp/o; chmod 666 /out/shields-output.txt
ok shields_down_by_hand "$(head -n 1 /tmp/o)" is_normal
# the other side of the pause: without ON_UP the same visitor is banned
sh_up up 30m; posts 198.51.100.78; i=0; until banned 198.51.100.78 || [ $i = 10 ]; do sleep 1; i=$((i+1)); done
ok jail_without_pause_bans 'without ON_UP the jail bans that visitor' banned 198.51.100.78
# the same jail was paused and resumed above: its action is still there and still runs
ok jail_action_survives "action: $(fail2ban-client get howdah actions | tail -n 1)" \
  grep -rq '+198.51.100.78' /var/run/fail2ban/
howdah-shields down
# a damaged end time must bring the normal file back, not keep the strict one for ever
for bad in '' garbage 9999999999; do
  sh_up up 30m; printf '%s' "$bad" > $ST/until
  howdah-shields status; howdah-shields tick
  ok "shields_bad_until_${bad:-empty}" 'the next cron run switched back' is_normal
done
# a full state directory: an end time that is there survives, a new period is refused
fill() { dd if=/dev/zero of="$1/fill" bs=1k 2>/dev/null || true; }
sh_up up 30m; was=$(cat $ST/until); fill $ST; sh_up up 1h
ok shields_full_disk_extend "exit $rc: $(tail -n 1 /tmp/o)" test "$rc $(cat $ST/until)" = "1 $was"
rm /var/lib/howdah-shields/fill; howdah-shields down
howdah-shields tick; fill $ST; sh_up up 30m
ok shields_full_disk_up "exit $rc: $(tail -n 1 /tmp/o)" test "$rc $(is_normal && echo n)" = '1 n'
rm /var/lib/howdah-shields/fill; howdah-shields tick
# no room for the new live file: nothing half-written and nothing left over. ON_UP fills
# the disk, because it runs after the state is saved and before the switch.
cp /etc/howdah/shields.conf /tmp/plain.conf; no_fill="ON_DOWN='rm -f /etc/howdah/fill'"
sed -i "s#^ON_UP=.*#ON_UP='dd if=/dev/zero of=/etc/howdah/fill bs=1k || :'#; s#^ON_DOWN=.*#$no_fill#" /etc/howdah/shields.conf
sh_up up 30m; ls /etc/howdah; cp /tmp/plain.conf /etc/howdah/shields.conf
ok shields_no_leftover "exit $rc, no howdah.toml.new.* left" \
  test "$rc $(is_normal && echo n) $(ls /etc/howdah | grep -c '\.new\.')" = '1 n 0'
sh_up up 30m; echo '# an admin was here' >> $L; cp $L /tmp/edited; sh_up down
ok shields_keeps_your_edit "$(head -n 1 /tmp/o)" test "$rc $(cmp $L /tmp/edited && echo same)" = '1 same'
sh_up tick; ok edited_cron_repeats "exit $rc" grep -q 'was edited while shields were up' /tmp/o
sh_up status; ok edited_status "$(cat /tmp/o)" grep -q '^unclear: ' /tmp/o
sh_up accept
ok edited_accept "exit $rc: $(tail -n 1 /tmp/o)" test "$rc $(cmp $L /tmp/edited && echo same) $(howdah-shields status)" = '0 same down'
