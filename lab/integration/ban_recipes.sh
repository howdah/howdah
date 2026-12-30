#!/bin/sh
# Ban-recipe lab: the files that docs/integrations/smarter-bans.md describes, run
# in the real tools with event lines that the published Howdah wrote.
#
#   web container       php-fpm with Howdah 1.11.0 (detect), nginx, fail2ban
#                       (Debian's packages), set up by ban_recipes_container.sh
#   crowdsec container  CrowdSec v1.7.0, reading the same event file
#
# Checks who gets noticed and who must not be, the nginx slow lane from ban to
# unban, growing ban times, a broken nginx config, a fail2ban restart, and
# CrowdSec's captcha and ban decisions. No firewall and no bouncer: the
# default banaction is "dummy" and CrowdSec's decision list is read.
#
# Usage (repo root): lab/integration/ban_recipes.sh
# Needs Docker, and network access the first time. About a minute.
# Output is kept in $OUT_BASE/run.* (default: ~/.cache/howdah-recipes/bans).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HOWDAH_IMAGE="${HOWDAH_IMAGE:-ghcr.io/howdah/howdah:1.11.0-php8.3}"
CS_IMAGE="${CS_IMAGE:-crowdsecurity/crowdsec:v1.7.0}"
OUT_BASE="${OUT_BASE:-$HOME/.cache/howdah-recipes/bans}"
mkdir -p "$OUT_BASE"; OUT=$(mktemp -d "$OUT_BASE/run.XXXXXX"); chmod 755 "$OUT"
mkdir "$OUT/log" "$OUT/nginx"; chmod 777 "$OUT/log" "$OUT/nginx"; : > "$OUT/results.tsv"
WEB="howdah-recipe-bans-web-$$"; CS="howdah-recipe-bans-crowdsec-$$"
INT="$ROOT/docs/integrations"
N=198.51.100

# Both containers run with --rm, so stopping them removes them.
trap 'docker kill "$WEB" "$CS" >/dev/null 2>&1 || true' EXIT
row() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$OUT/results.tsv"; echo "  [$1] $2 $3: $4"; }
same() { # <tool> <check> <got> <want> <detail>
  if [ "$3" = "$4" ]; then row "$1" "$2" PASS "$5"; else row "$1" "$2" FAIL "$5: got '$3', want '$4'"; fi; }
web() { docker exec "$WEB" "$@"; }
lab() { web sh /src/lab/integration/ban_recipes_container.sh "$@"; }
code() { # <address> <path>: HTTP status
  web curl -s -m 10 -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $1" "http://127.0.0.1:8081$2"; }
wait_for() { # <seconds> <command...>
  _t=$(( $(date +%s) + $1 )); shift
  until "$@" >/dev/null 2>&1; do [ "$(date +%s)" -lt "$_t" ] || return 1; sleep 0.3; done; }
f2blog() { web grep -qF "$1" /var/log/fail2ban.log; }
listed() { web grep -qx "$1 1;" /etc/nginx/howdah/all.geo; }
unlisted() { ! listed "$1"; }
answers() { [ "$(code "$1" "$2")" = "$3" ]; }

echo "== start =="
docker build -q -t howdah-recipe-bans-image - >/dev/null <<EOF
FROM $HOWDAH_IMAGE
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends nginx-light fail2ban >/dev/null
EOF
docker run -d --rm --name "$WEB" -v "$ROOT":/src:ro -v "$OUT/log":/var/log/howdah -v "$OUT/nginx":/var/log/nginx howdah-recipe-bans-image sleep infinity >/dev/null
lab setup > "$OUT/setup.txt" 2>&1 || { cat "$OUT/setup.txt"; exit 1; }
docker run -d --rm --name "$CS" -e DISABLE_ONLINE_API=true -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true \
  -v "$INT/crowdsec/parsers/s01-parse/howdah-logs.yaml":/etc/crowdsec/parsers/s01-parse/howdah-logs.yaml:ro \
  -v "$INT/crowdsec/scenarios/howdah-probe-mix.yaml":/etc/crowdsec/scenarios/howdah-probe-mix.yaml:ro \
  -v "$INT/crowdsec/scenarios/howdah-probe-then-sink.yaml":/etc/crowdsec/scenarios/howdah-probe-then-sink.yaml:ro \
  -v "$INT/crowdsec/scenarios/howdah-trap-plus.yaml":/etc/crowdsec/scenarios/howdah-trap-plus.yaml:ro \
  -v "$INT/crowdsec/howdah-profiles.yaml":/etc/crowdsec/profiles.yaml.local:ro \
  -v "$INT/crowdsec/acquis.d/howdah.yaml":/etc/crowdsec/acquis.d/howdah.yaml:ro \
  -v "$INT/crowdsec/parsers/s01-parse/howdah-decoy.yaml":/etc/crowdsec/parsers/s01-parse/howdah-decoy.yaml:ro \
  -v "$INT/crowdsec/acquis.d/howdah-decoy.yaml":/etc/crowdsec/acquis.d/howdah-decoy.yaml:ro \
  -v "$OUT/nginx":/var/log/nginx:ro \
  -v "$OUT/log":/var/log/howdah:ro "$CS_IMAGE" >/dev/null
lab geo > "$OUT/geo.tsv" 2>&1 &
cs_up() { docker logs "$CS" 2>&1 | grep -q 'Starting processing data'; }
wait_for 90 cs_up || { docker logs "$CS" 2>&1 | tail -20; exit 1; }
docker exec "$CS" cscli allowlists create howdah-safe -d 'addresses never to act on' >/dev/null 2>&1
docker exec "$CS" cscli allowlists add howdah-safe $N.25 >/dev/null 2>&1
# An earlier ban, so that the next one is the second for this address.
docker exec "$CS" cscli decisions add --ip $N.30 --duration 1s >/dev/null 2>&1
wait
while IFS="$(printf '\t')" read -r a b c d; do row "$a" "$b" "$c" "$d"; done < "$OUT/geo.tsv"

echo "== traffic =="
lab traffic > "$OUT/codes.txt"
same howdah nothing_refused "$(sort "$OUT/codes.txt" | uniq -c | awk '{printf "%s=%s ",$2,$1}')" "200=104 404=6 " "log mode: every request answered (404 is the decoy page)"
EV="$OUT/log/events.log"
same howdah no_block_lines "$(grep -c '"action":"block"' "$EV" || true)" 0 "no block line in $(wc -l < "$EV" | tr -d ' ') events"
same howdah decoy_no_howdah_event "$(grep -cE '"layer":4|old-admin' "$EV" || true)" 0 "decoy visits write no Howdah event, so no Layer 4 alert"
same nginx decoy_log "$(sed "s/.*client_ip\":\"//; s/\".*//" "$OUT/nginx/howdah-decoy.log" | tr "\n" " ")" "$N.25 $N.29 2001:db8:0:7::5 $N.30 " "visits from another site or prefetched (.31) are not logged, error_page does not hide the others"

echo "== fail2ban =="
wait_for 20 f2blog "[howdah-trap] Ban $N.30" || true
wait_for 20 f2blog "[howdah-mix] Ban $N.22" || true
wait_for 20 f2blog "[howdah-suspect] Ban $N.28" || true
wait_for 20 f2blog "[howdah-strong] Ban $N.34" || true
sleep 2
jail() { web sed -n "s/.*\[howdah-$1\] Ban //p" /var/log/fail2ban.log | sort -u | tr '\n' ' '; }
same fail2ban suspect "$(jail suspect)" "$N.21 $N.28 " "slow lane after 10 findings; 5 repeats of one form (.20) are not enough"
same fail2ban strong "$(jail strong)" "$N.23 $N.34 " "three values that reached a query or a command; one (.24) is not enough"
same fail2ban trap "$(jail trap)" "$N.29 $N.30 2001:db8:0:7::5 " "opened the decoy page"
same fail2ban mix "$(jail mix)" "$N.22 " "three different findings; 12 times the same one (.21, .28) is one"
free=PASS; for i in $N.20 $N.24 $N.25 $N.26 $N.27 $N.31 $N.32 $N.33 192.0.2.66 66.249.66.1; do
  web grep -E '\[howdah-(suspect|strong|trap|mix)\]' /var/log/fail2ban.log | grep -q "Ban $i\$" && free=FAIL
  listed "$i" && free=FAIL; done
row fail2ban never_listed $free "repeated form, single hit, ignored office, excepted, proposed, cross-site decoy visit, self-test, page that runs a program, planted client_ip, real Googlebot (needs DNS)"

echo "== nginx slow lane =="
wait_for 10 answers $N.21 /login.php 403 || true
same nginx login_refused "$(code $N.21 /login.php) $(code $N.20 /login.php)" "403 200" "login: listed address 403, other address 200"
same nginx ipv6_slash_64 "$(code 2001:db8:0:7:aaaa::9 /login.php) $(code 2001:db8:0:8::9 /login.php)" "403 200" "another address of the listed /64, and a different /64"
burst() { for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do code "$1" /contact.php; echo; done | sort | uniq -c | awk '{printf "%s=%s ",$2,$1}'; }
same nginx rate_limit "$(burst $N.21)/ $(burst $N.20)" "200=11 429=3 / 200=14 " "14 quick requests: listed / other address"
web fail2ban-client set howdah-suspect unbanip $N.21 >/dev/null
wait_for 5 answers $N.21 /login.php 200 || true
same nginx unban_by_hand "$(code $N.21 /login.php)" 200 "after fail2ban-client unbanip"
web fail2ban-client set howdah-suspect banip $N.22 >/dev/null; sleep 1.5
web fail2ban-client set howdah-suspect unbanip $N.22 >/dev/null; sleep 1.5
same nginx two_lists "$(code $N.22 /login.php)" 403 "on two lists, removed from one: still listed"
wait_for 40 f2blog "[howdah-suspect] Unban $N.28" || true
wait_for 5 answers $N.28 /login.php 200 || true
same nginx unban_by_time "$(code $N.28 /login.php)" 200 "after the ban time ran out"

echo "== repeat offender =="
wait_for 20 f2blog "[howdah-strong] Unban $N.34" || true
lab again >/dev/null
wait_for 15 f2blog "Increase Ban $N.34" || true
inc=$(web sed -n "s/.*\[howdah-strong\] Increase Ban $N.34 (\(.*\) ->.*/\1/p" /var/log/fail2ban.log | head -1)
same fail2ban second_ban_is_longer "$inc" "2 # 12s" "first ban 6 s, second 12 s (lab times)"

echo "== things that go wrong =="
web sh -c 'echo "nonsense;" > /etc/nginx/conf.d/broken.conf; sed -i "s#^    access_log off;#&\n    include /etc/nginx/conf.d/broken*.conf;#" /etc/nginx/nginx.conf'
web fail2ban-client set howdah-trap banip $N.40 >/dev/null; sleep 2.5
web grep -q 'unknown directive "nonsense"' /etc/nginx/howdah/reload.err && r=PASS || r=FAIL
[ "$(code $N.20 /login.php) $(code $N.40 /login.php)" = "200 200" ] || r=FAIL
row nginx broken_config $r "reload refused, site still answers with the old lists, message in reload.err"
web sh -c ': > /etc/nginx/conf.d/broken.conf'
web fail2ban-client set howdah-trap banip $N.41 >/dev/null
wait_for 6 answers $N.41 /login.php 403 || true
same nginx config_repaired "$(code $N.40 /login.php) $(code $N.41 /login.php)" "403 403" "the next change loads the missed one too"
lab forge
wait_for 10 listed 203.0.113.99 || true; sleep 2
web nginx -t >/dev/null 2>&1 && r=PASS || r=FAIL
web nginx -s stop; sleep 1; web nginx >/dev/null 2>&1 || r=FAIL
[ "$(code $N.20 /login.php) $(code 203.0.113.99 /login.php)" = "200 403" ] || r=FAIL
web grep -qE "^(1:2|dead|::|0)" /etc/nginx/howdah/all.geo && r=FAIL
row nginx forged_addresses $r "1:2, dead:beef, :::::, 0.0.0.0 and :: written to the log: nginx still stops and starts"
web fail2ban-client stop >/dev/null 2>&1; sleep 1
wait_for 6 answers $N.29 /login.php 200 || true
same fail2ban stop_empties_lists "$(code $N.29 /login.php)" 200 "fail2ban stopped: nobody stays listed"
web fail2ban-client -x start >/dev/null 2>&1
wait_for 10 answers $N.29 /login.php 403 || true
same fail2ban restart_restores "$(code $N.29 /login.php) $(code $N.20 /login.php)" "403 200" "after a restart the running bans are back"
echo "== undo =="
r=PASS; web sh -c "cd /etc/fail2ban/jail.d && mkdir /tmp/undo && mv howdah-*.conf zz-lab.local /tmp/undo/" ; web sh -c "printf '[sshd]\nenabled = false\n' > /etc/fail2ban/jail.d/zz-lab.local"
web fail2ban-client reload >/dev/null 2>&1 || r=FAIL
web sed -i "/howdah-suspect-/d" /etc/nginx/nginx.conf; web nginx -t >/dev/null 2>&1 || r=FAIL
web sed -i "/howdah-suspect.conf/d" /etc/nginx/nginx.conf; web mv /etc/nginx/conf.d/howdah-suspect.conf /tmp/undo/; web nginx -t >/dev/null 2>&1 || r=FAIL
web mv /etc/nginx/howdah /usr/local/sbin/howdah-geo /tmp/undo/; web nginx -t >/dev/null 2>&1 || r=FAIL
web nginx -s stop; sleep 1; web nginx >/dev/null 2>&1 || r=FAIL; answers $N.29 /login.php 200 || r=FAIL
row nginx undo $r "jails, then snippets, then conf.d file, then lists: nginx starts after every step"
web cat /var/log/fail2ban.log > "$OUT/fail2ban.log"

echo "== CrowdSec =="
dec() { docker exec "$CS" cscli decisions list -a -o raw 2>/dev/null | awk -F, -v t="$1" '$2=="crowdsec" && $5==t {sub(/^Ip:/,"",$3); print $4 "=" $3}' | sort -u | tr '\n' ' '; }
have_bans() { [ "$(dec ban)" = "$WANT" ]; }
WANT="howdah/howdah-probe-then-sink=$N.35 howdah/howdah-trap-plus=$N.30 "
wait_for 30 have_bans || true
docker exec "$CS" cscli decisions list -a -o raw > "$OUT/decisions.csv" 2>&1 || true
docker exec "$CS" cscli decisions list > "$OUT/decisions.txt" 2>&1 || true
docker logs "$CS" > "$OUT/crowdsec.log" 2>&1 || true
same crowdsec captcha "$(dec captcha)" "howdah/howdah-probe-mix=$N.22 " "three different findings: captcha"
same crowdsec ban "$(dec ban)" "$WANT" "probe then sink in another request; decoy page plus a finding"
free=PASS; for i in $N.20 $N.21 $N.24 $N.25 $N.26 $N.27 $N.28 $N.29 $N.31 $N.32 $N.33 $N.36 192.0.2.66 66.249.66.1; do
  grep -qF "Ip:$i," "$OUT/decisions.csv" && free=FAIL; done
row crowdsec never_decided $free "one finding repeated 12 times, single hit, one request with both lines (.36), allowlisted office, excepted, proposed, decoy page alone, planted client_ip"
hours() { grep -F "Ip:$1," "$OUT/decisions.csv" | grep crowdsec | grep -oE '[0-9]+h[0-9]+m' | head -1; }
case "$(hours $N.30) $(hours $N.35)" in
  1h5*\ *) row crowdsec second_ban_is_longer PASS "address with an earlier ban: $(hours $N.30) left; first ban: $(grep -F "Ip:$N.35," "$OUT/decisions.csv" | grep -oE '[0-9]+m[0-9]+s' | head -1) left" ;;
  *) row crowdsec second_ban_is_longer FAIL "$(hours $N.30) / $(hours $N.35)" ;;
esac

echo
awk -F'\t' '{t++; c[$3]++} END{printf "ban recipes: %d checks   PASS: %d   FAIL: %d\n", t, c["PASS"], c["FAIL"]}' "$OUT/results.tsv"
echo "output: $OUT"
if grep -q "	FAIL	" "$OUT/results.tsv"; then exit 1; fi
