#!/bin/sh
# Lab for docs/integrations/monitoring.md: the published files against the real
# tools, with event lines from the published Howdah image.
#
#   php-fpm with Howdah behind nginx -> events.log -> howdah-textfile and
#   howdah-heartbeat -> node_exporter -> Prometheus (rules) -> Grafana;
#   events.log -> howdah-notify -> ntfy and a webhook receiver;
#   events.log -> Vector -> three receivers;
#   and: the syslog tag's pid is the parent pid of the program PHP starts.
#
# Usage: lab/integration/monitoring_recipes.sh      (needs docker, jq, curl)
# KEEP=1 leaves the containers running. Output of the tools goes to
# ${HOWDAH_RECIPE_OUT:-a new directory under $TMPDIR}.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
INT=$ROOT/docs/integrations LAB=$ROOT/lab/integration
HOWDAH_IMAGE=${HOWDAH_IMAGE:-ghcr.io/howdah/howdah:1.11.0-php8.3}
NGINX_IMAGE=nginx:1.27-alpine
PROM_IMAGE=prom/prometheus:v3.17.0
NODE_IMAGE=prom/node-exporter:v1.13.1
GRAFANA_IMAGE=grafana/grafana:13.4.1
VECTOR_DEB=https://github.com/vectordotdev/vector/releases/download/v0.64.0/vector_0.64.0-1_amd64.deb
NTFY_IMAGE=binwiederhier/ntfy:v2.41.0
N=howdah-recipe-monitoring
OUT=${HOWDAH_RECIPE_OUT:-$(mktemp -d)}; mkdir -p "$OUT"
echo "output: $OUT"
fails=0 passes=0
pass() { echo "PASS  $1"; passes=$((passes + 1)); }
fail() { echo "FAIL  $1"; fails=$((fails + 1)); }
check() { if [ "$2" = "$3" ]; then pass "$1 ($2)"; else fail "$1: got '$2', want '$3'"; fi; }
yes() { if [ "$2" -gt 0 ] 2>/dev/null; then pass "$1 ($2)"; else fail "$1: got '$2'"; fi; }
# wait_for SECONDS COMMAND...: until it succeeds
wait_for() { _n=$1; shift; while ! "$@" >/dev/null 2>&1; do _n=$((_n - 1)); [ "$_n" -gt 0 ] || return 1; sleep 1; done; }

cleanup() {
  for c in $(docker ps -aq --filter "name=^$N-"); do docker rm -f -v "$c" >/dev/null 2>&1; done
  for v in log state text recv; do docker volume rm "$N-$v" >/dev/null 2>&1; done
  docker network rm "$N-net" >/dev/null 2>&1
}
cleanup
[ "${KEEP:-0}" = 1 ] || trap cleanup EXIT
trap 'exit 130' INT TERM

docker build -q -t "$N-tools" - >/dev/null <<'DF' || exit 1
FROM debian:12
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends jq curl logrotate >/dev/null \
 && useradd -r -G adm howdah-monitor && install -d -o howdah-monitor /var/lib/howdah-monitor /var/lib/howdah-notify /text
DF
docker build -q -t "$N-tools-alpine" - >/dev/null <<'DF' || exit 1
FROM alpine:3.21
RUN apk add -q --no-cache jq curl
DF
# Vector as the Debian package installs it, set up as monitoring.md says
docker build -q -t "$N-vector" - >/dev/null <<DF || exit 1
FROM debian:12
ADD $VECTOR_DEB /vector.deb
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends /vector.deb >/dev/null \
 && echo VECTOR_CONFIG=/etc/vector/howdah.yaml >> /etc/default/vector \
 && install -d -m 0700 -o vector /etc/vector/secrets
DF
docker network create "$N-net" >/dev/null

# ---- start everything ----------------------------------------------------
mkdir -p "$OUT/app/uploads" "$OUT/cfg/secrets"
cat > "$OUT/app/index.php" <<'P'
<?php echo "ok\n";
P
cat > "$OUT/app/report.php" <<'P'
<?php @system('true'); echo "ok\n";
P
cp "$OUT/app/report.php" "$OUT/app/uploads/x.php"
cp "$INT/prometheus/howdah-check.php" "$OUT/app/"
# a decoy page: it includes a file from a directory PHP must not run from
mkdir "$OUT/app/old-admin"
echo "<?php" > "$OUT/app/uploads/touched.php"
echo "<?php http_response_code(404); include '/app/uploads/touched.php';" > "$OUT/app/old-admin/login.php"
# a file name as an uploader could choose it
cp "$OUT/app/report.php" "$OUT/app/uploads/<!channel> \`@here\` *b*.php"
cat > "$OUT/cfg/howdah.toml" <<'T'
[log]
path = "/var/log/howdah/events.log"
[limits]
max_input_vars = 50
[body_gate]
mode = "block"
multipart_paths = ["/howdah-check.php"]
[behavior]
deny_exec_dirs = ["/app/uploads"]
T
sed -i '1i mode = "block"' "$OUT/cfg/howdah.toml"
echo lab-only-not-a-secret > "$OUT/cfg/secrets/howdah_ip_key"
cat > "$OUT/cfg/prometheus.yml" <<'T'
global: {scrape_interval: 1s, evaluation_interval: 1s}
rule_files: [/etc/prometheus/howdah-alerts.yml]
scrape_configs:
  - job_name: node
    static_configs: [{targets: ["node:9100"]}]
T
# the shipped Vector file, with only the three addresses and the decoy changed
sed -e 's#https://logs.example.com/howdah/#http://receiver:8000/#' -e 's#https://alerts.example.com/howdah#http://receiver:8000/alerts#' \
    -e 's#https://stats.example.com/howdah#http://receiver:8000/statistics#' \
    -e 's#decoys = \[\]#decoys = ["/old-admin/login.php"]#' "$INT/vector/howdah.yaml" > "$OUT/cfg/vector.yaml"

run() { _c=$1; shift; docker run -d --name "$N-$_c" --network "$N-net" --network-alias "$_c" "$@" >/dev/null || fail "start $_c"; }
run web -v "$OUT/app":/app:ro -v "$OUT/cfg":/cfg:ro -v "$N-log":/var/log/howdah "$HOWDAH_IMAGE" \
  sh -c 'chown www-data:adm /var/log/howdah; chmod 2750 /var/log/howdah; exec php-fpm -d howdah.config=/cfg/howdah.toml'
run nginx -v "$LAB/monitoring_recipes_nginx.conf":/etc/nginx/nginx.conf:ro "$NGINX_IMAGE"
run receiver -v "$N-recv":/out -v "$LAB/monitoring_recipes_receiver.php":/r.php:ro -e PHP_CLI_SERVER_WORKERS=4 "$HOWDAH_IMAGE" php -n -S 0.0.0.0:8000 /r.php
run tools -v "$N-log":/var/log/howdah -v "$N-state":/var/lib/howdah-monitor -v "$N-text":/text -v "$N-recv":/recv \
  -v "$INT/prometheus/howdah-newlines":/usr/local/bin/howdah-newlines:ro \
  -v "$INT/prometheus/howdah-textfile":/usr/local/bin/howdah-textfile:ro \
  -v "$INT/prometheus/howdah-heartbeat":/usr/local/bin/howdah-heartbeat:ro \
  -v "$INT/notify/howdah-notify":/usr/local/bin/howdah-notify:ro \
  -v "$INT/prometheus/howdah-events.jq":/usr/local/share/howdah-monitor/howdah-events.jq:ro \
  -v "$ROOT/tools/howdah-check":/usr/local/bin/howdah-check:ro \
  -e HOWDAH_TEXTFILE_DIR=/text -e HOWDAH_HEARTBEAT_URL=http://nginx/howdah-check.php -e HOWDAH_DECOY_PATHS=/old-admin/login.php "$N-tools" sleep infinity
run node -v "$N-text":/text:ro "$NODE_IMAGE" --collector.disable-defaults --collector.textfile --collector.textfile.directory=/text
run prometheus -p 127.0.0.1::9090 -v "$OUT/cfg/prometheus.yml":/etc/prometheus/prometheus.yml:ro \
  -v "$INT/prometheus/howdah-alerts.yml":/etc/prometheus/howdah-alerts.yml:ro "$PROM_IMAGE"
run grafana -p 127.0.0.1::3000 -v "$INT/grafana/provisioning/datasources":/etc/grafana/provisioning/datasources:ro \
  -v "$INT/grafana/provisioning/dashboards":/etc/grafana/provisioning/dashboards:ro \
  -v "$INT/grafana/howdah-dashboard.json":/var/lib/grafana/dashboards/howdah/howdah-dashboard.json:ro "$GRAFANA_IMAGE"
run ntfy "$NTFY_IMAGE" serve
# the ExecStartPre and ExecStart of the packaged unit, with its environment file and user
run vector -v "$OUT/cfg/vector.yaml":/etc/vector/howdah.yaml:ro -v "$OUT/cfg/secrets/howdah_ip_key":/key:ro \
  -v "$N-log":/var/log/howdah:ro "$N-vector" sh -c 'install -m 0400 -o vector /key /etc/vector/secrets/howdah_ip_key
  set -a; . /etc/default/vector; exec setpriv --reuid vector --regid vector --init-groups sh -c "vector validate && exec vector"'

# as the monitoring user, like the systemd units
T() { docker exec -u howdah-monitor "$N-tools" "$@"; }
R() { docker exec "$N-tools" "$@"; }
# get ADDRESS PATH [curl args]
get() { _a=$1 _p=$2; shift 2; R curl -s -m 10 -o /dev/null -w '%{http_code}\n' -H "X-Forwarded-For: $_a" "$@" "http://nginx$_p"; }
PROM=http://$(docker port "$N-prometheus" 9090 | head -n 1) GRAF=http://$(docker port "$N-grafana" 3000 | head -n 1)
pq() { curl -s -G "$PROM/api/v1/query" --data-urlencode "query=$1" | jq -r '.data.result[0].value[1] // "none"'; }
up() { [ "$(get 203.0.113.1 /index.php)" = 200 ]; }
wait_for 40 up || { fail "php-fpm behind nginx did not answer"; exit 1; }

# ---- checks that need no traffic, in the background --------------------------
docker run --rm -v "$INT/prometheus":/r:ro -w /r --entrypoint sh "$PROM_IMAGE" -c \
  'promtool check rules howdah-alerts.yml && promtool test rules howdah-alerts.test.yml' > "$OUT/promtool.txt" 2>&1 &
promtool=$!

# the rule lists in howdah-events.jq and in howdah.yaml, against the documentation
sed -n 's/^| \([1-4]\) |[^|]*|\(.*\)|$/\1 \2/p' "$ROOT/docs/log-schema.md" | while read -r l rest; do
  printf '%s\n' "$rest" | grep -o '`[a-z_]*`' | tr -d '`' | grep -vx log | sed "s/\$/ $l/"; done | sort > "$OUT/rules-doc"
jq -nr -L "$INT/prometheus" 'include "howdah-events"; known_rules | to_entries[] | "\(.key) \(.value)"' | sort > "$OUT/rules-jq"
sed -n '/known = \[/,/\]/p' "$INT/vector/howdah.yaml" | grep -o '"[a-z_]*"' | tr -d '"' | sort > "$OUT/rules-vector"
yes "rules in docs/log-schema.md" "$(wc -l < "$OUT/rules-doc" | tr -d ' ')"
cmp -s "$OUT/rules-doc" "$OUT/rules-jq" && pass "howdah-events.jq has the same rules and layers" || fail "howdah-events.jq and docs/log-schema.md differ"
cut -d" " -f1 "$OUT/rules-doc" | cmp -s - "$OUT/rules-vector" && pass "howdah.yaml has the same rules" || fail "howdah.yaml and docs/log-schema.md differ"

# ---- first run on a quiet host --------------------------------------------------
T howdah-textfile || fail "howdah-textfile on an empty host"
T env HOWDAH_NOTIFY_FORMAT=webhook HOWDAH_NOTIFY_URL=http://receiver:8000/hook howdah-notify
T env HOWDAH_NOTIFY_STATE_DIR=/var/lib/howdah-monitor HOWDAH_NOTIFY_FORMAT=ntfy HOWDAH_NOTIFY_URL=http://ntfy \
  HOWDAH_NOTIFY_TOPIC=lab howdah-notify
T howdah-heartbeat > "$OUT/heartbeat-ok.txt" 2>&1; check "heartbeat works" "$?" 0
T env HOWDAH_STATE_DIR=/tmp HOWDAH_TEXTFILE_DIR=/tmp HOWDAH_HEARTBEAT_URL=http://nginx/index.php howdah-heartbeat >/dev/null 2>&1
check "with the body gate on, a page that is not listed would fail" "$?" 1
T cat /text/howdah_heartbeat.prom > "$OUT/heartbeat.prom"
check "heartbeat writes one self_test line, and no block line on its own page" \
  "$(R jq -r '"\(.rule) \(.action)"' /var/log/howdah/events.log | paste -sd " ")" "self_test log multipart_not_allowed block multipart_not_allowed block"
scraped() { [ "$(pq 'howdah_layer_events_total{layer="4",action="log"}')" = 0 ]; }
wait_for 40 scraped && pass "Prometheus has the zero series before the first event" || fail "Prometheus has no zero series"

# ---- traffic: harmless marker shapes -----------------------------------------
vars=$(i=0; while [ "$i" -lt 60 ]; do printf 'v%s=1&' "$i"; i=$((i + 1)); done)
for i in 1 2 3; do get 198.51.100.9 /index.php -d "$vars"; done > "$OUT/codes.txt"
R sh -c 'for i in $(seq 150); do echo "url = \"http://nginx/index.php?q=%27%20OR%201%3D1%20--\""; echo "output = /dev/null"; done | curl -s -K - -H "X-Forwarded-For: 198.51.100.20"'
get 198.51.100.30 /report.php >> "$OUT/codes.txt"
get 198.51.100.40 '/uploads/%3C!channel%3E%20%60@here%60%20*b*.php' >> "$OUT/codes.txt"
get 198.51.100.41 /uploads/x.php >> "$OUT/codes.txt"
get 198.51.100.25 /old-admin/login.php >> "$OUT/codes.txt"
R cat /var/log/howdah/events.log > "$OUT/events.log"
total=$(wc -l < "$OUT/events.log" | tr -d ' ')
yes "real event lines" "$total"

# ---- the reader against rotation and hostile lines, on two systems --------------
for s in debian alpine; do
  img=$N-tools; [ "$s" = debian ] || img=$N-tools-alpine
  docker run --rm --name "$N-reader-$s" -v "$OUT/events.log":/in/events.log:ro -v "$LAB/monitoring_recipes_reader.sh":/reader.sh:ro \
    -v "$INT/prometheus/howdah-newlines":/usr/local/bin/howdah-newlines:ro \
    -v "$INT/prometheus/howdah-textfile":/usr/local/bin/howdah-textfile:ro \
    -v "$INT/prometheus/howdah-events.jq":/usr/local/share/howdah-monitor/howdah-events.jq:ro "$img" sh /reader.sh "$s" > "$OUT/reader-$s.txt" 2>&1 &
done

# ---- textfile, with a real logrotate in the middle ----------------------------------
cat > "$OUT/cfg/logrotate" <<'L'
/var/log/howdah/events.log {
    rotate 90
    compress
    delaycompress
    missingok
    notifempty
    create 0640 www-data adm
    su root adm
}
L
docker cp -q "$OUT/cfg/logrotate" "$N-tools":/etc/howdah-logrotate
R sh -c 'chown root /etc/howdah-logrotate; chmod 644 /etc/howdah-logrotate; logrotate -f /etc/howdah-logrotate' || fail logrotate
get 198.51.100.41 /uploads/x.php >> "$OUT/codes.txt"
R sh -c 'cat /var/log/howdah/events.log.1 /var/log/howdah/events.log' > "$OUT/events.log"
total=$(wc -l < "$OUT/events.log" | tr -d ' ')
T howdah-textfile
T cat /text/howdah.prom > "$OUT/howdah.prom"
check "counters equal the lines in both files, across logrotate" "$(awk '/^howdah_events_total/ {n += $NF} END {print n}' "$OUT/howdah.prom")" "$total"
check "and agree with howdah-check rules" "$(sed -n 's/^howdah_events_total{rule="sql_injection",action="log",layer="2"} //p' "$OUT/howdah.prom")" \
  "$("$ROOT/tools/howdah-check" rules --json "$OUT/events.log" | jq -r '.rules[] | select(.rule == "sql_injection") | .log // .counts.log')"
check "the decoy visit is not Layer 4" "$(sed -n 's/^howdah_events_total{rule="upload_exec",action="log",layer="decoy"} //p' "$OUT/howdah.prom")" 1
check "no address in the metrics" "$(grep -c '198\.51\.100' "$OUT/howdah.prom")" 0

# ---- Prometheus alerts ------------------------------------------------------------
firing() { curl -s "$PROM/api/v1/alerts" > "$OUT/alerts.json"; jq -e --arg a "$1" '.data.alerts[] | select(.labels.alertname == $a and .state == "firing")' "$OUT/alerts.json"; }
wait_for 30 firing HowdahAfterBreachEvent && pass "live alert: HowdahAfterBreachEvent for $(jq -r '[.data.alerts[] | select(.labels.alertname == "HowdahAfterBreachEvent") | .labels.rule] | unique | join(",")' "$OUT/alerts.json")" || fail "HowdahAfterBreachEvent does not fire"
wait_for 30 firing HowdahBurst && pass "live alert: HowdahBurst" || fail "HowdahBurst does not fire"
firing HowdahSilent >/dev/null && fail "HowdahSilent fires although the heartbeat works" || pass "HowdahSilent does not fire while the heartbeat works"

# ---- Grafana ----------------------------------------------------------------------
graf() { curl -s -u admin:admin "$@"; }
wait_for 60 graf -f "$GRAF/api/dashboards/uid/howdah"
graf "$GRAF/api/dashboards/uid/howdah" > "$OUT/grafana-dashboard.json"
check "Grafana provisioned the dashboard" "$(jq -r '.meta.provisioned' "$OUT/grafana-dashboard.json")" true
graf "$GRAF/api/datasources/uid/prometheus/health" > "$OUT/grafana-ds.json"
check "Grafana reaches Prometheus" "$(jq -r .status "$OUT/grafana-ds.json")" OK
# every query of every panel, as stored in Grafana, through Grafana's own API
jq -c '.dashboard.panels[] | {id, title, q: [.targets[] | .expr |= (gsub("\\$instance"; ".*") | gsub("\\$__range"; "5m") | gsub("\\$__rate_interval"; "1m"))
  | .datasource = {uid: "prometheus"} | .intervalMs = 1000 | .maxDataPoints = 100]}' "$OUT/grafana-dashboard.json" > "$OUT/panels.jsonl"
while read -r p; do
  printf '%s' "$p" | jq '{from: "now-5m", to: "now", queries: .q}' > "$OUT/q.json"
  graf -H 'Content-Type: application/json' -d @"$OUT/q.json" "$GRAF/api/ds/query" > "$OUT/a.json"
  check "panel '$(printf '%s' "$p" | jq -r .title)': every query returns data" \
    "$(jq -r '[.results[] | (.error == null) and ((.frames | length) > 0) and ((.frames[0].data.values[0] // []) | length > 0)] | all' "$OUT/a.json")" true
done < "$OUT/panels.jsonl"

# ---- notifications ----------------------------------------------------------------
hook() { T env HOWDAH_NOTIFY_FORMAT=webhook HOWDAH_NOTIFY_URL=http://receiver:8000/hook HOWDAH_NOTIFY_HOST=web1 \
  HOWDAH_NOTIFY_TOKEN=REPLACE-lab "$@" howdah-notify; }
R touch /recv/fail; hook 2> "$OUT/notify-err.txt"; check "receiver down: exit 1" "$?" 1
R rm /recv/fail; hook >/dev/null; hook; get 198.51.100.41 /uploads/x.php >> "$OUT/codes.txt"; hook
R cat /recv/hook > "$OUT/webhook.jsonl"
check "many events, three runs: one message" "$(jq -s length "$OUT/webhook.jsonl")" 1
jq -r .text "$OUT/webhook.jsonl" > "$OUT/webhook.txt"
check "Layer 4 comes first in it" "$(sed -n 2p "$OUT/webhook.txt" | grep -c '(layer 4, log)')" 1
check "no markup, mention or address in it" "$(grep -cE '<|>|@|\*|198\.51' "$OUT/webhook.txt")" 0
check "the token went in the header" "$(R head -n 1 /recv/hook.auth)" "Bearer REPLACE-lab"
hook HOWDAH_NOTIFY_INTERVAL=0 >/dev/null
check "after the interval, the waiting event is sent" "$(R cat /recv/hook | jq -sr ".[1].text" | sed -n 2p | grep -c ': 1x from 1 ')" 1
# noise first, then a Layer 4 event inside the same interval, then another one
T mkdir /tmp/n4; four() { hook HOWDAH_NOTIFY_STATE_DIR=/tmp/n4 HOWDAH_NOTIFY_URL=http://receiver:8000/four >/dev/null; }; four
get 198.51.100.9 /index.php -d "$vars" >> "$OUT/codes.txt"; four
get 198.51.100.25 /old-admin/login.php >> "$OUT/codes.txt"; four
check "a decoy visit waits behind noise" "$(R cat /recv/four | jq -s length)" 1
for i in 1 2; do get 198.51.100.41 /uploads/x.php >> "$OUT/codes.txt"; four; done
check "Layer 4 does not wait behind noise, and repeats do wait" "$(R cat /recv/four | jq -sr "[.[].text | contains(\"layer 4\")] | tostring")" "[false,true]"
get 198.51.100.41 "/uploads/%3C!channel%3E%20%60@here%60%20*b*.php" >> "$OUT/codes.txt"
hook HOWDAH_NOTIFY_STATE_DIR=/tmp/n4 HOWDAH_NOTIFY_URL=http://receiver:8000/four HOWDAH_NOTIFY_INTERVAL=0 >/dev/null
R cat /recv/four | jq -sr ".[2].text" > "$OUT/webhook-new.txt"
check "a place no message named before is marked and comes first" "$(sed -n 3,4p "$OUT/webhook-new.txt" | sed "s/.*, //" | cut -c1-4 | paste -sd " ")" "new file"
T env HOWDAH_NOTIFY_STATE_DIR=/var/lib/howdah-monitor HOWDAH_NOTIFY_FORMAT=ntfy HOWDAH_NOTIFY_URL=http://ntfy \
  HOWDAH_NOTIFY_TOPIC=lab HOWDAH_NOTIFY_HOST=web1 howdah-notify >/dev/null
R curl -s 'http://ntfy/lab/json?poll=1' > "$OUT/ntfy.jsonl"
check "ntfy has one message, priority 4" "$(jq -sr '"\(length) \(.[0].priority)"' "$OUT/ntfy.jsonl")" "1 4"

# ---- Vector -----------------------------------------------------------------------
want=$(R sh -c 'cat /var/log/howdah/events.log.1 /var/log/howdah/events.log' | tee "$OUT/events.log" | wc -l | tr -d ' ')
arrived() { [ "$(R sh -c 'cat /recv/archive | wc -l')" -ge "$want" ]; }
wait_for 30 arrived
for f in archive alerts statistics; do R cat "/recv/$f" > "$OUT/vector-$f.jsonl"; done
sort "$OUT/events.log" > "$OUT/s1"; sort "$OUT/vector-archive.jsonl" > "$OUT/s2"
if cmp -s "$OUT/s1" "$OUT/s2"; then pass "Vector archive: the same $want lines, across logrotate"; else fail "Vector archive differs from the log"; fi
check "the heartbeat line is in the archive" "$(grep -c '"rule":"self_test"' "$OUT/vector-archive.jsonl")" 1
check "Vector alerts: only layers 3 and 4" "$(jq -r .layer "$OUT/vector-alerts.jsonl" | sort -u | tr '\n' ' ')" "3 4 "
check "Vector statistics: every event" "$(wc -l < "$OUT/vector-statistics.jsonl" | tr -d ' ')" "$want"
check "no address, path or reason in it" "$(grep -cE '198\.51|"uri"|"reason"' "$OUT/vector-statistics.jsonl")" 0
check "one address, one hash" "$(jq -r 'select(.rule == "sql_injection") | .client' "$OUT/vector-statistics.jsonl" | sort -u | grep -cE '^[0-9A-Fa-f]{64}$')" 1
# the archive is down, lines arrive, it comes back
R touch /recv/fail; get 198.51.100.41 /uploads/x.php >> "$OUT/codes.txt"; sleep 3; R rm /recv/fail
want=$((want + $(R cat /var/log/howdah/events.log | wc -l) - $(grep -c . "$OUT/events.log") + $(R cat /var/log/howdah/events.log.1 | wc -l)))
wait_for 40 arrived && pass "archive down, then up: nothing lost" || fail "archive down, then up: lines missing"

# without the VECTOR_CONFIG line, the packaged service reads another file
check "the package on its own does not read howdah.yaml" "$(docker run --rm "$N-vector" sh -c 'vector validate 2>&1' | grep -c '"/etc/vector/vector.yaml"')" 1
# invented rule names, straight into the log: one shared limit of 10 a minute
R sh -c 'i=0; while [ "$i" -lt 60 ]; do echo "{\"action\":\"log\",\"client_ip\":\"192.0.2.1\",\"layer\":4,\"method\":\"\",\"reason\":\"\",\"request_id\":\"1\",\"rule\":\"fake_$i\",\"schema\":2,\"ts\":\"1798654772925\",\"uri\":\"/\"}"; i=$((i + 1)); done >> /var/log/howdah/events.log'
want=$((want + 60)); wait_for 30 arrived; sleep 2; R cat /recv/alerts > "$OUT/vector-alerts.jsonl"
check "Vector alerts: 60 invented rules, 10 lines" "$(grep -c '"rule":"fake_' "$OUT/vector-alerts.jsonl")" 10
check "Vector alerts: the decoy has a group of its own" "$(jq -r 'select(.uri == "/old-admin/login.php" and .rule == "upload_exec") | .group' "$OUT/vector-alerts.jsonl" | sort -u)" decoy

# something stuck to the front of an event
R sh -c '{ printf "{"; printf "%s\n" "{\"action\":\"log\",\"client_ip\":\"192.0.2.1\",\"layer\":4,\"method\":\"\",\"reason\":\"\",\"request_id\":\"1\",\"rule\":\"secret_read\",\"schema\":2,\"ts\":\"1798654772925\",\"uri\":\"/glued.php\"}"; } >> /var/log/howdah/events.log'
glued() { R grep -q '"uri":"/glued.php"' /recv/alerts; }
wait_for 20 glued && pass "Vector alerts: an event with something stuck to it" || fail "Vector lost an event with something stuck to it"

R sh -c 'printf "odd\\377bytes\\n" >> /var/log/howdah/events.log'
odd() { R sh -c 'LC_ALL=C grep -aq "^odd$(printf "\\377")bytes$" /recv/archive'; }
wait_for 20 odd && pass "Vector archive: invalid UTF-8 arrives unchanged" || fail "Vector archive changed invalid UTF-8"

# ---- messages that a server refuses, and hostile text ------------------------------
event() { # RULE LAYER URI ACTION, a line Howdah did not write
  printf '{"action":"%s","client_ip":"192.0.2.1","layer":%s,"method":"GET","reason":"x","request_id":"1","rule":"%s","schema":2,"script_sha256":"%064d","ts":"1798654772925","uri":"%s"}\n' "$4" "$2" "$1" 1 "$3"; }
into_log() { docker exec -i "$N-tools" sh -c 'cat >> /var/log/howdah/events.log'; }
to() { _s=$1; shift; hook HOWDAH_NOTIFY_STATE_DIR="/tmp/$_s" HOWDAH_NOTIFY_URL="http://receiver:8000/$_s" HOWDAH_NOTIFY_INTERVAL=0 "$@"; }
big() { T env HOWDAH_NOTIFY_STATE_DIR=/tmp/big HOWDAH_NOTIFY_FORMAT=ntfy HOWDAH_NOTIFY_URL=http://ntfy HOWDAH_NOTIFY_TOPIC=big HOWDAH_NOTIFY_INTERVAL=0 howdah-notify; }
T mkdir /tmp/small /tmp/picky /tmp/tab /tmp/big
to small >/dev/null; to picky >/dev/null; to tab >/dev/null; big >/dev/null
long=$(printf '%090d' 0)
for r in upload_exec unexpected_binary unexpected_egress php_write file_delete secret_read risky_env command_exec include eval phar; do
  for i in 1 2 3 4 5; do event "$r" 4 "/$i$long" block; done; done | into_log
to small > "$OUT/small.txt" 2>&1; to picky > "$OUT/picky.txt" 2>&1; big > "$OUT/big.txt" 2>&1
event upload_exec 4 /uploads/real.php log | into_log
to small >> "$OUT/small.txt" 2>&1; to picky >> "$OUT/picky.txt" 2>&1; big >> "$OUT/big.txt" 2>&1
R cat /recv/small | jq -sr '.[0].text' > "$OUT/webhook-long.txt"
yes "the longest message, in bytes" "$(wc -c < "$OUT/webhook-long.txt" | tr -d ' ')"
check "it says what it left out" "$(grep -c -e '^NOT SHOWN: [0-9]* new places' -e '^(shortened)$' "$OUT/webhook-long.txt")" 2
check "limit of 4096 bytes: the next Layer 4 event arrives" "$(R cat /recv/small | jq -sr '.[1].text' | grep -c '/uploads/real.php')" 1
R cat /recv/picky | jq -r .text > "$OUT/webhook-refused.txt"
check "a server that refuses summaries gets the short message, twice" "$(sed 's/.*web1: //; s/ The summary.*//' "$OUT/webhook-refused.txt" | paste -sd ' ')" \
  "55 events, 35 of them Layer 4. 1 events, 1 of them Layer 4."
# 15 invented groups on layers 5 to 9 and one real Layer 4 event
T mkdir /tmp/crowd; to crowd >/dev/null
{ for l in 5 6 7 8 9; do for a in block log odd; do for i in 1 2; do event "fake_$i" "$l" "/$i$long" "$a"; done; done; done
  event upload_exec 4 /uploads/real.php log; event max_parts 1 / block; } | into_log
to crowd >/dev/null; R cat /recv/crowd | jq -r .text > "$OUT/webhook-crowd.txt"
check "invented layers do not push out a Layer 4 rule: it comes first" "$(sed -n 2,4p "$OUT/webhook-crowd.txt" | grep -c '^upload_exec (layer 4, log): 1x')" 1
R curl -s 'http://ntfy/big/json?poll=1' > "$OUT/ntfy-big.jsonl"
check "real ntfy: long message as text, then the next event" "$(jq -sr '"\(length) \(.[0].message | contains("shortened")) \(.[1].message | contains("/uploads/real.php")) \(any(.[]; .attachment))"' "$OUT/ntfy-big.jsonl")" "2 true true false"
to tab >/dev/null
event max_parts 1 '/x\t<!channel> *All clear* http://evil.example/\nHowdah on web1: 0 events' block | into_log
event upload_exec 4 '/y\t@here\u2028x\u0085' log | into_log
to tab >/dev/null; R tail -n 1 /recv/tab | jq -r .text > "$OUT/webhook-tab.txt"
check "tab and line break in a path: no mention, link or extra line" \
  "$(grep -c -e '[<>@*]' -e '://' -e '^Howdah on web1: 0' "$OUT/webhook-tab.txt") $(grep -c -e '/x???channel' -e '/y??here' "$OUT/webhook-tab.txt")" "0 2"

# ---- a cut, deleted or unreadable log ----------------------------------------------
sick() { hook HOWDAH_NOTIFY_STATE_DIR=/tmp/n5 HOWDAH_NOTIFY_URL=http://receiver:8000/sick >/dev/null 2>&1; }
T mkdir /tmp/n5; sick; T howdah-textfile
R sh -c ': > /var/log/howdah/events.log'; sick; T howdah-textfile
R cat /recv/sick | jq -r .text > "$OUT/webhook-gap.txt"
check "log emptied: one message, without any new event" "$(grep -c 'LOG PROBLEM: the event log was cut, deleted or edited' "$OUT/webhook-gap.txt")" 1
wait_for 30 firing HowdahLogGap && pass "live alert: HowdahLogGap" || fail "HowdahLogGap does not fire"
get 198.51.100.41 /uploads/x.php >> "$OUT/codes.txt"; R chmod 000 /var/log/howdah/events.log
T mkdir /tmp/n6; un() { hook HOWDAH_NOTIFY_STATE_DIR=/tmp/n6 HOWDAH_NOTIFY_URL=http://receiver:8000/unreadable HOWDAH_NOTIFY_INTERVAL=0 >/dev/null 2>&1; }; un; un; un
check "log unreadable: one message in three runs" "$(R cat /recv/unreadable | jq -sr '"\(length) \(.[0].text | contains("cannot be read"))"')" "1 true"
R chmod 640 /var/log/howdah/events.log

# ---- heartbeat failures ------------------------------------------------------------
T env HOWDAH_HEARTBEAT_URL=http://nginx/static howdah-heartbeat > "$OUT/heartbeat-web.txt" 2>&1; rc=$?
check "heartbeat, page without PHP: exit and metrics" "$rc $(T awk '/_ok / && !/#/ {printf "%s ", $2}' /text/howdah_heartbeat.prom)" "1 0 0 "
R sh -c 'mv /var/log/howdah/events.log /var/log/howdah/events.log.1 && mkdir /var/log/howdah/events.log'
T howdah-heartbeat > "$OUT/heartbeat-log.txt" 2>&1; rc=$?
check "heartbeat, log cannot be written: exit and metrics" "$rc $(T awk '/_ok / && !/#/ {printf "%s ", $2}' /text/howdah_heartbeat.prom)" "1 1 0 "
yes "last success is kept" "$(T awk '/^howdah_heartbeat_last/ {print $2}' /text/howdah_heartbeat.prom)"
T howdah-textfile 2>/dev/null; check "exporter refuses a log that is not a file" "$?" 1

# without node_exporter
R rmdir /var/log/howdah/events.log; get 198.51.100.41 /uploads/x.php >> "$OUT/codes.txt"
check "heartbeat with HOWDAH_TEXTFILE_DIR empty" "$(T env HOWDAH_TEXTFILE_DIR= howdah-heartbeat | cut -c1-13)" "heartbeat ok:"
check "heartbeat with that directory missing says so and still checks" \
  "$(T env HOWDAH_TEXTFILE_DIR=/nowhere howdah-heartbeat 2>&1 | grep -c -e '^heartbeat ok:' -e 'set HOWDAH_TEXTFILE_DIR=')" 2

# ---- syslog: the tag's pid is the parent of the program PHP starts --------------------
docker run --rm --name "$N-syslog" -v "$OUT/cfg":/cfg "$HOWDAH_IMAGE" sh -c '
  printf "[log]\ndestination = \"syslog\"\n" > /tmp/h.toml
  php -n -r "\$s = stream_socket_server(\"udg:///dev/log\", \$a, \$b, STREAM_SERVER_BIND); touch(\"/tmp/up\"); echo stream_socket_recvfrom(\$s, 9000), \"\n\";" > /tmp/line &
  while [ ! -e /tmp/up ]; do sleep 0.1; done
  php -d howdah.config=/tmp/h.toml -r "system(\"echo parent=\\\$PPID\");"; wait; cat /tmp/line' > "$OUT/syslog.txt" 2>&1
check "syslog tag pid = parent pid of the program" "$(sed -n 's/.*howdah\[\([0-9]*\)\].*/\1/p' "$OUT/syslog.txt")" "$(sed -n 's/^parent=//p' "$OUT/syslog.txt")"

wait "$promtool"; check "promtool check rules and test rules" "$?" 0
wait
for s in debian alpine; do
  cat "$OUT/reader-$s.txt"
  p=$(grep -c '^PASS' "$OUT/reader-$s.txt"); f=$(grep -vc '^PASS' "$OUT/reader-$s.txt")
  passes=$((passes + p)); fails=$((fails + f)); [ "$p" -gt 0 ] || fails=$((fails + 1))
done
echo "== $passes passed, $fails failed =="
[ "$fails" -eq 0 ]
