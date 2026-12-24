#!/bin/sh
# In-container half of the body_gate lab (see body_gate.sh): php-fpm with ONE
# worker behind the nginx sidecar, then the CLI server.
# Args: $1 cargo feature (php5|php7|php8); $2 results TSV.
set -u
FEATURE="$1"; RESULTS="$2"; SAPI=fpm; APP=/work/app
. /src/lab/integration/body_gate_site.sh
INI=$WORK/ini/zz-howdah.ini; mkdir -p "$WORK/ini"
# Our file on top of the image's own ini files (5.4 loads its extensions there).
SCAN=$(php -r 'echo PHP_CONFIG_FILE_SCAN_DIR;'); export PHP_INI_SCAN_DIR="$WORK/ini"
[ -n "$SCAN" ] && [ -d "$SCAN" ] && cp "$SCAN"/*.ini "$WORK/ini/" 2>/dev/null

cat > "$WORK/fpm.conf" <<EOT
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
PID=""
stop() { kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; PID=""; }
# fpm <set> <config> <port> [ini line...]
fpm() {
  _set=$1; _port=$3; _cfg=$2; shift 3
  write_ini "$_cfg" "$@"
  php-fpm -R -F -y "$WORK/fpm.conf" > "$WORK/fpm.out" 2>&1 & PID=$!
  wait_up "$_port"; rows "$_set" "$_port"; stop
}
fpm block block 8080
fpm keep-conn block 8082
if php -m | grep -qi '^mbstring$'; then
  fpm mbstring block 8080 mbstring.encoding_translation=1 mbstring.http_input=auto
else
  record mbstring SKIP "this image has no mbstring"
fi
fpm no-post-reading block 8080 enable_post_data_reading=0
fpm script-path script-path 8080
fpm observe observe 8080
fpm off off 8080
fpm detect detect 8080
if [ "$FEATURE" = php5 ]; then fpm raw-post-data block 8080 always_populate_raw_post_data=1; fi
case "$PHPVER" in 8.3.*)
  # After Howdah, because its extension= line comes later.
  other_ext replaces; other_ext chains -DCHAIN; other_ext init-only -DINIT_ONLY
  fpm hook-replaced block 8080 "extension=$WORK/replaces.so"
  fpm hook-replaced-init-only block 8080 "extension=$WORK/init-only.so"
  fpm hook-replaced-unused no-gate 8080 "extension=$WORK/replaces.so"
  fpm hook-chained block 8080 "extension=$WORK/chains.so"
  FIRST="extension=$WORK/replaces.so"; fpm loaded-before block 8080; FIRST=""
esac

SAPI=cli-server
# cli <set> <config> [ini line...]
cli() {
  _set=$1; _cfg=$2; shift 2
  write_ini "$_cfg" "$@"
  php -S 127.0.0.1:8000 "$APP/index.php" > "$WORK/cli.out" 2>&1 & PID=$!
  wait_up 8000; rows "$_set" 8000; stop
}
cli block block
cli no-post-reading block enable_post_data_reading=0
cli observe observe
cli off off
case "$PHPVER" in
  5.*) record failed-startup SKIP "after such a request this server answers nothing more, also without Howdah" ;;
  8.*) record failed-startup SKIP "from 8.0 this server ends a request that failed to start like any other" ;;
  *) cli failed-startup failed-startup memory_limit=4M ;;
esac
if grep -q 'panic' "$WORK/php.err" "$WORK/cli.out" "$WORK/fpm.out" /out/fpm.err; then record no-panic FAIL "a panic was caught"; else record no-panic PASS "no panic note in any log"; fi
if grep -qE 'exited on signal' /out/fpm.err; then record no-crash FAIL "$(grep 'exited on signal' /out/fpm.err | head -1)"; else record no-crash PASS "no fpm worker died from a signal"; fi
