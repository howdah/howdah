# Sourced by the two body_gate container scripts (see body_gate.sh): build the
# extension, write the front controller and the configs, and the helpers.
# Needs FEATURE, RESULTS, SAPI and APP.
WORK=/work; LOG=$WORK/events.log
mkdir -p "$APP" "$WORK/up" "$WORK/marker" "$WORK/sess"
: > "$LOG"; : > "$RESULTS"; : > "$WORK/php.err"
chmod 755 "$WORK"; chmod 777 "$WORK/up" "$WORK/marker" "$WORK/sess"; chmod 666 "$LOG" "$WORK/php.err"
PHPVER=$(php -n -r 'echo PHP_VERSION;' 2>/dev/null || echo unknown)
record() { printf '%s\t%s\t%s\t%s\t%s\n' "$PHPVER" "$SAPI" "$1" "$2" "$3" >> "$RESULTS"; echo "  [$PHPVER $SAPI] $1 $2: $3" >&2; }

echo "== [$PHPVER $SAPI] building howdah-ext ($FEATURE) ==" >&2
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/t}"
cd /src
if ! cargo build -p howdah-ext --features "$FEATURE" --release 2>"$WORK/build.err"; then
  tail -30 "$WORK/build.err" >&2; record build FAIL "cargo build failed"; exit 1
fi
cp "$CARGO_TARGET_DIR/release/libhowdah_ext.so" "$WORK/howdah.so"

# build.rs silences the C compiler, so ask it here. PHP's own headers are system
# headers for this: only our file is judged.
# shellcheck disable=SC2046
if cc -c -Wall -Wextra -Werror $(php-config --includes | sed 's/-I/-isystem /g') -Icrates/howdah-sys \
    -o /dev/null crates/howdah-sys/request_hook.c 2>"$WORK/cc.err"; then
  record c-warnings PASS "request_hook.c compiles with -Wall -Wextra -Werror"
else
  record c-warnings FAIL "$(head -3 "$WORK/cc.err" | tr '\n\t' '  ')"
fi

if [ "$(php -n -d extension="$WORK/howdah.so" --ri howdah 2>/dev/null | grep -c '^Version => ')" = 1 ]; then
  record loaded PASS "$(php -n -d extension="$WORK/howdah.so" --ri howdah | grep '^Version => ')"
else
  record loaded FAIL "php --ri howdah shows no version"; exit 1
fi

cat > "$APP/index.php" <<'PHP'
<?php
// The one script behind every path. It reports what PHP gave it.
$uri = $_SERVER['REQUEST_METHOD'] . ' ' . (isset($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '(none)');
if ($_SERVER['REQUEST_METHOD'] === 'POST') { file_put_contents('/work/marker/ran', $uri); }
$path = preg_replace('/\?.*/', '', substr($uri, strpos($uri, ' ') + 1));
if ($path === '/info') {
    ob_start(); phpinfo(INFO_MODULES); $h = ob_get_clean();
    if (preg_match('/Body gate[^<]*<\/td>\s*<td[^>]*>([^<]*)/', $h, $m) || preg_match('/^Body gate.* => (.*)$/m', $h, $m)) { echo 'ROW:', trim($m[1]), '.'; }
    else { echo 'ROW:MISSING howdah=', extension_loaded('howdah') ? 'loaded' : 'absent'; }
    if (preg_match('/Nested request guard[^<]*<\/td>\s*<td[^>]*>([^<]*)/', $h, $m) || preg_match('/^Nested request guard.* => (.*)$/m', $h, $m)) { echo ' NESTED:', trim($m[1]), '.'; }
    if (preg_match('/Aborted include guard[^<]*<\/td>\s*<td[^>]*>([^<]*)/', $h, $m) || preg_match('/^Aborted include guard.* => (.*)$/m', $h, $m)) { echo ' ABORTED:', trim($m[1]), '.'; }
    exit;
}
if ($path === '/sockets') {
    $s = array();
    foreach (scandir('/proc/self/fd') as $fd) { $l = @readlink("/proc/self/fd/$fd"); if (strpos((string) $l, 'socket:') === 0) { $s[] = $l; } }
    sort($s); echo 'sockets=', implode(',', $s), ' '; exit;
}
if (isset($_GET['oom'])) {
    file_put_contents('/work/marker/ran', ' uploads=' . count(glob(ini_get('upload_tmp_dir') . '/*')), FILE_APPEND);
    ini_set('memory_limit', '4M');
    $s = str_repeat('m', 8000000);
}
if (isset($_GET['keep'])) { $t = $_FILES['f']['tmp_name']; echo 'kept=', (int) move_uploaded_file($t, $t), ' '; }
if (isset($_GET['status'])) { header('X-Lab: 1', true, (int) $_GET['status']); }
echo 'pid=', getmypid(), " uri=$path translation=", ini_get('mbstring.encoding_translation'), ' post=', count($_POST), ' files=', count($_FILES);
if (isset($_GET['parse'])) {
    list($p, $f) = request_parse_body();
    echo ' parsed=', implode(',', $p), ' parsed_files=', count($f);
} else {
    echo ' input=', strlen(file_get_contents('php://input'));
}
PHP

LIST="multipart_paths = ['/up', '/files/*/add']"
printf '[limits]\nmax_files = 5\n[body_gate]\nmode = "block"\n%s\n' "$LIST" > "$WORK/block.toml"
printf '[limits]\nmax_request_headers = 40\n[body_gate]\nmode = "observe"\n%s\n' "$LIST" > "$WORK/observe.toml"
printf 'mode = "detect"\n[body_gate]\nmode = "block"\n%s\n' "$LIST" > "$WORK/detect.toml"
# The memory error of the failed-startup row must be PHP's own.
printf '[rules]\nparse_memory_estimate = "off"\n[body_gate]\nmode = "observe"\n' > "$WORK/failed-startup.toml"
printf 'mode = "block"\n' > "$WORK/no-gate.toml"
: > "$WORK/default.toml"
printf 'mode = "off"\n[body_gate]\nmode = "block"\n%s\n' "$LIST" > "$WORK/off.toml"
printf "[body_gate]\nmode = \"block\"\nmultipart_paths = ['/index.php']\n" > "$WORK/script-path.toml"

# other_ext <name> [cc flag...]: build body_gate_other_ext.c as $WORK/<name>.so.
other_ext() {
  _n=$1; shift
  # shellcheck disable=SC2046
  cc -shared -fPIC "$@" -DCOMPILE_DL_OTHER $(php-config --includes) -o "$WORK/$_n.so" lab/integration/body_gate_other_ext.c 2>"$WORK/cc.err" \
    || { record "$_n/build" FAIL "$(head -3 "$WORK/cc.err" | tr '\n\t' '  ')"; exit 1; }
}

# write_ini <config name> [ini line...]: what every server in the lab runs with.
# $FIRST is a line to put before Howdah's own.
FIRST=""
write_ini() {
  cat > "$INI" <<EOT
$FIRST
extension=$WORK/howdah.so
howdah.log=$LOG
howdah.config=$WORK/$1.toml
html_errors=0
display_errors=0
log_errors=1
error_log=$WORK/php.err
date.timezone=UTC
upload_tmp_dir=$WORK/up
session.save_path=$WORK/sess
session.use_strict_mode=0
session.upload_progress.enabled=1
session.upload_progress.cleanup=0
session.upload_progress.min_freq=0
EOT
  shift
  for _l in "$@"; do echo "$_l" >> "$INI"; done
  : > "$WORK/php.err"
}
# The client runs without the lab's ini files. In 5.4 json is a separate module.
JSON=""; php -n -m | grep -q '^json$' || JSON="-d extension=json.so"
# rows <set> <port>
rows() {
  # shellcheck disable=SC2086
  php -n $JSON "/src/lab/integration/body_gate_client.php" "$PHPVER" "$SAPI" "$1" "$2" "$RESULTS" \
    || record "$1/client" FAIL "client exited non-zero"
}
# wait_up <port>
wait_up() {
  _j=0
  while [ "$(curl -s -m 2 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/ready" 2>/dev/null)" != 200 ]; do
    _j=$((_j+1)); [ "$_j" -gt 100 ] && { record server FAIL "never answered 200 on port $1"; tail -5 "$WORK/php.err" >&2; exit 1; }
    sleep 0.1
  done
}
# wait_down <port>
wait_down() {
  _j=0; while curl -s -m 1 -o /dev/null "http://127.0.0.1:$1/" 2>/dev/null; do _j=$((_j+1)); [ "$_j" -gt 60 ] && break; sleep 0.1; done
}
