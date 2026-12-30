#!/bin/sh
# Container half of ci_recipes.sh: "gate" runs the gate cases, "app" serves the
# scan target. Fixtures only; nothing here is meant to be copied.
set -eu
CI=/src/docs/integrations/ci

if [ "$1" = app ]; then
  mkdir -p /app /ini; cd /app
  cat > index.php <<'P'
<?php echo '<a href="/careless.php?id=1">a</a> <a href="/bound.php?id=1">b</a>';
P
  cat > db.php <<'P'
<?php
$db = new PDO('sqlite::memory:');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
$db->exec('CREATE TABLE item (id INTEGER, name TEXT)');
$db->exec("INSERT INTO item VALUES (1, 'lamp'), (2, 'chair')");
P
  cat > careless.php <<'P'
<?php require 'db.php'; // deliberately careless: the value is part of the query text
$r = $db->query('SELECT name FROM item WHERE id = ' . ($_GET['id'] ?? '1'));
foreach ($r ?: [] as $row) { echo htmlspecialchars($row['name']), "<br>"; }
P
  cat > bound.php <<'P'
<?php require 'db.php';
$r = $db->prepare('SELECT name FROM item WHERE id = ?'); $r->execute([$_GET['id'] ?? '1']);
foreach ($r as $row) { echo htmlspecialchars($row['name']), "<br>"; }
P
  printf 'howdah.config = "%s"\nhowdah.log = "/out/events.log"\n' "$CI/howdah-ci.toml" > /ini/zz.ini
  : > /out/events.log; chmod 666 /out/events.log
  PHP_INI_SCAN_DIR=:/ini PHP_CLI_SERVER_WORKERS=4 exec php -S 0.0.0.0:8000 -t /app 2>/out/access.log
fi

T=/out/gate.tsv; : > "$T"; chmod 666 "$T"
row() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$T"; }
# want NAME CODE PATTERN ARGS...: run the gate, check its exit code and output
want() {
  name=$1; code=$2; pat=$3; shift 3; rc=0
  "$CI/howdah-gate.sh" --baseline /app/baseline.tsv --root /app "$@" > /tmp/o 2>&1 || rc=$?
  echo "--- $name (exit $rc)"; cat /tmp/o
  if [ $rc = "$code" ] && grep -q -- "$pat" /tmp/o; then row PASS "$name" "exit $rc: $(grep -- "$pat" /tmp/o | head -n 1)"
  else row FAIL "$name" "exit $rc, wanted $code and '$pat'"; fi
}
mkdir -p /app/lib /app/tests; cd /app
cat > lib/thumb.php <<'P'
<?php function thumb() { return exec('echo thumb'); }
P
cat > index.php <<'P'
<?php require __DIR__ . '/lib/thumb.php'; require __DIR__ . '/lib/report.php'; echo thumb(), ' ', report();
P
cat > lib/report.php <<'P'
<?php function report() { return 'report'; }
P
# The app's own tests: start the app, ask for a page, compare the answer.
cat > tests/run.php <<'P'
<?php
$p = proc_open([PHP_BINARY, '-S', '127.0.0.1:8009', '-t', dirname(__DIR__)],
    [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
for ($i = 0; $i < 50 && !($s = @fsockopen('127.0.0.1', 8009)); $i++) { usleep(100000); }
$body = file_get_contents('http://127.0.0.1:8009/index.php');
proc_terminate($p);
echo $body === 'thumb report' ? "tests ok\n" : "tests FAILED: $body\n";
exit($body === 'thumb report' ? 0 : 3);
P
want gate_no_baseline 2 'no baseline yet' -- php tests/run.php
want gate_update 0 'baseline written, 2 pair' --update -- php tests/run.php
cat baseline.tsv
want gate_clean 0 ' 0 new' -- php tests/run.php
# A harmless edit above the known call: line numbers move, the gate must not care.
sed -i 's/^<?php /<?php\n\n\n/' lib/thumb.php
want gate_moved_lines 0 ' 0 new' -- php tests/run.php
# The change under review: report() now starts a program. The page still works.
cat > lib/report.php <<'P'
<?php function report() { return exec('echo report'); }
P
want gate_new_command 1 'NEW   command_exec  script:lib/report.php' --events /out/gate-events.log -- php tests/run.php
want gate_accept 0 'baseline written, 3 pair' --update -- php tests/run.php
want gate_after_accept 0 ' 0 new' -- php tests/run.php
want gate_tests_fail 7 'the tests failed (exit 7)' -- sh -c 'exit 7'
mv /usr/local/etc/php/conf.d/docker-php-ext-howdah.ini /tmp/
want gate_without_howdah 2 'Howdah is not loaded' -- php tests/run.php
