#!/bin/sh
# mysql_escape lab (host driver; CVE-2026-151070): unpatched mysqlnd leaves a
# broken gb18030 lead byte unescaped, so the value can end its string literal.
#
# Starts one throwaway MySQL 8.0 on a private docker network (MariaDB 10.11 has
# no gb18030) and runs mysql_escape_container.sh for each PHP minor against it,
# in parallel. Then loads the 8.3 build into a PATCHED PHP 8.3.38 to show that
# Howdah stands aside there.
#
# Harmless input only: the lab asks whether an escaped value stays ONE string
# literal. There is no injected query.
#
# Usage (repo root):
#   lab/integration/mysql_escape.sh              # 5.6 7.0 7.4 8.3 8.4 8.6
#   lab/integration/mysql_escape.sh 8.3          # one minor (8.3 also runs the patched check)
#
# Needs the howdah-dev-php<minor> images.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VERSIONS="${*:-5.6 7.0 7.4 8.3 8.4 8.6}"
PATCHED_IMAGE="${PATCHED_IMAGE:-php:8.3.38-cli}"
ID="howdah-mye-$$"
OD=$(mktemp -d "${TMPDIR:-/tmp}/howdah-mysql-escape.XXXXXX"); chmod 777 "$OD"

cleanup() {
  docker rm -f "$ID-db" >/dev/null 2>&1 || true
  docker network rm "$ID" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

feature() { case "$1" in 5.*) echo php5 ;; 7.*) echo php7 ;; *) echo php8 ;; esac; }

docker network create "$ID" >/dev/null
docker run -d --name "$ID-db" --network "$ID" \
  -e MYSQL_ROOT_PASSWORD=lab -e MYSQL_DATABASE=lab -e MYSQL_USER=lab -e MYSQL_PASSWORD=lab \
  mysql:8.0 --default-authentication-plugin=mysql_native_password \
  --character-set-server=gb18030 --collation-server=gb18030_chinese_ci >/dev/null

PIDS=""
for V in $VERSIONS; do
  DEV="howdah-dev-php$V"
  mkdir -p "$OD/$V"; chmod 777 "$OD/$V"
  if ! docker image inspect "$DEV" >/dev/null 2>&1; then
    echo "NOT-RUN - $V: no $DEV image" > "$OD/$V.log"; continue
  fi
  docker run --rm --network "$ID" -v "$ROOT":/src:ro -v "howdah-mye-target-$V":/tmp/t \
    -v "$OD/$V":/out -e DB_HOST="$ID-db" \
    "$DEV" sh /src/lab/integration/mysql_escape_container.sh "$(feature "$V")" \
    > "$OD/$V.log" 2>&1 || echo "FAIL - $V: container script exited non-zero" >> "$OD/$V.log" &
  PIDS="$PIDS $!"
done
for p in $PIDS; do wait "$p"; done
if [ -f "$OD/8.3/howdah.so" ]; then
  docker run --rm --network "$ID" -v "$ROOT":/src:ro -v "$OD/8.3":/out:ro -e DB_HOST="$ID-db" \
    -e PREBUILT=/out/howdah.so -e EXPECT=patched \
    "$PATCHED_IMAGE" sh /src/lab/integration/mysql_escape_container.sh php8 \
    > "$OD/patched.log" 2>&1 || echo "FAIL - patched: container script exited non-zero" >> "$OD/patched.log"
fi

cat "$OD"/*.log
echo
echo "PASS: $(cat "$OD"/*.log | grep -c '^PASS')  FAIL: $(cat "$OD"/*.log | grep -c '^FAIL')  NOT-RUN: $(cat "$OD"/*.log | grep -c '^NOT-RUN')"
RC=0; if grep -q '^FAIL' "$OD"/*.log; then RC=1; fi
rm -rf "$OD" 2>/dev/null || true
exit $RC
