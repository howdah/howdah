#!/bin/sh
# Howdah sql_injection_at_query against a live MariaDB server (host driver).
#
# Starts a throwaway MariaDB container on a private docker network, then runs
# sql_mariadb_container.sh in a howdah-dev-php<ver> image on the same network.
# It exercises the MySQL family for real: mysqli (procedural, methods,
# mysqli_stmt, execute_query on 8.2+), pdo_mysql and, on PHP 5.x, the old
# mysql extension. sql_query.sh covers SQLite and only the argument handling
# of mysqli; this is the half that needs a server.
#
# Harmless fixtures only: a three-row toy table and shapes like `1 OR 1=1`.
# The database has no published port and is removed when the run ends.
#
# Usage (repo root):
#   lab/integration/sql_mariadb.sh                              # PHP 8.3
#   IMAGE=howdah-dev-php7.4 FEATURE=php7 lab/integration/sql_mariadb.sh
#   IMAGE=howdah-dev-php5.6 FEATURE=php5 lab/integration/sql_mariadb.sh
#   MARIADB_IMAGE=mariadb:11.4 lab/integration/sql_mariadb.sh
#
# Needs an image whose PHP can build mysqli (the official php images: the lab
# images for 5.6, 7.4, 8.3, 8.4). The source-built 8.6 image has no mysqli and
# the run reports SKIP.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE="${IMAGE:-howdah-dev-php8.3}"
FEATURE="${FEATURE:-php8}"
MARIADB_IMAGE="${MARIADB_IMAGE:-mariadb:10.11}"
VOL="howdah-sqm-target-$IMAGE"
ID="howdah-sqm-$$"
NET="$ID-net"
DB="$ID-db"

docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "missing image $IMAGE (see lab/images/dev.Dockerfile)"; exit 1; }

cleanup() {
  docker rm -f "$DB" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

docker network create "$NET" >/dev/null
# A lab-only password for a database that lives for one run on a private
# network. utf8mb4_general_ci keeps the handshake readable for the mysqlnd of
# PHP 5.x, which does not know newer default collations.
docker run -d --name "$DB" --network "$NET" \
  -e MARIADB_ROOT_PASSWORD=howdah-lab -e MARIADB_DATABASE=howdah_lab \
  -e MYSQL_ROOT_PASSWORD=howdah-lab -e MYSQL_DATABASE=howdah_lab \
  "$MARIADB_IMAGE" \
  --character-set-server=utf8mb4 --collation-server=utf8mb4_general_ci >/dev/null

docker run --rm --network "$NET" -v "$ROOT":/src:ro -v "$VOL":/tmp/t -e CARGO_TARGET_DIR=/tmp/t \
  -e DB_HOST="$DB" -e DB_USER=root -e DB_PASS=howdah-lab -e DB_NAME=howdah_lab \
  "$IMAGE" sh /src/lab/integration/sql_mariadb_container.sh "$FEATURE"
