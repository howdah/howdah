#!/bin/sh
# Howdah sql_injection_at_query integration test (host driver).
#
# Runs sql_query_container.sh in a howdah-dev-php<ver> image: a request value
# that is in the text of a database query verbatim AND changes its structure
# must write one `sql_injection_at_query` event (log only by default; the
# query, the value, the parameter name and table names never logged); request
# values that are escaped, cast, whitelisted or bound must write none; block
# keeps the query from the database; off and a scoped exception silence it.
#
# The database is a throwaway SQLite file inside the container (pdo_sqlite and
# sqlite3), so no database server is needed. Where the image can build it
# (official php images: docker-php-ext-install, offline), mysqli is added and
# its hooks are exercised against an UNCONNECTED handle: that proves which
# argument each form reads and what a refused call returns, not behaviour
# against a live server (sql_mariadb.sh does that). Harmless fixtures only (`... WHERE id = 1 OR
# 1=1` against a three-row toy table).
#
# Usage (repo root):
#   lab/integration/sql_query.sh                              # PHP 8.3
#   IMAGE=howdah-dev-php7.4 FEATURE=php7 lab/integration/sql_query.sh
#   IMAGE=howdah-dev-php5.6 FEATURE=php5 lab/integration/sql_query.sh
#   IMAGE=howdah-dev-php8.6 FEATURE=php8 lab/integration/sql_query.sh
#   SQ_NO_MYSQLI=1 lab/integration/sql_query.sh               # skip the mysqli build
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE="${IMAGE:-howdah-dev-php8.3}"
FEATURE="${FEATURE:-php8}"
VOL="howdah-sq-target-$IMAGE"

docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "missing image $IMAGE (see lab/images/dev.Dockerfile)"; exit 1; }

exec docker run --rm -v "$ROOT":/src:ro -v "$VOL":/tmp/t -e CARGO_TARGET_DIR=/tmp/t \
  -e SQ_NO_MYSQLI="${SQ_NO_MYSQLI:-}" \
  "$IMAGE" sh /src/lab/integration/sql_query_container.sh "$FEATURE"
