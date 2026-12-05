#!/bin/sh
# Howdah input-to-sink correlation integration test (host driver).
#
# Runs input_sink_container.sh in a howdah-dev-php<ver> image: a GET/POST/
# cookie value that reaches system/exec/eval/include (and assert /
# create_function before PHP 8) verbatim must write one `input_reaches_sink`
# event (log only by default, value never logged); the escapeshellarg,
# template-name and var_export shapes and the benign request corpora must
# write none; block refuses the call; off and a scoped exception silence it.
#
# Usage (repo root):
#   lab/integration/input_sink.sh                              # PHP 8.3
#   IMAGE=howdah-dev-php7.4 FEATURE=php7 lab/integration/input_sink.sh
#   IMAGE=howdah-dev-php5.6 FEATURE=php5 lab/integration/input_sink.sh
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE="${IMAGE:-howdah-dev-php8.3}"
FEATURE="${FEATURE:-php8}"

docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "missing image $IMAGE (see lab/images/dev.Dockerfile)"; exit 1; }

exec docker run --rm -v "$ROOT":/src:ro "$IMAGE" sh /src/lab/integration/input_sink_container.sh "$FEATURE"
