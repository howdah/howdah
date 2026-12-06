#!/bin/sh
# Howdah Layer 3 observe-and-propose integration test (host driver).
#
# Runs observe_container.sh in a howdah-dev-php<ver> image: with
# `[sinks] observe = true` the log-first sinks never block and write
# `proposed: ` lines naming the allowlist entry or exception that would cover
# the call (never the argument), the include allowlist is proposed once per
# directory, the enforced guards keep blocking, and the proposals pasted into
# the config let the app run under `block`. Ends with `howdah-check rules` on
# the log the run produced.
#
# Usage (repo root):
#   lab/integration/observe.sh                              # PHP 8.3
#   IMAGE=howdah-dev-php7.4 FEATURE=php7 lab/integration/observe.sh
#   IMAGE=howdah-dev-php5.6 FEATURE=php5 lab/integration/observe.sh
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE="${IMAGE:-howdah-dev-php8.3}"
FEATURE="${FEATURE:-php8}"

docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "missing image $IMAGE (see lab/images/dev.Dockerfile)"; exit 1; }

exec docker run --rm -v "$ROOT":/src:ro "$IMAGE" sh /src/lab/integration/observe_container.sh "$FEATURE"
