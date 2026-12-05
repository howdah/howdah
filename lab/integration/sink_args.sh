#!/bin/sh
# Howdah sink-argument integration test (host driver): what a guarded sink does
# with an argument that is not a plain string.
#
# Builds the extension into a howdah-dev-php<ver> image and runs
# sink_args_container.sh:
#   - a Stringable object, an int, a float or a bool passed to a guarded sink is
#     judged as the string PHP will use (block refuses it, detect logs it), and
#     __toString runs exactly as often as it does without Howdah;
#   - proc_open with an array command (PHP 7.4+) is judged by the program PHP
#     will run (argv[0]) against [sinks.command_exec] allow and the Layer 4
#     allow_exec_binaries facet;
#   - include/eval of a non-string operand, and of a reference to a string;
#   - output, return values, warnings and __toString counts are byte-identical
#     to a run without the extension when nothing is blocked.
# Fixtures are harmless shapes only (`true`, `/bin/echo MARKER`).
#
# Usage (repo root):
#   lab/integration/sink_args.sh                              # PHP 8.3
#   IMAGE=howdah-dev-php7.4 FEATURE=php7 lab/integration/sink_args.sh
#   IMAGE=howdah-dev-php5.6 FEATURE=php5 lab/integration/sink_args.sh
#   HOWDAH_TARGET_CACHE=/some/dir ...                         # keep cargo's target dir
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE="${IMAGE:-howdah-dev-php8.3}"
FEATURE="${FEATURE:-php8}"

docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "missing image $IMAGE (see lab/images/dev.Dockerfile)"; exit 1; }

CACHE=""
if [ -n "${HOWDAH_TARGET_CACHE:-}" ]; then
  mkdir -p "$HOWDAH_TARGET_CACHE/$IMAGE"
  CACHE="-v $HOWDAH_TARGET_CACHE/$IMAGE:/tmp/t"
fi
# shellcheck disable=SC2086
exec docker run --rm $CACHE -v "$ROOT":/src:ro "$IMAGE" sh /src/lab/integration/sink_args_container.sh "$FEATURE"
