#!/bin/sh
# disable_functions integration test (host driver): a function that php.ini
# disables must look and act the same with Howdah loaded as without it.
#
# Before PHP 8 a disabled function stays in the function table with a handler that
# only warns, and function_exists() knows it by that handler. A hook that replaced
# the handler made function_exists() true. See the container script.
#
# Usage (repo root):
#   lab/integration/disabled_functions.sh             # 5.4 5.6 7.4 8.3
#   lab/integration/disabled_functions.sh 7.4         # one minor
#   HOWDAH_TARGET_CACHE=/some/dir ...                 # keep cargo's target dir
#
# Needs the howdah-dev-php<minor> images from lab/images/dev.Dockerfile.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VERSIONS="${*:-5.4 5.6 7.4 8.3}"

feature() {
  case "$1" in
    5.*) echo php5 ;;
    7.*) echo php7 ;;
    *)   echo php8 ;;
  esac
}

rc=0
for V in $VERSIONS; do
  IMG="howdah-dev-php$V"
  echo "================ php $V ================"
  if ! docker image inspect "$IMG" >/dev/null 2>&1; then
    echo "FAIL php$V: missing image $IMG (see lab/images/dev.Dockerfile)"
    rc=1
    continue
  fi
  CACHE=""
  if [ -n "${HOWDAH_TARGET_CACHE:-}" ]; then
    mkdir -p "$HOWDAH_TARGET_CACHE/$IMG"
    CACHE="-v $HOWDAH_TARGET_CACHE/$IMG:/tmp/t"
  fi
  # shellcheck disable=SC2086
  docker run --rm $CACHE -v "$ROOT":/src:ro "$IMG" \
    sh /src/lab/integration/disabled_functions_container.sh "$(feature "$V")" || rc=1
done
exit $rc
