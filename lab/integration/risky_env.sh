#!/bin/sh
# Howdah risky_env integration test (host driver): environment variables that
# change what a child process loads (LD_PRELOAD, OUTPUT_CHARSET, ...), set by
# putenv, by proc_open's env argument, or inside a command text.
#
# Builds the extension into each howdah-dev-php<ver> image and runs
# risky_env_container.sh against a real php-fpm in that container, then the
# SetEnv rows on mod_php where a howdah-dev-apache-php<ver> image exists. Children only
# run printenv, echo or true, and LD_PRELOAD never names a file that exists. See the
# container script for the rows.
#
# Usage (repo root):
#   lab/integration/risky_env.sh                 # 5.4 5.6 7.4 8.3 8.6
#   lab/integration/risky_env.sh 8.3             # one minor
#   SAPIS=apache lab/integration/risky_env.sh 7.4  # one server (fpm apache)
#   HOWDAH_TARGET_CACHE=/some/dir ...            # keep cargo's target dir
#
# Needs the howdah-dev-php<minor> (and -apache-) images from lab/images/dev.Dockerfile.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VERSIONS="${*:-5.4 5.6 7.4 8.3 8.6}"
SAPIS="${SAPIS:-fpm apache}"

feature() {
  case "$1" in
    5.*) echo php5 ;;
    7.*) echo php7 ;;
    *)   echo php8 ;;
  esac
}

rc=0
for V in $VERSIONS; do
  for SAPI in $SAPIS; do
    IMG="howdah-dev-php$V"; [ "$SAPI" = apache ] && IMG="howdah-dev-apache-php$V"
    echo "================ php $V, $SAPI ================"
    if ! docker image inspect "$IMG" >/dev/null 2>&1; then
      if [ "$SAPI" = apache ]; then echo "SKIP php$V: no image $IMG"; continue; fi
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
      sh /src/lab/integration/risky_env_container.sh "$(feature "$V")" "$SAPI" || rc=1
  done
done
exit $rc
