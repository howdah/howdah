#!/bin/sh
# Howdah no_new_privs and mail() (host driver): with the key on, mail(),
# mb_send_mail() and error_log() type 1 fail at once with a PHP warning when the
# mail program needs rights the kernel flag takes away, and still send when it
# does not.
#
# Per PHP minor and server it builds the extension in the howdah-dev image, then
# runs no_new_privs_mail_container.sh in one image with Postfix and one with Exim
# (both have msmtp, where the distribution has it). Those containers have no
# network: mail stays in a local queue or goes to an SMTP sink in the container.
#
# Usage (repo root):
#   lab/integration/no_new_privs_mail.sh                    # 5.6 7.4 8.3
#   lab/integration/no_new_privs_mail.sh 8.3                # one minor
#   SAPIS=apache MTAS=exim lab/integration/no_new_privs_mail.sh 7.4
#   HOWDAH_TARGET_CACHE=/some/dir ...                       # keep cargo's target dir
#
# 5.4 (Postfix only) and 8.6 also work, on php-fpm.
# Needs the howdah-dev-php<minor> (and -apache-) images from lab/images/dev.Dockerfile.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VERSIONS="${*:-5.6 7.4 8.3}"
SAPIS="${SAPIS:-fpm apache}"
MTAS="${MTAS:-postfix exim}"

feature() {
  case "$1" in
    5.*) echo php5 ;;
    7.*) echo php7 ;;
    *)   echo php8 ;;
  esac
}

# image <base> <tag> postfix|exim
image() {
  _pkg=$3; [ "$3" = exim ] && _pkg=exim4-daemon-light
  docker build -q -t "$2" - >/dev/null <<D
FROM $1
RUN if command -v yum >/dev/null; then yum install -y $_pkg php-mbstring >/dev/null; \
    else export DEBIAN_FRONTEND=noninteractive; apt-get -o Acquire::Check-Valid-Until=false update >/dev/null \
      && apt-get install -y --no-install-recommends --allow-unauthenticated $_pkg msmtp procps >/dev/null; fi
D
}

rc=0
for V in $VERSIONS; do
  for SAPI in $SAPIS; do
    IMG="howdah-dev-php$V"; [ "$SAPI" = apache ] && IMG="howdah-dev-apache-php$V"
    echo "================ php $V, $SAPI ================"
    if ! docker image inspect "$IMG" >/dev/null 2>&1; then
      case "$V $SAPI" in
        '5.4 apache'|'8.6 apache') echo "SKIP php$V: no image $IMG"; continue ;;
      esac
      echo "FAIL php$V: missing image $IMG (see lab/images/dev.Dockerfile)"
      rc=1
      continue
    fi
    CACHE=""
    if [ -n "${HOWDAH_TARGET_CACHE:-}" ]; then
      mkdir -p "$HOWDAH_TARGET_CACHE/$IMG"
      CACHE="-v $HOWDAH_TARGET_CACHE/$IMG:/tmp/t"
    fi
    SO=$(mktemp -d)
    # shellcheck disable=SC2086
    if docker run --rm $CACHE -v "$ROOT":/src:ro -v "$SO":/so -w /src -e CARGO_TARGET_DIR=/tmp/t "$IMG" sh -c \
      "cargo build -p howdah-ext --features $(feature "$V") --release 2>&1 && cp /tmp/t/release/libhowdah_ext.so /so/howdah.so" \
      > "$SO/build.log"; then
      for MTA in $MTAS; do
        if [ "$V $MTA" = "5.4 exim" ]; then echo "SKIP php$V: no Exim package"; continue; fi
        LAB=$(echo "$IMG" | sed "s/-dev-/-nnp-$MTA-/")
        if ! image "$IMG" "$LAB" "$MTA"; then echo "FAIL php$V $SAPI $MTA: lab image"; rc=1; continue; fi
        docker run --rm --network none -v "$ROOT":/src:ro -v "$SO":/so:ro "$LAB" \
          sh /src/lab/integration/no_new_privs_mail_container.sh "$SAPI" "$MTA" || rc=1
      done
    else
      tail -30 "$SO/build.log"; echo "FAIL php$V $SAPI: build"; rc=1
    fi
    docker run --rm -v "$SO":/so "$IMG" rm -f /so/howdah.so
    rm -rf "$SO"
  done
done
exit $rc
