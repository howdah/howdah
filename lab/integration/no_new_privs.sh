#!/bin/sh
# Howdah no_new_privs integration test (host driver): with the key on, a setuid
# or setgid program started from PHP gains no rights.
#
# For each PHP minor it adds sudo, ping and (where the image has none) php-cgi to
# the howdah-dev image, builds the extension in it, and runs
# no_new_privs_container.sh on php-fpm, on php-cgi and, where an image exists, on
# mod_php (no_new_privs_apache_container.sh has that part).
# The setuid and setgid programs are copies of `id`. See those scripts for the
# rows. The `outside` rows run in a second container that Docker started with
# no-new-privileges, which is the only thing that option is used for.
#
# Usage (repo root):
#   lab/integration/no_new_privs.sh                    # 5.4 5.6 7.4 8.3 8.6
#   lab/integration/no_new_privs.sh 8.3                # one minor
#   SAPIS=apache lab/integration/no_new_privs.sh 7.4   # one server (fpm cgi apache)
#   HOWDAH_TARGET_CACHE=/some/dir ...                  # keep cargo's target dir
#
# Needs the howdah-dev-php<minor> (and -apache-) images from lab/images/dev.Dockerfile.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VERSIONS="${*:-5.4 5.6 7.4 8.3 8.6}"
SAPIS="${SAPIS:-fpm cgi apache}"

feature() {
  case "$1" in
    5.*) echo php5 ;;
    7.*) echo php7 ;;
    *)   echo php8 ;;
  esac
}

# The official fpm images leave php-cgi out; the cli images of the same release have it.
cgi_stage() {
  case "$1" in
    5.6) echo "FROM php:5.6-cli-stretch AS cgi" ;;
    7.4) echo "FROM php:7.4-cli-bullseye AS cgi" ;;
    8.3) echo "FROM php:8.3-cli-trixie AS cgi" ;;
    8.6) cat <<'D'
FROM lab-php-8.6 AS cgi
RUN cd /usr/src && curl -fsSL "https://www.php.net/distributions/php-$PHP_VERSION.tar.gz" -o p.tgz \
 && echo "$PHP_SHA256  p.tgz" | sha256sum -c - && mkdir p && tar -xzf p.tgz -C p --strip-components=1 && cd p \
 && ./configure --prefix=/usr/local --with-config-file-path=/usr/local/etc/php \
      --with-config-file-scan-dir=/usr/local/etc/php/conf.d --disable-all --disable-cli --disable-phpdbg >/dev/null \
 && make -s -j4 sapi/cgi/php-cgi >/dev/null 2>&1 && cp sapi/cgi/php-cgi /usr/local/bin/php-cgi
D
      ;;
  esac
}

# image <base> <tag> [minor whose php-cgi to add]
image() {
  _stage=""; [ -n "${3:-}" ] && _stage=$(cgi_stage "$3")
  {
    [ -n "$_stage" ] && echo "$_stage"
    echo "FROM $1"
    [ -n "$_stage" ] && echo "COPY --from=cgi /usr/local/bin/php-cgi /usr/local/bin/php-cgi"
    cat <<'D'
RUN if command -v yum >/dev/null; then yum install -y sudo iputils >/dev/null; \
    else apt-get -o Acquire::Check-Valid-Until=false update >/dev/null \
      && apt-get install -y --no-install-recommends --allow-unauthenticated sudo iputils-ping procps >/dev/null; fi
RUN if command -v php-cgi >/dev/null; then php-cgi -v; fi
D
  } | docker build -q -t "$2" - >/dev/null
}

rc=0
for V in $VERSIONS; do
  for SAPI in $SAPIS; do
    IMG="howdah-dev-php$V"; CGI=$V
    if [ "$SAPI" = apache ]; then IMG="howdah-dev-apache-php$V"; CGI=""; fi
    echo "================ php $V, $SAPI ================"
    if ! docker image inspect "$IMG" >/dev/null 2>&1; then
      case "$V $SAPI" in
        '5.6 apache'|'7.4 apache'|'8.3 apache') ;; # the mod_php versions this lab must cover
        *' apache') echo "SKIP php$V: no image $IMG"; continue ;;
      esac
      echo "FAIL php$V: missing image $IMG (see lab/images/dev.Dockerfile)"
      rc=1
      continue
    fi
    LAB=$(echo "$IMG" | sed 's/-dev-/-nnp-/')
    if ! image "$IMG" "$LAB" "$CGI"; then echo "FAIL php$V $SAPI: lab image"; rc=1; continue; fi
    CACHE=""
    if [ -n "${HOWDAH_TARGET_CACHE:-}" ]; then
      mkdir -p "$HOWDAH_TARGET_CACHE/$IMG"
      CACHE="-v $HOWDAH_TARGET_CACHE/$IMG:/tmp/t"
    fi
    # The second container gets the extension the first one built.
    SO=$(mktemp -d)
    # shellcheck disable=SC2086
    docker run --rm $CACHE -v "$ROOT":/src:ro -v "$SO":/so "$LAB" \
      sh "/src/lab/integration/no_new_privs_container.sh" main "$(feature "$V")" "$SAPI" || rc=1
    if [ -f "$SO/howdah.so" ]; then
      docker run --rm --security-opt no-new-privileges -v "$ROOT":/src:ro -v "$SO":/so:ro "$LAB" \
        sh "/src/lab/integration/no_new_privs_container.sh" outside "$(feature "$V")" "$SAPI" || rc=1
    fi
    docker run --rm -v "$SO":/so "$LAB" rm -f /so/howdah.so
    rmdir "$SO"
  done
done
exit $rc
