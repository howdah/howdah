#!/bin/sh
# Temp-file cleanup lab (host driver; 1.10 design §3.4): when Howdah ends a
# worker with _exit, PHP's own upload cleanup never runs. Does Howdah remove the
# request's uploaded temp files itself, and only those?
#
# No attack request is needed: an ordinary upload to a script that then
# allocates past a low memory_limit (or, for the recycle row, throws). See
# temp_files_container.sh for the rows.
#
# Runs php-fpm behind a real nginx (sidecar sharing the netns) and Apache
# mod_php prefork. The engine must be unpatched (oom_exit armed), so the 8.3
# php-fpm rows use howdah-dev-php8.3.30.
#
# Usage (repo root):
#   lab/integration/temp_files.sh                 # 5.6 7.4 8.3, fpm+nginx and apache
#   lab/integration/temp_files.sh 8.3             # one minor
#   SAPIS=fpm lab/integration/temp_files.sh 7.4   # fpm+nginx only
#
# Needs the howdah-dev-php<minor> and howdah-dev-apache-php<minor> images from
# lab/images and the nginx:1.27-alpine image. Results: one TSV row per check,
# kept in lab/integration/.temp-files-out/.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VERSIONS="${*:-5.6 7.4 8.3}"
SAPIS="${SAPIS:-fpm apache}"
NGINX_IMAGE="${NGINX_IMAGE:-nginx:1.27-alpine}"
OD="$ROOT/lab/integration/.temp-files-out"
mkdir -p "$OD"; chmod 777 "$OD"
ALL="$OD/results.tsv"; : > "$ALL"

feature() {
  case "$1" in
    5.*) echo php5 ;;
    7.*) echo php7 ;;
    *) echo php8 ;;
  esac
}

cleanup_fpm() {
  docker rm -f "howdah-temp-nginx-$1" "howdah-temp-$1" >/dev/null 2>&1 || true
}

for V in $VERSIONS; do
  F=$(feature "$V")
  VOUT="$OD/$V"; mkdir -p "$VOUT"; chmod 777 "$VOUT"
  : > "$VOUT/nginx.err"; : > "$VOUT/fpm.err"; : > "$VOUT/rows.tsv"; : > "$VOUT/rows-ap.tsv"
  chmod 666 "$VOUT/nginx.err" "$VOUT/fpm.err"

  if echo "$SAPIS" | tr ' ' '\n' | grep -qx fpm; then
    # howdah-dev-php8.3 is a patched engine, where oom_exit stays off.
    DEV="howdah-dev-php$V"; [ "$V" = 8.3 ] && DEV=howdah-dev-php8.3.30
    if ! docker image inspect "$DEV" >/dev/null 2>&1; then
      printf '%s\tfpm-nginx\tall\tNOT-RUN\tno %s image\n' "$V" "$DEV" >> "$ALL"
    else
      echo "== $V: php-fpm behind nginx ($DEV + $NGINX_IMAGE) =="
      cleanup_fpm "$V"
      docker run -d --name "howdah-temp-$V" \
        -v "$ROOT":/src:ro -v "$VOUT":/out -v "howdah-temp-target-$V":/tmp/t \
        "$DEV" sleep infinity >/dev/null
      docker run -d --name "howdah-temp-nginx-$V" --network "container:howdah-temp-$V" \
        -v "$VOUT":/out -v "$ROOT/lab/integration/refusal_nginx.conf":/etc/nginx/nginx.conf:ro \
        "$NGINX_IMAGE" >/dev/null
      docker exec -e CARGO_TARGET_DIR=/tmp/t "howdah-temp-$V" \
        sh /src/lab/integration/temp_files_container.sh "$F" /out/rows.tsv fpm \
        || printf '%s\tfpm-nginx\tdriver\tFAIL\tcontainer script exited non-zero\n' "$V" >> "$ALL"
      cat "$VOUT/rows.tsv" >> "$ALL"
      cleanup_fpm "$V"
    fi
  fi

  if echo "$SAPIS" | tr ' ' '\n' | grep -qx apache; then
    APDEV="howdah-dev-apache-php$V"
    if ! docker image inspect "$APDEV" >/dev/null 2>&1; then
      printf '%s\tapache\tall\tNOT-RUN\tno %s image\n' "$V" "$APDEV" >> "$ALL"
    else
      echo "== $V: Apache mod_php prefork ($APDEV) =="
      docker run --rm -v "$ROOT":/src:ro -v "$VOUT":/out -v "howdah-temp-target-ap-$V":/tmp/t \
        -e CARGO_TARGET_DIR=/tmp/t "$APDEV" \
        sh /src/lab/integration/temp_files_container.sh "$F" /out/rows-ap.tsv apache \
        || printf '%s\tapache\tdriver\tFAIL\tcontainer script exited non-zero\n' "$V" >> "$ALL"
      cat "$VOUT/rows-ap.tsv" >> "$ALL"
    fi
  fi
done

echo
echo "=================== temp-file cleanup results ==================="
cat "$ALL"
echo
awk -F'\t' '{tot++; c[$4]++} END{printf "rows: %d   PASS: %d   FAIL: %d   SKIP: %d   NOT-RUN: %d\n", tot, c["PASS"], c["FAIL"], c["SKIP"], c["NOT-RUN"]}' "$ALL"
if grep -qE "	(FAIL|NOT-RUN)	" "$ALL" || ! grep -q "	PASS	" "$ALL"; then exit 1; fi
