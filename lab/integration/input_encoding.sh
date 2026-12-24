#!/bin/sh
# input_encoding lab (host driver; 1.10 design §5). Does Howdah report a GET or
# POST value, or a request path, that is not valid text in the site's charset,
# once per request, and leave ordinary traffic and the request itself alone?
# php-fpm with one worker behind a real nginx, then the CLI server.
#
# Every row compares what the application received, byte for byte, with what was
# sent. The same rows run without Howdah first, so a "nothing changed" row means
# something.
#
# Usage (repo root):
#   lab/integration/input_encoding.sh          # 5.6 7.4 8.3
#   lab/integration/input_encoding.sh 8.3      # one minor
#
# Needs the howdah-dev-php<minor> images and nginx:1.27-alpine. Results: one TSV
# row per check, kept in lab/integration/.input-encoding-out/.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
NGINX_IMAGE="${NGINX_IMAGE:-nginx:1.27-alpine}"
OD="$ROOT/lab/integration/.input-encoding-out"

feature() { case "$1" in 5.*) echo php5 ;; 7.*) echo php7 ;; *) echo php8 ;; esac; }

if [ "${1:-}" = --job ]; then
  V=$2; OUT="$OD/$V"; IMG="howdah-dev-php$V"; C="howdah-ie-$V"
  mkdir -p "$OUT"; chmod 777 "$OUT"
  for f in rows.tsv nginx.err fpm.err; do : > "$OUT/$f"; chmod 666 "$OUT/$f"; done
  if ! docker image inspect "$IMG" >/dev/null 2>&1; then
    printf '%s\tall\tall\tNOT-RUN\tno %s image\n' "$V" "$IMG" > "$OUT/rows.tsv"; exit 0
  fi
  docker rm -f "$C-nginx" "$C" >/dev/null 2>&1 || true
  docker run -d --name "$C" -v "$ROOT":/src:ro -v "$OUT":/out -v "howdah-temp-target-$V":/tmp/t \
    -e CARGO_TARGET_DIR=/tmp/t "$IMG" sleep infinity >/dev/null
  # Port 8080 of the body_gate config sends every path to one front controller.
  docker run -d --name "$C-nginx" --network "container:$C" -v "$OUT":/out \
    -v "$ROOT/lab/integration/body_gate_nginx.conf":/etc/nginx/nginx.conf:ro "$NGINX_IMAGE" >/dev/null
  docker exec "$C" sh /src/lab/integration/input_encoding_container.sh "$(feature "$V")" /out/rows.tsv \
    || printf '%s\tall\tdriver\tFAIL\tcontainer script exited non-zero\n' "$V" >> "$OUT/rows.tsv"
  docker rm -f "$C-nginx" "$C" >/dev/null 2>&1 || true
  exit 0
fi

VERSIONS="${*:-5.6 7.4 8.3}"
mkdir -p "$OD"
# shellcheck disable=SC2086
printf '%s\n' $VERSIONS | xargs -P 4 -L 1 "$0" --job

ALL="$OD/results.tsv"; : > "$ALL"
for V in $VERSIONS; do cat "$OD/$V/rows.tsv" >> "$ALL"; done
echo
echo "=================== input_encoding results ==================="
cat "$ALL"
echo
awk -F'\t' '{tot++; c[$4]++} END{printf "rows: %d   PASS: %d   FAIL: %d   NOT-RUN: %d\n", tot, c["PASS"], c["FAIL"], c["NOT-RUN"]}' "$ALL"
if grep -qE "	(FAIL|NOT-RUN)	" "$ALL" || ! grep -q "	PASS	" "$ALL"; then exit 1; fi
