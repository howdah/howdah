#!/bin/sh
# body_gate lab (host driver; 1.10 design §4). Does [body_gate] refuse a
# multipart body before PHP parses it, on every path the operator did not list,
# and leave everything else alone? php-fpm behind a real nginx, the CLI server
# and mod_php, always behind a front controller.
#
# "Before PHP parses it" is checked by what parsing leaves behind: no upload
# file was ever created, no upload-progress entry, and the script did not run.
# The listed-path rows show that the same request leaves all three.
#
# Usage (repo root):
#   lab/integration/body_gate.sh          # 5.4 5.6 7.0 7.4 8.3 8.4 8.6
#   lab/integration/body_gate.sh 8.3      # one minor
#
# Needs the howdah-dev-php<minor> images, howdah-dev-apache-php<minor> (5.6, 7.4,
# 8.3) and nginx:1.27-alpine. Results: one TSV row per check, kept in
# lab/integration/.body-gate-out/.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
NGINX_IMAGE="${NGINX_IMAGE:-nginx:1.27-alpine}"
OD="$ROOT/lab/integration/.body-gate-out"

feature() { case "$1" in 5.*) echo php5 ;; 7.*) echo php7 ;; *) echo php8 ;; esac; }

# One job: "fpm <minor>" (php-fpm and the CLI server) or "ap <minor>" (mod_php).
if [ "${1:-}" = --job ]; then
  KIND=$2; V=$3; OUT="$OD/$KIND-$V"
  if [ "$KIND" = ap ]; then IMG="howdah-dev-apache-php$V"; VOL="howdah-temp-target-ap-$V"; SCRIPT=body_gate_apache_container.sh
  else IMG="howdah-dev-php$V"; VOL="howdah-temp-target-$V"; SCRIPT=body_gate_container.sh; fi
  mkdir -p "$OUT"; chmod 777 "$OUT"
  for f in rows.tsv nginx.err fpm.err; do : > "$OUT/$f"; chmod 666 "$OUT/$f"; done
  if ! docker image inspect "$IMG" >/dev/null 2>&1; then
    printf '%s\t%s\tall\tNOT-RUN\tno %s image\n' "$V" "$KIND" "$IMG" > "$OUT/rows.tsv"; exit 0
  fi
  C="howdah-bg-$KIND-$V"
  docker rm -f "$C-nginx" "$C" >/dev/null 2>&1 || true
  docker run -d --name "$C" -v "$ROOT":/src:ro -v "$OUT":/out -v "$VOL":/tmp/t -e CARGO_TARGET_DIR=/tmp/t \
    "$IMG" sleep infinity >/dev/null
  if [ "$KIND" = fpm ]; then
    docker run -d --name "$C-nginx" --network "container:$C" -v "$OUT":/out \
      -v "$ROOT/lab/integration/body_gate_nginx.conf":/etc/nginx/nginx.conf:ro "$NGINX_IMAGE" >/dev/null
  fi
  docker exec "$C" sh "/src/lab/integration/$SCRIPT" "$(feature "$V")" /out/rows.tsv \
    || printf '%s\t%s\tdriver\tFAIL\tcontainer script exited non-zero\n' "$V" "$KIND" >> "$OUT/rows.tsv"
  docker rm -f "$C-nginx" "$C" >/dev/null 2>&1 || true
  exit 0
fi

VERSIONS="${*:-5.4 5.6 7.0 7.4 8.3 8.4 8.6}"
mkdir -p "$OD"
JOBS=""
for V in $VERSIONS; do
  JOBS="$JOBS fpm:$V"
  case "$V" in 5.6|7.4|8.3) JOBS="$JOBS ap:$V" ;; esac
done
# shellcheck disable=SC2086
printf '%s\n' $JOBS | tr ':' ' ' | xargs -P 4 -L 1 "$0" --job

ALL="$OD/results.tsv"; : > "$ALL"
for J in $JOBS; do cat "$OD/$(echo "$J" | tr ':' '-')/rows.tsv" >> "$ALL"; done
echo
echo "=================== body_gate results ==================="
cat "$ALL"
echo
awk -F'\t' '{tot++; c[$4]++} END{printf "rows: %d   PASS: %d   FAIL: %d   SKIP: %d   NOT-RUN: %d\n", tot, c["PASS"], c["FAIL"], c["SKIP"], c["NOT-RUN"]}' "$ALL"
if grep -qE "	(FAIL|NOT-RUN)	" "$ALL" || ! grep -q "	PASS	" "$ALL"; then exit 1; fi
