#!/bin/sh
# nested_request lab (host driver; 1.10 design §3.1, CVE-2026-151113). Under
# mod_php an Apache internal redirect can start a PHP request inside another
# one. Does Howdah end the worker then, name the right request in its event, and
# leave every ordinary request alone?
#
# The triggers are harmless: a malformed chunk in a request body and an invalid
# byte in a response header, each with a PHP ErrorDocument. See
# nested_request_container.sh for the rows.
#
# Usage (repo root):
#   lab/integration/nested_request.sh          # 5.6 7.4 8.3
#   lab/integration/nested_request.sh 8.3      # one minor
#
# Needs the howdah-dev-apache-php<minor> images from lab/images. Results: one
# TSV row per check, kept in lab/integration/.nested-request-out/.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VERSIONS="${*:-5.6 7.4 8.3}"
OD="$ROOT/lab/integration/.nested-request-out"
mkdir -p "$OD"
ALL="$OD/results.tsv"

feature() {
  case "$1" in
    5.*) echo php5 ;;
    7.*) echo php7 ;;
    *) echo php8 ;;
  esac
}

one() {
  V="$1"; IMG="howdah-dev-apache-php$V"; VOUT="$OD/$V"
  mkdir -p "$VOUT"; chmod 777 "$VOUT"; : > "$VOUT/rows.tsv"
  if ! docker image inspect "$IMG" >/dev/null 2>&1; then
    printf '%s\tall\tNOT-RUN\tno %s image\n' "$V" "$IMG" >> "$VOUT/rows.tsv"
    return 0
  fi
  docker run --rm -v "$ROOT":/src:ro -v "$VOUT":/out -v "howdah-temp-target-ap-$V":/tmp/t \
    -e CARGO_TARGET_DIR=/tmp/t "$IMG" \
    sh /src/lab/integration/nested_request_container.sh "$(feature "$V")" /out/rows.tsv \
    || printf '%s\tdriver\tFAIL\tcontainer script exited non-zero\n' "$V" >> "$VOUT/rows.tsv"
}

for V in $VERSIONS; do one "$V" & done
wait
: > "$ALL"
for V in $VERSIONS; do cat "$OD/$V/rows.tsv" >> "$ALL"; done

echo
echo "=================== nested_request results ==================="
cat "$ALL"
echo
awk -F'\t' '{tot++; c[$3]++} END{printf "rows: %d   PASS: %d   FAIL: %d   SKIP: %d   NOT-RUN: %d\n", tot, c["PASS"], c["FAIL"], c["SKIP"], c["NOT-RUN"]}' "$ALL"
if grep -qE "	(FAIL|NOT-RUN)	" "$ALL" || ! grep -q "	PASS	" "$ALL"; then exit 1; fi
