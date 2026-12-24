#!/bin/sh
# aborted_include lab (host driver; 1.10 design §3.2, CVE-2026-150630). Under
# mod_php, when a script included with virtual() is aborted, the outer script
# goes on running on a corrupted VM stack. Does Howdah end the worker then, on
# PHP 8.0 and later, and leave every other ending of the include alone?
#
# The triggers are harmless: an E_USER_ERROR, a time limit, a memory limit and a
# client that stops reading. See aborted_include_container.sh for the rows.
#
# Usage (repo root):
#   lab/integration/aborted_include.sh          # 8.3 7.4
#   lab/integration/aborted_include.sh 8.3      # one minor
#
# Needs the howdah-dev-apache-php<minor> images from lab/images. Results: one
# TSV row per check, kept in lab/integration/.aborted-include-out/.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VERSIONS="${*:-8.3 7.4}"
OD="$ROOT/lab/integration/.aborted-include-out"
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
    sh /src/lab/integration/aborted_include_container.sh "$(feature "$V")" /out/rows.tsv \
    || printf '%s\tdriver\tFAIL\tcontainer script exited non-zero\n' "$V" >> "$VOUT/rows.tsv"
}

for V in $VERSIONS; do one "$V" & done
wait
: > "$ALL"
for V in $VERSIONS; do cat "$OD/$V/rows.tsv" >> "$ALL"; done

echo
echo "=================== aborted_include results =================="
cat "$ALL"
echo
awk -F'\t' '{tot++; c[$3]++} END{printf "rows: %d   PASS: %d   FAIL: %d   SKIP: %d   NOT-RUN: %d\n", tot, c["PASS"], c["FAIL"], c["SKIP"], c["NOT-RUN"]}' "$ALL"
if grep -q "	FAIL	" "$ALL"; then exit 1; fi
