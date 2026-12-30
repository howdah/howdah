#!/bin/sh
# From one upload_exec event to a folder of evidence and a quarantine command
# that a person can approve. This script never moves or changes a site file.
#
#   howdah-evidence.sh --request-id ID --docroot DIR --upload-dir DIR
#                      --quarantine DIR --out DIR [--hours N] EVENTS...
#
# Run as root (or a user that can read the site), not as the PHP user. Needs jq
# and howdah-check. Exit: 0 one file found and command printed, 1 nothing to
# quarantine, 2 error.
set -eu
umask 077
export LC_ALL=C
die() { echo "howdah-evidence: $*" >&2; exit 2; }
id=''; docroot=''; updir=''; qdir=''; out=''; hours=24
while [ $# -gt 0 ]; do
  case "$1" in
    --request-id) id=${2:?}; shift 2 ;;
    --docroot) docroot=${2:?}; shift 2 ;;
    --upload-dir) updir=${2:?}; shift 2 ;;
    --quarantine) qdir=${2:?}; shift 2 ;;
    --out) out=${2:?}; shift 2 ;;
    --hours) hours=${2:?}; shift 2 ;;
    --) shift; break ;;
    -*) die "unknown option: $1" ;;
    *) break ;;
  esac
done
[ -n "$id" ] && [ -n "$docroot" ] && [ -n "$updir" ] && [ -n "$qdir" ] && [ -n "$out" ] && [ $# -gt 0 ] ||
  { sed -n '5,6p' "$0" >&2; exit 2; }
case "$id" in *[!0-9a-f]*) die 'a request id is lowercase hex' ;; esac
case "$hours" in *[!0-9]*) die '--hours takes a number' ;; esac
for c in jq howdah-check sha256sum; do command -v $c >/dev/null || die "needs $c"; done
docroot=$(cd -P -- "$docroot" && pwd) || die 'no such docroot'
for f in "$@"; do [ -f "$f" ] && [ -r "$f" ] || die "not a regular file that I can read: $f"; done
[ ! -e "$out" ] || die "$out exists; use a new directory for each case"
mkdir -- "$out"; out=$(cd -P -- "$out" && pwd)
case "$out/" in "$docroot"/*) rmdir "$out"; die '--out must be outside the docroot' ;; esac
quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }

# 1. The events. jq only says which lines match; awk copies them byte for byte, also
# when they are not valid UTF-8. Both read one snapshot, because the log grows. Values
# go to jq as data (--arg).
tmp=$(mktemp -d "$out.tmp.XXXXXX")   # beside --out: /tmp is often a small RAM disk
trap 'rm -rf "${tmp:?}"' EXIT; trap 'exit 130' INT TERM HUP
awk 1 "$@" > "$tmp/all"      # awk 1 also ends a last line that has no newline
pick() { # pick FILTER [JQ ARGS]: the lines whose event passes the filter
  filter=$1; shift
  jq -nRr "$@" "foreach inputs as \$l (0; . + 1; . as \$n | \$l | fromjson? | objects | select($filter) | \$n)" \
    "$tmp/all" > "$tmp/lines"
  awk 'FILENAME == ARGV[1] { want[$1] = 1; next } FNR in want' "$tmp/lines" "$tmp/all"
}
pick '.request_id == $id' --arg id "$id" > "$out/request.jsonl"
shas=$(jq -sc '[.[] | select(.rule == "upload_exec") | .script_sha256 | strings | select(test("^[0-9a-f]{64}$"))] | unique' "$out/request.jsonl")
grep -q '"rule":"upload_exec"' "$out/request.jsonl" || die 'no upload_exec event with this request id'
ip=$(jq -r 'select(.rule == "upload_exec") | .client_ip | strings' "$out/request.jsonl" | head -n 1)
ts=$(jq -r 'select(.rule == "upload_exec") | .ts' "$out/request.jsonl" | head -n 1)
: > "$out/address.jsonl"
if [ -n "$ip" ]; then
  pick '.client_ip == $ip and (((.ts | tonumber?) - ($ts | tonumber?) | fabs) <= ($h | tonumber) * 3600000)' \
    --arg ip "$ip" --arg ts "$ts" --arg h "$hours" > "$out/address.jsonl"
fi
summary() { jq -r '[(try (.ts | tonumber / 1000 | floor | todate) catch "?"), .action, .rule, .method, .uri]
  | map(tostring | gsub("[^ -~]"; "?")) | join("  ")' "$1" | cut -c1-200 | head -n 20; }
echo "Same request ($(wc -l < "$out/request.jsonl") line(s)):"; summary "$out/request.jsonl"
echo "Same address, $hours hours around it ($(wc -l < "$out/address.jsonl") line(s), first 20):"
summary "$out/address.jsonl"

# 2. The files. scan reads, it does not change anything; exit 1 means findings.
rc=0; howdah-check scan "$docroot" --upload-dir "$updir" --json > "$out/scan.json" || rc=$?
[ $rc -le 1 ] || die 'howdah-check scan failed'
echo "Scan: $(jq -r '.summary | "\(.findings) finding(s) in \(.files) file(s)"' "$out/scan.json"), see scan.json"

# 3. The file of the event: the scan finding with the same digest.
jq --argjson s "$shas" '[.findings[] | select(.sha256 as $d | $s | index($d)) | select(.check == "php-in-upload-dir") | .path] | unique' \
  "$out/scan.json" > "$out/match.json"
finish() {
  (cd "$out"; set -- *.json*; [ ! -f dry-run.txt ] || set -- "$@" dry-run.txt; sha256sum -- "$@" > SHA256SUMS)
  echo "Evidence: $out"; exit "$1"
}
n=$(jq length "$out/match.json")
if [ "$n" = 0 ]; then
  echo "No PHP file in the upload directory has the digest of the event."
  echo "It was removed or changed since, or the event has no digest. Read scan.json by hand."
  finish 1
fi
if [ "$(jq 'all(test("^[ -~]+$"))' "$out/match.json")" != true ]; then
  echo "A matching file has unusual characters in its name. See match.json; handle it by hand."
  finish 1
fi
if [ "$n" -gt 50 ]; then
  echo "$n copies of this file, too many for one command. See match.json; handle it by hand."
  finish 1
fi
jq -r '.[]' "$out/match.json" > "$tmp/paths"
set --; while IFS= read -r p; do set -- "$@" "$p"; done < "$tmp/paths"

# 4. The dry run. Without --apply, howdah-check moves nothing.
echo; echo "Dry run (nothing is moved):"
howdah-check quarantine --docroot "$docroot" --to "$qdir" -- "$@" | tee "$out/dry-run.txt"
echo; echo "If a person agrees, stop PHP or close the hole first, then run:"
printf '  howdah-check quarantine --docroot %s --to %s --apply --' "$(quote "$docroot")" "$(quote "$qdir")"
for p in "$@"; do printf ' %s' "$(quote "$p")"; done; echo
finish 0
