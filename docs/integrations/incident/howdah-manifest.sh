#!/bin/sh
# "Was this file ours, and was it changed?" Compare the script_sha256 of Layer 4
# events with a list of digests made at deploy time.
#
#   howdah-manifest.sh make DOCROOT > MANIFEST       at deploy time; keep it off the server
#   howdah-manifest.sh check MANIFEST DOCROOT EVENTS...
#
# Reads only. Needs jq (check) and sha256sum. Exit: 0 every digest is in the
# manifest, 1 at least one is not or an event has no digest, 2 error.
set -eu
export LC_ALL=C
die() { echo "howdah-manifest: $*" >&2; exit 2; }
usage() { sed -n '5,6p' "$0" >&2; exit 2; }
# Paths are relative to the docroot, so releases in different directories compare.
digests() { (cd -P -- "$1" && find . -type f -print0 | sort -z | xargs -0 sha256sum --); }
show() { tr -c '[:print:]\n' '?'; }

case "${1:-}" in
make)
  [ $# = 2 ] || usage
  digests "$2"
  ;;
check)
  [ $# -ge 4 ] || usage
  manifest=$2; docroot=$3; shift 3
  [ -f "$manifest" ] && [ -s "$manifest" ] || die "cannot read the manifest"
  [ -d "$docroot" ] || die "no such directory: $docroot"
  command -v jq >/dev/null || die "needs jq"
  for f in "$@"; do [ -f "$f" ] && [ -r "$f" ] || die "not a regular file that I can read: $f"; done
  t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
  # sha256sum puts a backslash before a line whose file name it had to escape
  sed 's/^\\//' "$manifest" > "$t/then"
  digests "$docroot" 2>/dev/null | sed 's/^\\//' > "$t/now" || true
  cat -- "$@" | jq -Rr 'fromjson? | objects | select(.layer == 4) | [
      (.script_sha256 | if type == "string" and test("^[0-9a-f]{64}$") then . else "none" end),
      (.rule   | if type == "string" and test("^[a-z0-9_]+$") then . else "?" end),
      (.action | if type == "string" and test("^[a-z]+$") then . else "?" end)] | join(" ")' |
    sort | uniq -c > "$t/events"
  [ -s "$t/events" ] || { echo 'no Layer 4 events in these files'; exit 0; }
  rc=0
  while read -r n sha rule action; do
    if [ "$sha" = none ]; then
      verdict='NO DIGEST'; path='-'; rc=1
    elif path=$(grep -m 1 "^$sha " "$t/then" | cut -c67-) && [ -n "$path" ]; then
      verdict='OURS'
    else
      rc=1
      path=$(grep -m 1 "^$sha " "$t/now" | cut -c67- || true)
      if [ -z "$path" ]; then verdict='GONE'; path='-'
      elif cut -c67- "$t/then" | grep -Fxq -- "$path"; then verdict='CHANGED'
      else verdict='NOT OURS'; fi
    fi
    printf '%-9s  %-17s %-5s %5s event(s)  %.12s  %s\n' "$verdict" "$rule" "$action" "$n" "$sha" "$path" | show
  done < "$t/events"
  exit $rc
  ;;
*) usage ;;
esac
