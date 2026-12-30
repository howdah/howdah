#!/bin/sh
# Keep lists of addresses for nginx's geo block. fail2ban's howdah-nginx-geo
# action calls it as root. Install as /usr/local/sbin/howdah-geo (root:root, 0755).
#
#   howdah-geo add   <list> <address>
#   howdah-geo del   <list> <address>
#   howdah-geo flush <list>
#
# Each list is a file <dir>/<list>.list. All lists together are <dir>/all.geo,
# the one file nginx includes (geo does not accept a wildcard). So an address on
# two lists stays in all.geo until both let it go.
#
# A file is written under another name and renamed, so nginx never reads half of
# it. nginx is reloaded about a second after a change, once for all changes in
# that second. If the reload fails, nginx keeps running with the old lists and
# its message is in <dir>/reload.err.
set -eu
umask 022

DIR=${HOWDAH_GEO_DIR:-/etc/nginx/howdah}
MAX=${HOWDAH_GEO_MAX:-2000}          # addresses per list; more are refused
DELAY=${HOWDAH_GEO_DELAY:-1}         # seconds to collect changes before a reload
NGINX=${HOWDAH_GEO_NGINX:-nginx}

die() { echo "howdah-geo: $*" >&2; exit 1; }

cmd=${1:-}; list=${2:-}; ip=${3:-}
case $list in ''|*[!A-Za-z0-9_-]*) die "bad list name" ;; esac
case $cmd in
  add|del)
    case $ip in
      *[!0-9a-fA-F:.]*|'') die "not an address" ;;
      *:*) ;;
      *) echo "$ip" | awk -F. 'NF!=4{exit 1}{for(i=1;i<=4;i++)if($i!~/^[0-9]+$/||$i>255)exit 1}' \
           || die "not an address" ;;
    esac ;;
  flush) ;;
  *) die "usage: howdah-geo add|del <list> <address> | flush <list>" ;;
esac

mkdir -p "$DIR"
file=$DIR/$list.list
all=$DIR/all.geo
new=$DIR/.new                        # safe as a fixed name: written under the lock
line="$ip 1;"

# One writer at a time: fail2ban runs every jail in its own thread.
exec 9>"$DIR/.lock"
flock 9
[ -f "$file" ] || : > "$file"
case $cmd in
  add)
    if ! grep -qxF -- "$line" "$file"; then
      [ "$(wc -l < "$file")" -lt "$MAX" ] || die "$list is full ($MAX addresses), $ip not added"
      { cat "$file"; echo "$line"; } > "$new"
      mv -f "$new" "$file"
    fi ;;
  del)
    grep -vxF -- "$line" "$file" > "$new" || [ $? -eq 1 ]
    mv -f "$new" "$file" ;;
  flush) : > "$file" ;;
esac
sort -u "$DIR"/*.list > "$new"
if [ -f "$all" ] && cmp -s "$new" "$all"; then exit 0; fi
mv -f "$new" "$all"
exec 9>&-

# The first change starts a timer; later ones find the lock taken and leave.
# The lock is let go before the reload, so no change can fall in between.
(
  exec 8>"$DIR/.reload"
  flock -n 8 || exit 0
  sleep "$DELAY"
  exec 8>&-
  "$NGINX" -s reload 2> "$DIR/reload.err" || true
) >/dev/null 2>&1 </dev/null &
