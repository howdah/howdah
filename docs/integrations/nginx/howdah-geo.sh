#!/bin/sh
# Keep lists of addresses for nginx's geo block. fail2ban's howdah-nginx-geo
# action calls it as root. Install as /usr/local/sbin/howdah-geo (root:root, 0755).
#
#   howdah-geo add   <list> <address>
#   howdah-geo del   <list> <address>
#   howdah-geo flush <list>
#
# Each list is a file <dir>/<list>.list with one address per line. <dir>/all.geo is
# built from all of them and is the one file nginx includes (geo does not accept a
# wildcard). An address on two lists stays in all.geo until both let it go.
#
# IPv6 is listed as its /64, because one visitor usually has a whole /64.
#
# The addresses come from a log that the PHP user can write, so nothing is trusted:
# every line is checked again when all.geo is built, a bad one is left out, and nginx
# tests the new file before it replaces the old one. If that test fails, the old lists
# stay and the exit status is 1.
#
# nginx is reloaded about a second after a change, once for all changes in that
# second. Its message is in <dir>/reload.err.
set -eu
umask 022

DIR=${HOWDAH_GEO_DIR:-/etc/nginx/howdah}
MAX=${HOWDAH_GEO_MAX:-2000}          # addresses per list; more are refused
DELAY=${HOWDAH_GEO_DELAY:-1}         # seconds to collect changes before a reload
NGINX=${HOWDAH_GEO_NGINX:-nginx}
PER_NET=16                           # addresses remembered per /64 and list

die() { echo "howdah-geo: $*" >&2; exit 1; }

# Reads addresses, prints "<address> <network>" for each good one. Refused: anything
# that is not exactly one IPv4 or IPv6 address, 0.x, 127.x, 224.x and above, and IPv6
# addresses whose first 64 bits are zero (::, ::1, ::ffff:1.2.3.4).
networks() { awk '
  function v4(a,  p, i) {
    if (split(a, p, ".") != 4) return ""
    for (i = 1; i <= 4; i++)
      if (p[i] !~ /^(0|[1-9][0-9]*)$/ || length(p[i]) > 3 || p[i] + 0 > 255) return ""
    if (p[1] + 0 == 0 || p[1] + 0 == 127 || p[1] + 0 >= 224) return ""
    return a
  }
  function v6(a,  i, h, t, nh, nt, g, n, all) {
    i = index(a, "::")
    if (i) {
      nh = (i == 1) ? 0 : split(substr(a, 1, i - 1), h, ":")
      nt = (i + 2 > length(a)) ? 0 : split(substr(a, i + 2), t, ":")
      if (nh + nt > 7) return ""
      for (n = 1; n <= 8; n++) g[n] = (n <= nh) ? h[n] : (n > 8 - nt) ? t[n - 8 + nt] : "0"
    } else if (split(a, g, ":") != 8) return ""
    for (n = 1; n <= 8; n++) {
      if (g[n] !~ /^[0-9a-fA-F]+$/ || length(g[n]) > 4) return ""
      sub(/^0+/, "", g[n]); if (g[n] == "") g[n] = "0"
    }
    all = g[1] ":" g[2] ":" g[3] ":" g[4]
    return (all == "0:0:0:0") ? "" : tolower(all) "::/64"
  }
  { net = ($0 ~ /:/) ? v6($0) : v4($0); if (net != "") print $0, net }'; }

cmd=${1:-}; list=${2:-}; ip=${3:-}
case $list in ''|*[!A-Za-z0-9_-]*) die "bad list name" ;; esac
case $cmd in
  add|del)
    case $ip in *[!0-9a-fA-F:.]*|'') die "not an address" ;; esac
    net=$(printf '%s\n' "$ip" | networks); net=${net#* }
    [ "$cmd" = del ] || [ -n "$net" ] || die "not an address to list: $ip" ;;
  flush) ;;
  *) die "usage: howdah-geo add|del <list> <address> | flush <list>" ;;
esac

mkdir -p "$DIR"
file=$DIR/$list.list
all=$DIR/all.geo
new=$DIR/.new-list                   # safe as fixed names: written under the lock
cand=$DIR/.new-geo

# One writer at a time: fail2ban runs every jail in its own thread.
exec 9>"$DIR/.lock"
flock 9
[ -f "$file" ] || : > "$file"
[ -f "$all" ] || : > "$all"
cat "$file" > "$new"
case $cmd in
  add)
    if ! grep -qxF -- "$ip" "$file"; then
      [ "$(networks < "$file" | awk -v n="$net" '$2 == n' | wc -l)" -lt "$PER_NET" ] || exit 0
      [ "$(wc -l < "$file")" -lt "$MAX" ] || die "$list is full ($MAX addresses), $ip not added"
      printf '%s\n' "$ip" >> "$new"
    fi ;;
  del) grep -vxF -- "$ip" "$file" > "$new" || [ $? -eq 1 ] ;;
  flush) : > "$new" ;;
esac

# all.geo from the other lists and the new version of this one
{ cat "$new"; for f in "$DIR"/*.list; do [ "$f" = "$file" ] || cat "$f"; done; } \
  | networks | awk '{ print $2 " 1;" }' | sort -u > "$cand"

if ! cmp -s "$cand" "$all"; then
  printf 'pid %s/.test.pid;\nerror_log stderr;\nevents { }\nhttp { geo $howdah_test { default 0; include %s; } }\n' \
    "$DIR" "$cand" > "$DIR/.test.conf"
  if ! "$NGINX" -t -q -c "$DIR/.test.conf" 2> "$DIR/test.err"; then
    # An address nginx dislikes is not kept. A removal is, and shows up later.
    [ "$cmd" = add ] || mv -f "$new" "$file"
    die "nginx refused the new list, the old one stays: see $DIR/test.err"
  fi
  mv -f "$new" "$file"
  mv -f "$cand" "$all"
else
  mv -f "$new" "$file"
  exit 0
fi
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
