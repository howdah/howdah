#!/bin/sh
# Howdah no_new_privs under AppArmor: boots an Ubuntu 24.04 cloud image, installs
# php-fpm, nginx, Postfix, MariaDB and msmtp in it, and compares a small site with
# `no_new_privs = false` and `true`: first with an enforced profile on php-fpm, then
# with php-fpm unconfined, as Ubuntu ships it, and Ubuntu's own msmtp profile on.
# Prints one row per check with both values, then PASS or FAIL lines. See README.md.
#
#   lab/vm/apparmor.sh <ubuntu-24.04-server-cloudimg-amd64.img> <howdah.so for PHP 8.3, NTS>
#
# Needs, options and clean-up as in selinux.sh.
set -eu
[ $# -eq 2 ] || { sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2; }
COMMON=$(dirname "$0")/common.sh
# shellcheck source=lab/vm/common.sh
. "$COMMON"

GUEST=$(cat <<'GUEST'
#!/bin/bash
# Runs as root in the VM. Arg 1: setup | compare.
set -u
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
WWW=/var/www/html INI=/etc/php/8.3/fpm/conf.d SVC=php8.3-fpm WEBUSER=www-data
FPM=/etc/apparmor.d/php-fpm-lab OWN=/etc/apparmor.d/own-lab
. /home/lab/common.sh

if [ "$1" = setup ]; then
  set -eE; trap 'echo "FAIL setup, line $LINENO: $BASH_COMMAND"' ERR
  q cloud-init status --wait
  echo "== installing packages"
  debconf-set-selections <<'D'
postfix postfix/main_mailer_type select Local only
postfix postfix/mailname string lab
D
  q apt-get -q update
  q apt-get -qy install php8.3-fpm php8.3-cli php8.3-mysql nginx mariadb-server postfix msmtp apparmor-utils
  site_setup
  # Copies of `cat`, which print the profile they run under.
  for n in plain child own stack cstack; do install -m 755 /usr/bin/cat /usr/local/bin/$n-cat; done
  cat > /etc/nginx/sites-available/default <<'N'
server {
  listen 80 default_server;
  root /var/www/html;
  location ~ \.php$ { include snippets/fastcgi-php.conf; fastcgi_pass unix:/run/php/php8.3-fpm.sock; }
}
N
  # Wide open on purpose: only the change of profile is being tested.
  cat > $FPM <<'A'
abi <abi/4.0>,
include <tunables/global>
profile php-fpm-lab /usr/sbin/php-fpm8.3 flags=(attach_disconnected) {
  include <abstractions/base>
  capability, network, unix, signal, ptrace,
  / rwm,
  /** rwkl,
  /**.so* mr,
  /usr/sbin/php-fpm8.3 mr,
  /{,usr/}{,s}bin/* mrix,
  /usr/lib/postfix/** mrix,
  /usr/local/bin/{plain-cat,suid-id} mrix,
  /usr/local/bin/child-cat Cx -> child,
  /usr/local/bin/own-cat Px -> own-lab,
  /usr/local/bin/stack-cat Pix -> &own-lab,
  /usr/local/bin/cstack-cat Cx -> &child,
  profile child {
    include <abstractions/base>
    signal, unix,
    /usr/local/bin/*-cat mr,
    /proc/** r,
  }
}
A
  cat > $OWN <<'A'
abi <abi/4.0>,
include <tunables/global>
profile own-lab /usr/local/bin/own-cat {
  include <abstractions/base>
  signal, unix,
  /usr/local/bin/*-cat mr,
  /proc/** r,
}
A
  apparmor_parser -r $OWN $FPM
  # Ubuntu installs a profile for msmtp but leaves it off. Switch it on.
  rm /etc/apparmor.d/disable/usr.bin.msmtp
  apparmor_parser -r /etc/apparmor.d/usr.bin.msmtp
  q systemctl restart postfix nginx
  exit 0
fi

label() { cat "/proc/$1/attr/current"; }
msmtp_label() { # the profile of a running msmtp that PHP started
  page msmtp "la-$1" > /root/msmtp.rc & W=$!
  L="not seen"
  for _ in $(seq 40); do
    P=$(pgrep -x msmtp | head -1); [ -n "$P" ] && L=$(label "$P" 2>/dev/null) && break; sleep 0.1
  done
  wait $W; echo "$L, $(cat /root/msmtp.rc)"
}

phase() { # phase off|on: php-fpm confined, then unconfined
  results "$1"; tag="$1$(date +%s)"
  if [ "$1" = on ]; then key true; else key false; fi
  since=$(date '+%F %T')
  apparmor_parser -r $OWN $FPM || die "profiles"
  fpm '/usr/sbin/sendmail -t -i'
  put "profile, FPM master" "$(label "$(master)")"
  put "profile, worker" "$(label "$(page pid)")"
  site_checks "$tag"
  put "ix program" "$(page exec plain-cat)"
  put "Cx program" "$(page exec child-cat)"
  put "Px program" "$(page exec own-cat)"
  put "stacked Pix program" "$(page exec stack-cat)"
  put "stacked Cx program" "$(page exec cstack-cat)"
  apparmor_parser -R $OWN || die "unload own-lab"
  put "stacked Pix, own-lab not loaded" "$(page exec stack-cat)"
  apparmor_parser -r $OWN || die "load own-lab"
  fpm '/usr/bin/msmtp -t'
  msmtp_checks "$tag"
  put "ix msmtp: profile" "$(msmtp_label "$tag")"
  sleep 1
  journalctl -k --since "$since" -o cat | grep 'apparmor="DENIED"' > "/root/den.$1"
  put "denials: no new privs" "$(grep -c 'operation="exec".*info="no new privs"' "/root/den.$1")"

  apparmor_parser -R $FPM || die "unload php-fpm-lab"
  fpm '/usr/bin/msmtp -t'
  put "unconfined: FPM master" "$(label "$(master)")"
  put "unconfined: worker flag" "$(nnp "$(page pid)")"
  put "unconfined: own-cat" "$(page exec own-cat)"
  put "unconfined: msmtp profile" "$(msmtp_label "un-$tag")"
  put "unconfined: msmtp, arrival" "$(arrived "la-un-$tag")"
  put "unconfined: mail(), msmtp" "$(page mail "mu-$tag")"
  put "unconfined: mail(), arrival" "$(arrived "mu-$tag")"
  sleep 2
}

echo "== versions"
. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r)"
dpkg-query -W apparmor php8.3-fpm nginx postfix mariadb-server msmtp || die "packages"
echo "== loaded profiles used here"
grep -E '^(php-fpm-lab|own-lab|msmtp)' /sys/kernel/security/apparmor/profiles

phase off; phase on
for p in off on; do echo "== denials, php-fpm confined, key $p"; sed 's/audit([^)]*)//; s/ pid=[0-9]*//' /root/den.$p | sort | uniq -c; done
echo "== results"; show

echo "== verdict"
site_wants
for c in "profile, FPM master" "profile, worker" "ix program"; do same "$c" "php-fpm-lab (enforce)*"; done
same "unconfined: FPM master" unconfined
want "unconfined: worker flag" 0 1
same "unconfined: own-cat" "own-lab (enforce) rc=0"
same "unconfined: msmtp profile" "msmtp (enforce), rc=0"
same "unconfined: msmtp, arrival" delivered
same "unconfined: mail(), msmtp" "true at once "
same "unconfined: mail(), arrival" delivered
# From here on: effects of the setting, not faults. A FAIL means that AppArmor or the
# programs changed: update README.md.
want "Cx program" "php-fpm-lab//child (enforce) rc=0" "*Operation not permitted rc=126"
want "Px program" "own-lab (enforce) rc=0" "*Operation not permitted rc=126"
same "stacked Pix program" "own-lab//&php-fpm-lab (enforce) rc=0"
same "stacked Cx program" "*Permission denied rc=126"
same "stacked Pix, own-lab not loaded" "php-fpm-lab (enforce) rc=0"
same "ix msmtp: profile" "php-fpm-lab (enforce), rc=0"
want "sendmail by popen" "rc=0 at once" "rc=124 after 2? s"
want "denials: no new privs" 0 2
verdict
GUEST
)

vm_start "$1" "$2" apparmor
vm "sudo bash guest.sh setup"
vm "sudo bash guest.sh compare"
