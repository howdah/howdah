#!/bin/sh
# Howdah no_new_privs under SELinux: boots an AlmaLinux 9 cloud image, installs
# php-fpm, nginx, Postfix, MariaDB and msmtp in it, and compares a small site with
# `no_new_privs = false` and `true` while SELinux is enforcing. Then it loads a small
# policy module that allows the changes of domain, and looks again. Prints one row per
# check with both values, then PASS or FAIL lines. See README.md for the results.
#
#   lab/vm/selinux.sh <AlmaLinux-9-GenericCloud.qcow2> <howdah.so for PHP 8.3, NTS>
#
# The image is not changed: the VM writes to an overlay disk. That disk, the SSH
# key and the VM are removed at the end. SSH listens on 127.0.0.1 only.
#
# Needs qemu-system-x86_64, qemu-img, cloud-localds and ssh. Uses KVM if this user
# can open /dev/kvm, else software emulation (some minutes on a 16-core machine).
#
#   WORK_DIR=dir   where the overlay and the logs go (default /var/tmp)
#   SSH_PORT=n     port on 127.0.0.1 (default 22922)
#   KEEP_VM=1      leave the VM running, and print how to log in and stop it
set -eu
[ $# -eq 2 ] || { sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2; }
COMMON=$(dirname "$0")/common.sh
# shellcheck source=lab/vm/common.sh
. "$COMMON"

GUEST=$(cat <<'GUEST'
#!/bin/bash
# Runs as root in the VM. Arg 1: setup | compare.
set -u
export LC_ALL=C
WWW=/usr/share/nginx/html INI=/etc/php.d SVC=php-fpm WEBUSER=apache
. /home/lab/common.sh

if [ "$1" = setup ]; then
  set -eE; trap 'echo "FAIL setup, line $LINENO: $BASH_COMMAND"' ERR
  [ "$(getenforce)" = Enforcing ] || die "SELinux is not enforcing"
  echo "== installing packages"
  q dnf -y module enable php:8.3
  q dnf -y install epel-release
  q dnf -y install php-fpm php-cli php-mysqlnd nginx postfix mariadb-server msmtp \
    policycoreutils-python-utils checkpolicy setools-console audit
  site_setup

  # What an administrator sets for a site that writes files, sends mail and has a database.
  semanage fcontext -a -t httpd_log_t '/var/log/howdah(/.*)?'
  semanage fcontext -a -t httpd_sys_rw_content_t "$WWW/up(/.*)?"
  setsebool -P httpd_can_sendmail=on httpd_can_network_connect_db=on
  # The label that gives a program started by the web server its own domain.
  install -m 755 /usr/bin/id /usr/local/bin/domain-id
  semanage fcontext -a -t httpd_sys_script_exec_t /usr/local/bin/domain-id
  restorecon -RF "$so" /etc/howdah $INI /etc/msmtprc /etc/postfix /var/log/howdah $WWW /usr/local/bin
  q systemctl enable --now auditd postfix php-fpm nginx
  # Log every start of a mail program: the record names the domain it got.
  for f in /usr/bin/msmtp /usr/sbin/sendmail.postfix /usr/sbin/postdrop; do auditctl -w $f -p x -k lab; done
  exit 0
fi

now() { D=$(date +%x); T=$(date +%X); }   # the form ausearch reads
# Without --input-logs, ausearch reads stdin when that is not a terminal.
aus() { ausearch --input-logs "$@" -ts "$D" "$T" 2>&1; }
domain() { # domain <program>: the domain it got when it was last started
  d=$(aus -k lab -c "$1" | grep '^type=SYSCALL.*success=yes' | grep -o ' subj=[^ ]*' | tail -1 | cut -d: -f3)
  echo "${d:-not started}"
}

phase() { # phase off|on
  results "$1"; tag="$1$(date +%s)"
  if [ "$1" = on ]; then key true; else key false; fi
  now; S=$(date +%s)
  fpm '/usr/sbin/sendmail -t -i'
  put "startup line" "$(journalctl -u php-fpm -o cat --since "@$S" | grep -o 'howdah: .*' | tail -1)"
  site_checks "$tag"
  put "exec: id -Z" "$(page exec id)"
  put "program with its own domain" "$(page exec domain)"
  fpm '/usr/bin/msmtp -t'
  msmtp_checks "$tag"
  sleep 3
  put "domain: sendmail" "$(domain sendmail)"
  put "domain: postdrop" "$(domain postdrop)"
  put "domain: msmtp" "$(domain msmtp)"
  put "SELinux mode after" "$(getenforce)"
  A=/root/avc.$1
  aus -m avc,user_avc,selinux_err > "$A"
  grep -q 'denied\|<no matches>' "$A" || { cat "$A"; die "ausearch"; }
  mail='comm="\(sendmail\|msmtp\|postdrop\)"'
  put "denials: change of domain (AVC)" "$(grep -c 'avc:.*nnp_transition' "$A")"
  put "denials: change of domain (ERR)" "$(grep -c 'SELINUX_ERR.*security_bounded_transition' "$A")"
  put "denials: mail, inherited page" "$(grep 'avc:.*denied' "$A" | grep "$mail" | grep -c 'path="[^"]*/t.php"')"
  put "denials: mail, main.cf" "$(grep 'avc:.*denied' "$A" | grep "$mail" | grep -c 'name="main.cf"')"
  put "denials: anything else" "$(grep denied "$A" | grep -v 'nnp_transition\|security_bounded_transition' |
    grep -vc "$mail.*\(path=\"[^\"]*/t.php\"\|name=\"main.cf\"\)")"
  sleep 2
}

echo "== versions"
. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r)"
rpm -q selinux-policy-targeted php-fpm nginx postfix mariadb-server msmtp || die "packages"
echo "== labels"
ls -Z /usr/sbin/php-fpm "$(php -n -r 'echo ini_get("extension_dir");')/howdah.so" /etc/howdah/howdah.toml \
  /usr/sbin/sendmail.postfix /usr/sbin/postdrop /usr/bin/msmtp /usr/local/bin/*-id
getsebool httpd_can_sendmail httpd_can_network_connect_db
echo "== policy rules for changes of domain under no_new_privs: all, and from httpd_t"
sesearch -A -c process2 -p nnp_transition | wc -l
sesearch -A -s httpd_t -c process2 -p nnp_transition | tee /root/rules; [ -s /root/rules ] || echo none
echo "== mod_php in the distribution (control: mod_ssl)"
dnf -q repoquery --whatprovides '*/modules/mod_ssl.so' | head -1 | tee /root/modssl
dnf -q repoquery --whatprovides '*/modules/libphp*.so' > /root/modphp || die "repoquery"
grep . /root/modphp || echo "none"

phase off; phase on
for p in off on; do echo "== denials, key $p"; grep denied /root/avc.$p | sed 's/ msg=audit([^)]*)//; s/ pid=[0-9]*//; s/ ino=[0-9]*//' | sort | uniq -c; done
echo "== results"; show

echo "== verdict"
check "repoquery finds mod_ssl" "$(cat /root/modssl)" "mod_ssl-*"
check "repoquery finds no mod_php" "$(cat /root/modphp)" ""
site_wants
same "exec: id -Z" "system_u:system_r:httpd_t:s0 rc=0"
same "SELinux mode after" Enforcing
same "denials: anything else" 0
# From here on: effects of the setting, not faults. A FAIL means that the policy or
# the programs changed: update README.md.
want "program with its own domain" "*:httpd_sys_script_t:* rc=0" "*:httpd_t:* rc=0"
want "sendmail by popen" "rc=0 at once" "rc=75 at once"
want "domain: sendmail" system_mail_t httpd_t
want "domain: postdrop" postfix_postdrop_t "not started"
want "domain: msmtp" system_mail_t httpd_t
want "denials: change of domain (AVC)" 0 3
want "denials: change of domain (ERR)" 0 3
want "denials: mail, inherited page" "[1-9]*" 0
want "denials: mail, main.cf" 0 1

echo "== policy module that allows the changes of domain, key on"
cd /root || die "cd"
cat > local_nnp.te <<'T'
module local_nnp 1.0;
require {
  type httpd_t; type httpd_sys_script_t; type system_mail_t;
  class process2 nnp_transition;
}
allow httpd_t httpd_sys_script_t:process2 nnp_transition;
allow httpd_t system_mail_t:process2 nnp_transition;
T
( set -ex
  checkmodule -M -m -o local_nnp.mod local_nnp.te
  semodule_package -o local_nnp.pp -m local_nnp.mod
  semodule -i local_nnp.pp ) 2>&1 || die "policy module"
now; tag="mod$(date +%s)"
check "module: worker still has the flag" "$(nnp "$(page pid)")" 1
check "module: labelled program" "$(page exec domain)" "*:httpd_sys_script_t:* rc=0"
check "module: mail(), msmtp" "$(page mail "ms-$tag")" "true at once "
check "module: mail(), msmtp, arrival" "$(arrived "ms-$tag")" delivered
check "module: sendmail by popen" "$(page popen "po-$tag")" "rc=124 after 2? s"
sleep 3
check "module: domain of msmtp" "$(domain msmtp)" system_mail_t
check "module: domain of sendmail" "$(domain sendmail)" system_mail_t
check "module: domain of postdrop" "$(domain postdrop)" system_mail_t
grep "postdrop.*Permission denied" /var/log/maillog | tail -1
fpm '/usr/sbin/sendmail -t -i'
check "module: mail(), Postfix" "$(page mail "pf-$tag")" "false at once *no_new_privs blocks*"
( set -x; semodule -r local_nnp ) 2>&1 || die "semodule -r"
check "module removed: labelled program" "$(page exec domain)" "*:httpd_t:* rc=0"
verdict
GUEST
)

vm_start "$1" "$2" selinux
vm "sudo bash guest.sh setup"
vm "sudo bash guest.sh compare"
