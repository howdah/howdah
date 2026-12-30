# Shared by selinux.sh and apparmor.sh. Not run by itself.
# shellcheck shell=sh disable=SC2154
#
# First part: start a VM, on the host. Second part: the small site and its checks,
# in the VM. The scripts copy this file into the VM too.

# ------------------------------------------------------------------ on the host

# vm_start <image> <howdah.so> <name>: boot an overlay of the image and copy
# howdah.so, this file and $GUEST (the script's own part) into it.
vm_start() {
  for f in "$1" "$2"; do [ -f "$f" ] || { echo "no such file: $f" >&2; exit 2; }; done
  for t in qemu-system-x86_64 qemu-img cloud-localds ssh scp ssh-keygen; do
    command -v "$t" >/dev/null || { echo "$t is not installed" >&2; exit 2; }
  done
  PORT="${SSH_PORT:-22922}"; QPID=""
  RUN=$(mktemp -d "${WORK_DIR:-/var/tmp}/howdah-$3.XXXXXX")
  trap vm_cleanup EXIT
  trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM

  if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL=kvm; CPU=host
  else ACCEL=tcg,thread=multi; CPU=max; fi

  ssh-keygen -q -t ed25519 -N '' -C lab -f "$RUN/key"
  printf 'instance-id: howdah-lab\nlocal-hostname: lab\n' > "$RUN/meta-data"
  cat > "$RUN/user-data" <<YAML
#cloud-config
users:
  - name: lab
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: true
    ssh_authorized_keys: ["$(cat "$RUN/key.pub")"]
YAML
  cat > "$RUN/ssh_config" <<CONF
Host lab-vm
  HostName 127.0.0.1
  Port $PORT
  User lab
  IdentityFile "$RUN/key"
  UserKnownHostsFile "$RUN/known_hosts"
  StrictHostKeyChecking accept-new
  IdentitiesOnly yes
  BatchMode yes
  ConnectTimeout 20
  ServerAliveInterval 30
  ServerAliveCountMax 20
  LogLevel ERROR
CONF
  cloud-localds "$RUN/seed.img" "$RUN/user-data" "$RUN/meta-data"
  qemu-img create -q -f qcow2 -b "$(realpath "$1")" -F qcow2 "$RUN/disk.qcow2" 12G

  echo "== booting $(basename "$1") ($ACCEL)"
  ( cd "$RUN" && exec setsid qemu-system-x86_64 -accel "$ACCEL" -cpu "$CPU" -smp 4 -m 3072 \
      -display none -serial file:console.log \
      -drive file=disk.qcow2,if=virtio,cache=unsafe \
      -drive file=seed.img,if=virtio,format=raw \
      -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$PORT-:22" \
      </dev/null > qemu.log 2>&1 ) &
  QPID=$!

  n=0
  until vm true 2>/dev/null; do
    n=$((n + 1))
    kill -0 "$QPID" 2>/dev/null || { cat "$RUN/qemu.log" >&2; echo "FAIL QEMU stopped" >&2; exit 1; }
    [ "$n" -lt 120 ] || { tail -20 "$RUN/console.log" >&2; echo "FAIL no SSH" >&2; exit 1; }
    sleep 5
  done
  echo "== VM is up; howdah.so sha256 $(sha256sum < "$2" | cut -c1-64)"
  printf '%s\n' "$GUEST" > "$RUN/guest.sh"
  scp -q -F "$RUN/ssh_config" "$2" lab-vm:howdah.so
  scp -q -F "$RUN/ssh_config" "$RUN/guest.sh" "$COMMON" lab-vm:
}

vm() { ssh -F "$RUN/ssh_config" lab-vm "$@"; }

vm_cleanup() {
  if [ -n "${KEEP_VM:-}" ] && [ -n "$QPID" ]; then
    echo "VM left running. Log in: ssh -F '$RUN/ssh_config' lab-vm"
    echo "Stop and remove: kill $QPID; rm -rf '$RUN'"
    return
  fi
  if [ -n "$QPID" ]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  rm -rf "$RUN"
}

# ------------------------------------------------------------------- in the VM
# The script sets WWW (web root), INI (php-fpm's ini folder), SVC (its service)
# and WEBUSER (the user PHP runs as).

die() { echo "FAIL $1"; exit 1; }
# q <command>: run it quietly; show the output and stop if it fails.
q() { "$@" > /root/setup.log 2>&1 || { tail -20 /root/setup.log; die "$*"; }; }

site_setup() { # Howdah, the pages, the database and the mail settings
  so=$(php -n -r 'echo ini_get("extension_dir");')/howdah.so
  install -m 755 /home/lab/howdah.so "$so"
  mkdir -p /etc/howdah /var/log/howdah "$WWW/up"
  chown "$WEBUSER" /var/log/howdah "$WWW/up"
  cat > "$INI/50-howdah.ini" <<'I'
extension=howdah.so
howdah.mode=block
howdah.config=/etc/howdah/howdah.toml
howdah.log=/var/log/howdah/events.log
I
  echo 'no_new_privs = false' > /etc/howdah/howdah.toml
  install -m 4755 /usr/bin/id /usr/local/bin/suid-id

  cat > /etc/msmtprc <<'M'
account default
host 127.0.0.1
port 25
from lab@localhost
auto_from off
tls off
M
  chmod 644 /etc/msmtprc
  postconf -e 'inet_interfaces = loopback-only' 'inet_protocols = ipv4'

  systemctl start mariadb
  mysql -e "CREATE DATABASE lab; CREATE TABLE lab.t (a INT); INSERT INTO lab.t VALUES (1),(2),(3);
    CREATE USER lab@localhost IDENTIFIED BY 'lab'; CREATE USER lab@127.0.0.1 IDENTIFIED BY 'lab';
    GRANT ALL ON lab.* TO lab@localhost; GRANT ALL ON lab.* TO lab@127.0.0.1;"

  echo 'static page' > "$WWW/s.html"
  cat > "$WWW/t.php" <<'PHP'
<?php
function took($t) { $s = microtime(true) - $t; return $s < 3 ? ' at once' : ' after ' . round($s) . ' s'; }
$p = $_GET['p'] ?? '';
$run = [
    'plain'  => 'seq 3 | sort -r | tr 1-3 a-c',           // three programs
    'suid'   => '/usr/local/bin/suid-id',
    'id'     => 'id -Z',
    'domain' => '/usr/local/bin/domain-id -Z',
];
foreach (['plain', 'child', 'own', 'stack', 'cstack'] as $n) {
    $run["$n-cat"] = "/usr/local/bin/$n-cat /proc/self/attr/current";
}
switch ($_GET['c'] ?? '') {
case 'ping': echo 'PONG'; break;
case 'pid': echo getmypid(); break;
case 'exec': exec($run[$p] . ' 2>&1', $o, $rc); echo implode(' ', $o), " rc=$rc"; break;
case 'db':
    mysqli_report(MYSQLI_REPORT_OFF);
    $d = @new mysqli($p === 'tcp' ? '127.0.0.1' : 'localhost', 'lab', 'lab', 'lab');
    echo $d->connect_error ? 'error: ' . $d->connect_error : 'rows=' . $d->query('SELECT COUNT(*) FROM t')->fetch_row()[0]; break;
case 'upload': $f = __DIR__ . '/up/f.txt';
    echo move_uploaded_file($_FILES['f']['tmp_name'], $f) ? trim(file_get_contents($f)) : 'failed'; @unlink($f); break;
case 'session': session_start(); echo $_SESSION['n'] = ($_SESSION['n'] ?? 0) + 1; break;
case 'mail': $t = microtime(true); $r = mail('root@localhost', $p, 'test');
    echo $r ? 'true' : 'false', took($t), ' ', error_get_last()['message'] ?? ''; break;
case 'popen':     // a library that starts sendmail itself
    $t = microtime(true); $h = popen('timeout 25 /usr/sbin/sendmail root@localhost', 'w');
    fwrite($h, "Subject: $p\n\ntest\n"); $rc = pclose($h); echo "rc=$rc", took($t); break;
case 'msmtp':     // msmtp waits for its input, so that root can look at it
    $h = popen('/usr/bin/msmtp -t', 'w'); sleep(5);
    fwrite($h, "To: root@localhost\nSubject: $p\n\ntest\n"); echo 'rc=', pclose($h); break;
case 'row': ob_start(); phpinfo(INFO_MODULES);
    $h = strip_tags(str_replace('</td><td', '</td> => <td', ob_get_clean()));
    echo preg_match('/No new privileges \(no_new_privs\)\s*=>\s*(.*)/', $h, $m) ? trim($m[1]) : 'no row'; break;
}
PHP
}

U=http://127.0.0.1
get() { curl -s -m 90 "$@"; }
page() { get "$U/t.php?c=$1&p=${2:-}"; }
nnp() { awk '/^NoNewPrivs/ { print $2 }' "/proc/$1/status"; }
master() { systemctl show -p MainPID --value "$SVC"; }
key() { echo "no_new_privs = $1" > /etc/howdah/howdah.toml; }
fpm() { # fpm <sendmail_path>: set the mail program and restart
  echo "sendmail_path = $1" > "$INI/60-mail.ini"
  systemctl restart "$SVC" || die "$SVC does not start"
  for _ in $(seq 60); do [ "$(page ping)" = PONG ] && return; sleep 1; done
  die "$SVC does not answer"
}
arrived() { # arrived <subject>
  for _ in $(seq "${2:-40}"); do
    grep -qs "^Subject: $1\$" /var/mail/* && { echo delivered; return; }; sleep 1
  done
  echo "not delivered"
}

# Results: one file per key setting, with lines "check|value".
results() { R=/root/res.$1; : > "$R"; }
put() { printf '%s|%s\n' "$1" "$2" >> "$R"; }
show() { paste -d'|' /root/res.off /root/res.on | awk -F'|' '{ printf "%-34s | off: %s | on: %s\n", $1, $2, $4 }'; }

site_checks() { # site_checks <unique tag>: what a normal site does
  put "phpinfo row" "$(page row)"
  put "NoNewPrivs, FPM master" "$(nnp "$(master)")"
  put "NoNewPrivs, worker" "$(nnp "$(page pid)")"
  put "static page" "$(get $U/s.html)"
  put "PHP page" "$(page ping)"
  put "exec: ordinary programs" "$(page exec plain)"
  put "database, socket" "$(page db socket)"
  put "database, TCP" "$(page db tcp)"
  echo upload-ok > /root/f.txt
  put "upload" "$(get -F f=@/root/f.txt "$U/t.php?c=upload")"
  rm -f /root/jar; get -c /root/jar "$U/t.php?c=session" >/dev/null
  put "session, second request" "$(get -b /root/jar "$U/t.php?c=session")"
  put "setuid copy of id" "$(page exec suid | grep -o 'euid=0(root)\|rc=.*' | head -1)"
  put "mail(), Postfix" "$(page mail "pf-$1")"
  put "sendmail by popen" "$(page popen "po-$1")"
  # With the key on neither may arrive: wait once, for both.
  put "mail(), Postfix, arrival" "$(arrived "pf-$1" 15)"
  put "sendmail by popen, arrival" "$(arrived "po-$1" 5)"
}
msmtp_checks() { # after: fpm '/usr/bin/msmtp -t'
  put "mail(), msmtp" "$(page mail "ms-$1")"
  put "mail(), msmtp, arrival" "$(arrived "ms-$1")"
}

FAILS=0
check() { # check <label> <value> <pattern>
  # shellcheck disable=SC2254
  case "$2" in
    $3) echo "PASS $1: $2" ;;
    *) echo "FAIL $1: '$2', want '$3'"; FAILS=$((FAILS + 1)) ;;
  esac
}
v() { grep -F "$2|" "/root/res.$1" | head -1 | cut -d'|' -f2-; }
want() { # want <check> <pattern, key off> <pattern, key on>
  check "$1, key off" "$(v off "$1")" "$2"; check "$1, key on" "$(v on "$1")" "$3"
}
same() { want "$1" "$2" "$2"; }
site_wants() { # what must hold on every system
  want "phpinfo row" off on
  same "NoNewPrivs, FPM master" 0
  want "NoNewPrivs, worker" 0 1
  same "static page" "static page"
  same "PHP page" PONG
  same "exec: ordinary programs" "c b a rc=0"
  same "database, socket" "rows=3"
  same "database, TCP" "rows=3"
  same "upload" "upload-ok"
  same "session, second request" 2
  want "setuid copy of id" "euid=0(root)" "rc=0"
  want "mail(), Postfix" "true at once " "false at once *no_new_privs blocks*"
  want "mail(), Postfix, arrival" delivered "not delivered"
  want "sendmail by popen, arrival" delivered "not delivered"
  same "mail(), msmtp" "true at once "
  same "mail(), msmtp, arrival" delivered
}
verdict() { if [ "$FAILS" = 0 ]; then echo "PASS all"; else echo "FAIL $FAILS checks"; exit 1; fi; }
