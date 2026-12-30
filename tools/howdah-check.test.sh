#!/bin/sh
# Tests for tools/howdah-check (no real multi-PHP box needed).
# Run from anywhere:  sh tools/howdah-check.test.sh
# POSIX sh; exits non-zero if any check fails.
D=$(cd "$(dirname "$0")" && pwd)
HC=$D/howdah-check
T=$(mktemp -d) || exit 2   # under TMPDIR when set
# only this run's own mktemp dir; quarantined fixtures are mode 000 in a 0700 dir
trap 'chmod -R u+rwx "$T" 2>/dev/null; rm -rf "$T"' EXIT
fail=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fail=1; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got $2, want $3)"; fi; }
check() { # name, exit-status (0 = pass)
  if [ "$2" -eq 0 ]; then ok "$1"; else bad "$1"; fi
}

sh -n "$HC"; check "syntax (sh -n)" $?

sh "$HC" -h >/dev/null 2>&1; check "-h exits 0" $?
sh "$HC" >/dev/null 2>&1; rc=$?; eq "no args exits 2" "$rc" 2
sh "$HC" bogus >/dev/null 2>&1; rc=$?; eq "unknown command exits 2" "$rc" 2
sh "$HC" web >/dev/null 2>&1; rc=$?; eq "web without url exits 2" "$rc" 2

mkdir -p "$T/empty"
arch_of() { HOWDAH_CHECK_ROOT=$T/empty HOWDAH_CHECK_UNAME_M=$1 sh "$HC" detect 2>/dev/null | sed -n 's/^host arch: //p'; }
eq "arm64 -> aarch64" "$(arch_of arm64)" aarch64
eq "aarch64 passthrough" "$(arch_of aarch64)" aarch64
eq "x86_64 passthrough" "$(arch_of x86_64)" x86_64
eq "other arch verbatim" "$(arch_of riscv64)" riscv64

sh "$HC" detect 2>/dev/null | grep -q '^host arch: [^ ]'; check "detect prints host arch line" $?

# fake PHP install: asset line is built from real api + minor + arch
mkdir -p "$T/fake/usr/bin"
cat > "$T/fake/usr/bin/php" <<'P'
#!/bin/sh
case "$1" in
  -v) echo "PHP 7.4.33 (cli)" ;;
  -i) printf 'PHP Version => 7.4.33\nPHP API => 20190902\nThread Safety => disabled\n' ;;
  -m) printf '[PHP Modules]\nCore\n' ;;
esac
P
chmod +x "$T/fake/usr/bin/php"
out=$(HOWDAH_CHECK_ROOT=$T/fake HOWDAH_CHECK_UNAME_M=arm64 PATH="$T/fake/usr/bin:$PATH" sh "$HC" detect 2>/dev/null)
printf '%s\n' "$out" | grep -q 'matching release asset: howdah-<VERSION>-php7.4-20190902-linux-aarch64.tar.gz$'
check "matching asset line for fake PHP 7.4" $?

# config-only install: never guess
mkdir -p "$T/cfg/etc/php/8.1/cli"
out=$(HOWDAH_CHECK_ROOT=$T/cfg PATH=/nonexistent:/usr/bin:/bin sh "$HC" detect 2>/dev/null)
printf '%s\n' "$out" | grep -q 'matching release asset: cannot determine (api/version unknown)'
check "config-only install says cannot determine" $?

# Layer 2 (input inspection) is log-only by default: detect says so
out=$(HOWDAH_CHECK_ROOT=$T/empty sh "$HC" detect 2>/dev/null)
l2=$(printf '%s\n' "$out" | grep '^note: layer 2')
printf '%s\n' "$l2" | grep -q 'sql_injection, path_traversal, command_injection'
check "detect names the Layer-2 rules" $?
printf '%s\n' "$l2" | grep -q 'log-only by default'
check "detect marks Layer-2 rules log-only" $?
printf '%s\n' "$l2" | grep -q 'does not arm it'
check "Layer-2 line states global mode does not arm it" $?
printf '%s\n' "$l2" | grep -q 'blocks nothing unless'
check "Layer-2 line states it blocks nothing unless opted in" $?
printf '%s\n' "$l2" | grep -qi 'default: block\|blocks by default'
[ $? -ne 0 ]; check "Layer-2 line never claims blocking by default" $?
printf '%s\n' "$l2" | grep -q 'cgi_arg_injection.*enforced by default'
check "Layer-2 line names the one enforced-by-default rule, cgi_arg_injection" $?
l3=$(printf '%s\n' "$out" | grep '^note: layer 3')
printf '%s\n' "$l3" | grep -q 'are log-only by default'
check "Layer-3 line says the sinks are log-only by default" $?
printf '%s\n' "$l3" | grep -q 'xxe.*enforced by default'
check "Layer-3 line names the one enforced-by-default rule, xxe" $?
printf '%s\n' "$l3" | grep -q 'never blocks a bare DOCTYPE'
check "Layer-3 line says a bare DOCTYPE is never blocked" $?
printf '%s\n' "$l3" | grep -q 'ssrf.*all off by default.*rebind.*scheme.*redirect'
check "Layer-3 line names the opt-in SSRF hardening knobs (rebind, scheme, redirect) as off by default" $?
l4=$(printf '%s\n' "$out" | grep '^note: layer 4')
printf '%s\n' "$l4" | grep -q 'log-only by default'
check "Layer-4 line says the behaviour facets are log-only by default" $?
printf '%s\n' "$l4" | grep -q 'does not arm it'
check "Layer-4 line states global mode does not arm it" $?
printf '%s\n' "$l4" | grep -q 'file_delete.*enforced by default\|enforced by default.*file_delete'
check "Layer-4 line names the enforced-by-default delete guard, file_delete" $?
printf '%s\n' "$l4" | grep -q 'php_write.*move_uploaded_file'
check "Layer-4 line names the enforced-by-default upload tier of php_write" $?
printf '%s\n' "$l4" | grep -q 'secret_read.*opt-in'
check "Layer-4 line says secret_read is opt-in" $?

# --- ini: risky php.ini settings report ---------------------------------------
# fake php whose `-i` prints $T/ini/<name>.txt; its php.ini is $T/ini/php.ini
mkdir -p "$T/ini/bin" "$T/ini/sess_ok" "$T/ini/sess_open"
chmod 700 "$T/ini/sess_ok"; chmod 755 "$T/ini/sess_open"
cat > "$T/ini/bin/php" <<'P'
#!/bin/sh
[ "$1" = "-i" ] && cat "$FAKE_INFO"
P
chmod +x "$T/ini/bin/php"
mkinfo() { # file, then extra "name => local => master" lines on stdin
  { printf 'PHP Version => 7.4.33\nLoaded Configuration File => %s\nScan this dir for additional .ini files => (none)\n' "$T/ini/php.ini"; cat; } > "$1"
}
ini_run() { FAKE_INFO=$1 sh "$HC" ini "$T/ini/bin/php" 2>&1; }

# hardened: nothing flagged
printf 'register_argc_argv = Off\ndisplay_errors = Off\n' > "$T/ini/php.ini"
mkinfo "$T/ini/clean.txt" <<EOF
allow_url_include => Off => Off
allow_url_fopen => On => On
session.upload_progress.enabled => Off => Off
session.save_handler => files => files
session.save_path => $T/ini/sess_ok => $T/ini/sess_ok
expose_php => Off => Off
enable_dl => Off => Off
cgi.fix_pathinfo => 0 => 0
disable_functions => exec,system,passthru,shell_exec,popen,proc_open => exec,system,passthru,shell_exec,popen,proc_open
open_basedir => no value => no value
EOF
out=$(ini_run "$T/ini/clean.txt"); rc=$?
eq "ini exits 0" "$rc" 0
printf '%s\n' "$out" | grep -q '^none flagged$'; check "ini: hardened config flags nothing" $?
printf '%s\n' "$out" | grep -q '^0 risky setting(s) flagged$'; check "ini: hardened config count is 0" $?
printf '%s\n' "$out" | grep -q '^info  allow_url_fopen = On'; check "ini: allow_url_fopen is informational only" $?
printf '%s\n' "$out" | grep -q '^FLAG  allow_url_fopen'
[ $? -ne 0 ]; check "ini: allow_url_fopen is never flagged" $?
printf '%s\n' "$out" | grep -q '^info  open_basedir is unset'; check "ini: open_basedir unset is informational" $?

# risky: everything flagged, with reason and fix
printf 'register_argc_argv = On\ndisplay_errors = 1 ; dev\n' > "$T/ini/php.ini"
mkinfo "$T/ini/risky.txt" <<EOF
allow_url_include => On => On
session.upload_progress.enabled => On => On
session.save_handler => files => files
session.save_path => $T/ini/sess_open => $T/ini/sess_open
expose_php => On => On
enable_dl => On => On
cgi.fix_pathinfo => 1 => 1
disable_functions => exec, system => exec, system
EOF
out=$(ini_run "$T/ini/risky.txt")
for s in register_argc_argv allow_url_include session.upload_progress.enabled session.save_path display_errors expose_php enable_dl cgi.fix_pathinfo disable_functions; do
  printf '%s\n' "$out" | grep -q "^FLAG  $s = "; check "ini: flags $s" $?
done
printf '%s\n' "$out" | grep -q 'CVE-2024-56145 and Laravel CVE-2024-52301'; check "ini: register_argc_argv names both CVEs" $?
printf '%s\n' "$out" | grep -q 'set: add passthru, shell_exec, popen, proc_open to disable_functions'; check "ini: disable_functions lists what is still enabled" $?
printf '%s\n' "$out" | grep -q '^9 risky setting(s) flagged$'; check "ini: risky count is 9" $?
printf '%s\n' "$out" | grep -c '^      why: ' | grep -q '^9$'; check "ini: every flagged line has a why" $?
printf '%s\n' "$out" | grep -c '^      set: ' | grep -q '^9$'; check "ini: every flagged line has a fix" $?

# CVE-2026-129496 (timezone cache) and CVE-2026-129474 (fatal backtraces): series-aware
DFALL='disable_functions => exec,system,passthru,shell_exec,popen,proc_open => x'
vinfo() { # version, file; extra lines on stdin
  mkinfo "$2"; sed -i "s/^PHP Version => .*/PHP Version => $1/" "$2"; cat >> "$2"; echo "$DFALL" >> "$2"
}
vinfo 8.3.30 "$T/ini/tz.txt" <<EOF
log_errors => On => On
error_log => /var/log/php.log => /var/log/php.log
EOF
out=$(ini_run "$T/ini/tz.txt")
printf '%s\n' "$out" | grep -q '^FLAG  date.timezone = (empty)'; check "ini: empty date.timezone + file error_log flagged (CVE-2026-129496)" $?
printf '%s\n' "$out" | grep -q 'CVE-2026-129496'; check "ini: timezone flag names the CVE" $?
vinfo 8.6.0 "$T/ini/tz86.txt" <<EOF
log_errors => On => On
error_log => /var/log/php.log => /var/log/php.log
EOF
ini_run "$T/ini/tz86.txt" | grep -q 'date.timezone'; [ $? -ne 0 ]; check "ini: 8.6 is not flagged for the timezone cache" $?
vinfo 8.3.30 "$T/ini/tzsys.txt" <<EOF
log_errors => On => On
error_log => syslog => syslog
EOF
ini_run "$T/ini/tzsys.txt" | grep -q 'date.timezone'; [ $? -ne 0 ]; check "ini: syslog error_log is not flagged" $?
vinfo 8.5.5 "$T/ini/fb.txt" <<EOF
fatal_error_backtraces => On => On
zend.exception_ignore_args => Off => Off
EOF
ini_run "$T/ini/fb.txt" | grep -q '^FLAG  fatal_error_backtraces = On'; check "ini: fatal_error_backtraces on 8.5 flagged (CVE-2026-129474)" $?
vinfo 8.4.20 "$T/ini/fb84.txt" <<EOF
fatal_error_backtraces => On => On
zend.exception_ignore_args => Off => Off
EOF
ini_run "$T/ini/fb84.txt" | grep -q 'fatal_error_backtraces'; [ $? -ne 0 ]; check "ini: fatal_error_backtraces off-series (8.4) not flagged" $?

# docroot heuristic for session.save_path, and read-only: the ini file is untouched
sum1=$(cksum < "$T/ini/php.ini")
mkinfo "$T/ini/docroot.txt" <<EOF
session.save_handler => files => files
session.save_path => /home/u/public_html/sess => /home/u/public_html/sess
EOF
ini_run "$T/ini/docroot.txt" | grep -q 'under a web docroot'; check "ini: session.save_path under a docroot is flagged" $?
eq "ini: php.ini untouched" "$(cksum < "$T/ini/php.ini")" "$sum1"

sh "$HC" ini "$T/nonexistent-php" >/dev/null 2>&1; rc=$?; eq "ini with a missing php exits 2" "$rc" 2

# --- detect: layout + the package (or tarball) Howdah provides, per install ---
# Fake vendor trees under $T: each fake php answers -v/-i/-m like the vendor's
# build would (paths in its -i output are the vendor's real ones).
# fake_php <root> <bin-path> <version> <api> <thread-safety> <extension_dir> <scan_dir>
fake_php() {
  _f="$1$2"; mkdir -p "$(dirname "$_f")"
  cat > "$_f" <<P
#!/bin/sh
case "\$1" in
  -v) echo "PHP $3 (cli)" ;;
  -i) printf '%s\n' 'PHP Version => $3' 'PHP API => $4' 'Thread Safety => $5' \
        'extension_dir => $6 => $6' 'Scan this dir for additional .ini files => $7' ;;
  -m) printf '[PHP Modules]\nCore\n' ;;
esac
P
  chmod +x "$_f"
}
# the detect lines of one install (from its "php:" line to the next install)
block() { printf '%s\n' "$1" | awk -v p="php: $2" '$0==p{on=1;print;next} /^(php: |found |no PHP|note: )/{on=0} on'; }
detect_in() { HOWDAH_CHECK_ROOT=$1 HOWDAH_CHECK_UNAME_M=${2:-x86_64} PATH=/nonexistent:/usr/bin:/bin sh "$HC" detect 2>/dev/null </dev/null; }
has() { printf '%s\n' "$1" | grep -qF -- "$2"; }  # fixed-string match

L=$T/layouts
deb() { mkdir -p "$1/etc"; echo 12.0 > "$1/etc/debian_version"; }
fake_php "$L/cpanel-rpm" /opt/cpanel/ea-php74/root/usr/bin/php 7.4.33 20190902 disabled \
  /opt/cpanel/ea-php74/root/usr/lib64/php/modules /opt/cpanel/ea-php74/root/etc/php.d
fake_php "$L/cpanel-deb" /opt/cpanel/ea-php74/root/usr/bin/php 7.4.33 20190902 disabled \
  /opt/cpanel/ea-php74/root/usr/lib64/php/modules /opt/cpanel/ea-php74/root/etc/php.d
deb "$L/cpanel-deb"
fake_php "$L/plesk-rpm" /opt/plesk/php/7.4/bin/php 7.4.33 20190902 disabled \
  /opt/plesk/php/7.4/lib64/php/modules /opt/plesk/php/7.4/etc/php.d
fake_php "$L/plesk-deb" /opt/plesk/php/7.4/bin/php 7.4.33 20190902 disabled \
  /opt/plesk/php/7.4/lib/php/modules /opt/plesk/php/7.4/etc/php.d
deb "$L/plesk-deb"
fake_php "$L/cloudlinux-rpm" /opt/alt/php74/usr/bin/php 7.4.33 20190902 disabled \
  /opt/alt/php74/usr/lib64/php/modules /opt/alt/php74/link/conf
fake_php "$L/stock-rhel-rpm" /usr/bin/php 7.4.33 20190902 disabled /usr/lib64/php/modules /etc/php.d
fake_php "$L/al2023" /usr/bin/php 8.2.35 20220829 disabled /usr/lib64/php8.2/modules /etc/php.d
fake_php "$L/directadmin" /usr/local/php74/bin/php 7.4.33 20190902 disabled \
  /usr/local/php74/lib/php/extensions/no-debug-non-zts-20190902 /usr/local/php74/lib/php.conf.d
fake_php "$L/stock-debian" /usr/bin/php7.4 7.4.33 20190902 disabled /usr/lib/php/20190902 /etc/php/7.4/cli/conf.d
deb "$L/stock-debian"
fake_php "$L/sury" /usr/bin/php7.4 7.4.33-1+ubuntu22.04.1+deb.sury.org+1 20190902 disabled \
  /usr/lib/php/20190902 /etc/php/7.4/cli/conf.d
deb "$L/sury"
fake_php "$L/remi" /opt/remi/php74/root/usr/bin/php 7.4.33 20190902 disabled \
  /opt/remi/php74/root/usr/lib64/php/modules /etc/opt/remi/php74/php.d
fake_php "$L/unknown" /opt/php81/bin/php 8.1.34 20210902 disabled \
  /opt/php81/lib/php/extensions/no-debug-non-zts-20210902 /opt/php81/etc/conf.d
fake_php "$L/zts" /opt/cpanel/ea-php74/root/usr/bin/php 7.4.33 20190902 enabled \
  /opt/cpanel/ea-php74/root/usr/lib64/php/modules /opt/cpanel/ea-php74/root/etc/php.d
PKG=https://pkg.howdah.org

b=$(block "$(detect_in "$L/cpanel-rpm")" "$L/cpanel-rpm/opt/cpanel/ea-php74/root/usr/bin/php")
for want in 'version: 7.4.33' 'api: 20190902' 'thread_safety: NTS' \
    'extension_dir: /opt/cpanel/ea-php74/root/usr/lib64/php/modules' \
    'ini_scan_dir: /opt/cpanel/ea-php74/root/etc/php.d' 'layout: cpanel' \
    "howdah package: ea-php74-php-howdah (yum/dnf repo $PKG/cpanel/yum)"; do
  has "$b" "  $want"; check "cpanel (EL) install reports '$want'" $?
done
b=$(block "$(detect_in "$L/cpanel-deb")" "$L/cpanel-deb/opt/cpanel/ea-php74/root/usr/bin/php")
has "$b" "  howdah package: ea-php74-php-howdah (apt repo $PKG/cpanel/apt, suite stable, component main)"
check "cpanel on Ubuntu points at the cpanel apt repo" $?
b=$(block "$(detect_in "$L/plesk-rpm")" "$L/plesk-rpm/opt/plesk/php/7.4/bin/php")
has "$b" '  layout: plesk' && has "$b" "  howdah package: plesk-php74-howdah (yum/dnf repo $PKG/plesk/yum)"
check "plesk (EL) layout + package" $?
b=$(block "$(detect_in "$L/plesk-deb")" "$L/plesk-deb/opt/plesk/php/7.4/bin/php")
has "$b" '  layout: plesk' && has "$b" "  howdah package: plesk-php74-howdah (apt repo $PKG/plesk/apt, suite stable, component main)"
check "plesk (Debian/Ubuntu) layout + package" $?
b=$(block "$(detect_in "$L/cloudlinux-rpm")" "$L/cloudlinux-rpm/opt/alt/php74/usr/bin/php")
has "$b" '  layout: cloudlinux' && has "$b" "  howdah package: alt-php74-howdah (yum/dnf repo $PKG/cloudlinux/yum)"
check "cloudlinux layout + package" $?
b=$(block "$(detect_in "$L/stock-rhel-rpm")" "$L/stock-rhel-rpm/usr/bin/php")
has "$b" '  layout: stock-rhel' && has "$b" "  howdah package: php-howdah (yum/dnf repo $PKG/el/php7.4/yum)"
check "stock RHEL/Alma/Rocky layout + per-minor el repo" $?
b=$(block "$(detect_in "$L/al2023")" "$L/al2023/usr/bin/php")
has "$b" '  layout: stock-rhel' && has "$b" "  howdah package: php-howdah (yum/dnf repo $PKG/el/php8.2/yum)"
check "Amazon Linux 2023 (/usr/lib64/php8.2/modules) is stock-rhel" $?
b=$(block "$(detect_in "$L/directadmin")" "$L/directadmin/usr/local/php74/bin/php")
has "$b" '  layout: directadmin' && \
  has "$b" '  howdah package: not yet packaged: use the tarball for API 20190902 (howdah-<VERSION>-php7.4-20190902-linux-x86_64.tar.gz)'
check "directadmin: tarball, not a package" $?
b=$(block "$(detect_in "$L/stock-debian")" "$L/stock-debian/usr/bin/php7.4")
has "$b" '  layout: stock-debian' && has "$b" "  howdah package: php7.4-howdah (apt repo $PKG/apt, suite stable, component main)"
check "stock Debian/Ubuntu PHP uses the main apt package" $?
b=$(block "$(detect_in "$L/sury")" "$L/sury/usr/bin/php7.4")
has "$b" '  layout: sury' && has "$b" "  howdah package: php7.4-howdah (apt repo $PKG/apt, suite stable, component main)"
check "Sury PHP layout + package" $?
b=$(block "$(detect_in "$L/remi")" "$L/remi/opt/remi/php74/root/usr/bin/php")
has "$b" '  layout: remi' && has "$b" "  howdah package: php74-howdah (yum/dnf repo $PKG/yum)"
check "Remi SCL layout + package" $?
b=$(block "$(detect_in "$L/unknown")" "$L/unknown/opt/php81/bin/php")
has "$b" '  layout: unknown' && \
  has "$b" '  howdah package: not yet packaged: use the tarball for API 20210902 (howdah-<VERSION>-php8.1-20210902-linux-x86_64.tar.gz)'
check "unknown layout falls back to the tarball" $?
b=$(block "$(detect_in "$L/zts")" "$L/zts/opt/cpanel/ea-php74/root/usr/bin/php")
has "$b" '  howdah package: none: Howdah is built for NTS PHP only and this PHP is ZTS'
check "ZTS PHP is never offered a package" $?
b=$(block "$(detect_in "$L/cpanel-rpm" aarch64)" "$L/cpanel-rpm/opt/cpanel/ea-php74/root/usr/bin/php")
has "$b" '  howdah package: not yet packaged for aarch64: use the tarball for API 20190902 (howdah-<VERSION>-php7.4-20190902-linux-aarch64.tar.gz)'
check "a layout with no aarch64 package says so on aarch64" $?

# --- detect: Docker images, Alpine (musl), LiteSpeed lsphp ---------------------
# the official php images keep PHP in /usr/local with PHP_INI_DIR=/usr/local/etc/php
fake_php "$L/docker" /usr/local/bin/php 8.3.36 20230831 disabled \
  /usr/local/lib/php/extensions/no-debug-non-zts-20230831 /usr/local/etc/php/conf.d
deb "$L/docker"
out=$(detect_in "$L/docker")
has "$out" 'host libc: glibc'; check "glibc host says so" $?
b=$(block "$out" "$L/docker/usr/local/bin/php")
has "$b" '  matching release asset: howdah-<VERSION>-php8.3-20230831-linux-x86_64.tar.gz' && has "$b" '  layout: docker' && \
  has "$b" '  howdah package: image ghcr.io/howdah/howdah:<VERSION>-php8.3, or in your Dockerfile: COPY --from=ghcr.io/howdah/howdah:<VERSION>-php8.3 /howdah/ /'
check "official Docker php image: docker layout, the image and the COPY --from line" $?
fake_php "$L/alpine" /usr/local/bin/php 8.3.36 20230831 disabled \
  /usr/local/lib/php/extensions/no-debug-non-zts-20230831 /usr/local/etc/php/conf.d
mkdir -p "$L/alpine/lib"; : > "$L/alpine/lib/ld-musl-x86_64.so.1"
out=$(detect_in "$L/alpine")
has "$out" 'host libc: musl'; check "musl host says so" $?
b=$(block "$out" "$L/alpine/usr/local/bin/php")
has "$b" '  matching release asset: howdah-<VERSION>-php8.3-20230831-linux-x86_64-musl.tar.gz'
check "musl host: the -musl tarball" $?
has "$b" '  howdah package: image ghcr.io/howdah/howdah:<VERSION>-php8.3-alpine, or in your Dockerfile: COPY --from=ghcr.io/howdah/howdah:<VERSION>-php8.3-alpine /howdah/ /'
check "official Alpine php image: the -alpine image" $?
mkdir -p "$L/alpine-arm/lib"; cp -R "$L/alpine/usr" "$L/alpine-arm/"; : > "$L/alpine-arm/lib/ld-musl-aarch64.so.1"
b=$(block "$(detect_in "$L/alpine-arm" aarch64)" "$L/alpine-arm/usr/local/bin/php")
has "$b" '  matching release asset: none: musl builds are x86_64 only' && \
  has "$b" '  howdah package: none: musl builds are x86_64 only'
check "aarch64 musl: no asset, no image (never a glibc tarball)" $?
# musl's loader prints its version when run with no arguments (exit 1)
fake_musl() { # <root> <version>
  mkdir -p "$1/lib"
  printf '#!/bin/sh\nprintf "musl libc (x86_64)\\nVersion %s\\nDynamic Program Loader\\n" >&2\nexit 1\n' "$2" > "$1/lib/ld-musl-x86_64.so.1"
  chmod +x "$1/lib/ld-musl-x86_64.so.1"
}
# php:7.1-fpm-alpine: Alpine 3.10, musl 1.1.22 (older than the musl build's 1.1.24 floor)
fake_php "$L/alpine71" /usr/local/bin/php 7.1.33 20160303 disabled \
  /usr/local/lib/php/extensions/no-debug-non-zts-20160303 /usr/local/etc/php/conf.d
fake_musl "$L/alpine71" 1.1.22
out=$(detect_in "$L/alpine71")
has "$out" 'host libc: musl 1.1.22'; check "musl host prints the musl version" $?
b=$(block "$out" "$L/alpine71/usr/local/bin/php")
has "$b" "  matching release asset: none: Howdah's musl build needs musl 1.1.24 or newer (Alpine 3.11+); this is musl 1.1.22"
check "musl older than 1.1.24: no tarball offered (it would not load)" $?
has "$b" '  howdah package: no -alpine image for PHP 7.1 (its Alpine base has musl older than 1.1.24): use the Debian image ghcr.io/howdah/howdah:<VERSION>-php7.1'
check "php:7.1-fpm-alpine: pointed at the Debian image" $?
# the same minor with an unreadable musl version: still no -alpine image for 7.1
fake_php "$L/alpine70" /usr/local/bin/php 7.0.33 20151012 disabled \
  /usr/local/lib/php/extensions/no-debug-non-zts-20151012 /usr/local/etc/php/conf.d
mkdir -p "$L/alpine70/lib"; : > "$L/alpine70/lib/ld-musl-x86_64.so.1"
b=$(block "$(detect_in "$L/alpine70")" "$L/alpine70/usr/local/bin/php")
has "$b" '  howdah package: no -alpine image for PHP 7.0 (its Alpine base has musl older than 1.1.24): use the Debian image ghcr.io/howdah/howdah:<VERSION>-php7.0'
check "no -alpine image for 7.0 even when the musl version is unknown" $?
# a current Alpine: version shown, -alpine image offered
fake_php "$L/alpine83" /usr/local/bin/php 8.3.36 20230831 disabled \
  /usr/local/lib/php/extensions/no-debug-non-zts-20230831 /usr/local/etc/php/conf.d
fake_musl "$L/alpine83" 1.2.5
out=$(detect_in "$L/alpine83")
has "$out" 'host libc: musl 1.2.5' && \
  has "$(block "$out" "$L/alpine83/usr/local/bin/php")" '  matching release asset: howdah-<VERSION>-php8.3-20230831-linux-x86_64-musl.tar.gz'
check "musl 1.2.5: version shown, the -musl tarball offered" $?
# Alpine apk PHP on musl 1.1.22 (Alpine 3.10): no tarball, no package
fake_php "$L/apk-old" /usr/bin/php7 7.3.33 20180731 disabled /usr/lib/php7/modules /etc/php7/conf.d
fake_musl "$L/apk-old" 1.1.22
b=$(block "$(detect_in "$L/apk-old")" "$L/apk-old/usr/bin/php7")
has "$b" "  howdah package: none: Howdah's musl build needs musl 1.1.24 or newer (Alpine 3.11+); this is musl 1.1.22"
check "apk PHP on musl 1.1.22: nothing offered" $?
fake_php "$L/docker54" /usr/local/bin/php 5.4.45 20100525 disabled \
  /usr/local/lib/php/extensions/no-debug-non-zts-20100525 /usr/local/etc/php/conf.d
b=$(block "$(detect_in "$L/docker54")" "$L/docker54/usr/local/bin/php")
has "$b" '  layout: docker' && \
  has "$b" '  howdah package: no image for PHP 5.4: use the tarball for API 20100525 (howdah-<VERSION>-php5.4-20100525-linux-x86_64.tar.gz)'
check "docker layout for a minor with no image falls back to the tarball" $?
# Alpine's own PHP (apk add php83): /usr/lib/php83/modules + /etc/php83/conf.d
fake_php "$L/alpine-apk" /usr/bin/php83 8.3.36 20230831 disabled /usr/lib/php83/modules /etc/php83/conf.d
mkdir -p "$L/alpine-apk/lib"; : > "$L/alpine-apk/lib/ld-musl-x86_64.so.1"
b=$(block "$(detect_in "$L/alpine-apk")" "$L/alpine-apk/usr/bin/php83")
has "$b" '  layout: alpine' && \
  has "$b" '  howdah package: not yet packaged for musl: use the tarball for API 20230831 (howdah-<VERSION>-php8.3-20230831-linux-x86_64-musl.tar.gz)'
check "Alpine apk PHP: alpine layout, the musl tarball" $?
fake_php "$L/litespeed" /usr/local/lsws/lsphp83/bin/php 8.3.36 20230831 disabled \
  /usr/local/lsws/lsphp83/lib/php/20230831 /usr/local/lsws/lsphp83/etc/php/8.3/mods-available/
deb "$L/litespeed"
b=$(block "$(detect_in "$L/litespeed")" "$L/litespeed/usr/local/lsws/lsphp83/bin/php")
has "$b" '  layout: litespeed' && \
  has "$b" '  howdah package: not yet packaged: use the tarball for API 20230831 (howdah-<VERSION>-php8.3-20230831-linux-x86_64.tar.gz)'
check "LiteSpeed lsphp: litespeed layout, tarball" $?

# The packaging table and detect agree: every row of packaging/layouts.tsv, for
# PHP 7.4, is the package + repo detect names for that layout and format.
TSV=$D/../packaging/layouts.tsv
TAB=$(printf '\t')
rows=0
while IFS=$TAB read -r lay fmt arches pkg rel moddir ext inis reqs repo label; do
  case "$lay" in ''|'#'*) continue ;; esac
  rows=$((rows + 1))
  name=$(printf '%s' "$pkg" | sed -e 's/@XY@/74/g' -e 's/@MINOR@/7.4/g')
  rp=$(printf '%s' "$repo" | sed -e 's/@MINOR@/7.4/g')
  if [ "$fmt" = deb ]; then want="$name (apt repo $PKG/$rp/apt, suite stable, component main)"
  else want="$name (yum/dnf repo $PKG/$rp/yum)"; fi
  r=$L/$lay-$fmt
  bin=$(cd "$r" && find . -type f -name php | head -1 | sed 's/^\.//')
  out=$(detect_in "$r")
  has "$(block "$out" "$r$bin")" "  howdah package: $want"
  check "layouts.tsv row $lay/$fmt matches detect ($want)" $?
  # a row's mod dir is the vendor extension_dir detect classifies (minor 7.4)
  md=$(printf '%s' "$moddir" | sed -e 's/@XY@/74/g' -e 's/@MINOR@/7.4/g')
  has "$(block "$out" "$r$bin")" "  extension_dir: $md"
  check "layouts.tsv row $lay/$fmt moddir is the fake vendor extension_dir" $?
  case ",$arches," in
    *,aarch64,*) ;;
    *) has "$(block "$(detect_in "$r" aarch64)" "$r$bin")" '  howdah package: not yet packaged for aarch64'
       check "layouts.tsv row $lay/$fmt (x86_64 only) is not offered on aarch64" $? ;;
  esac
done < "$TSV"
[ "$rows" -ge 6 ]; check "layouts.tsv has the panel and stock-EL rows ($rows)" $?

# --- scan / quarantine ---------------------------------------------------------
# Fixture trees are built here from HARMLESS shapes only: a PHP file is
# `<?php echo "MARKER";`, a prepend directive points at a path that does not
# exist, long lines are filler text. No real malicious code, no samples.
# HOWDAH_CHECK_SH=bash runs these (and scan's own find -exec batches) under bash.
RUN=${HOWDAH_CHECK_SH:-sh}
hc() { $RUN "$HC" "$@"; }
skip() { printf 'skip %s\n' "$1"; }
NL='
'
S=$T/scan
mk() { mkdir -p "$(dirname "$1")" && cat > "$1"; }   # file content on stdin
php() { for _p in "$@"; do echo '<?php echo "MARKER";' | mk "$_p"; done; }
snap() { ( cd "$1" && find . -exec stat -c '%a %Y %s' {} + 2>/dev/null; find . | sort; find . -type f -exec cksum {} + 2>/dev/null ) | cksum; }
# a finding line of `scan --json`: out, path (JSON-escaped), check, reason
jf() { printf '%s\n' "$1" | grep -qF -- "{\"path\":\"$2\",\"check\":\"$3\",\"reason\":\"$4\","; }
nf() { printf '%s\n' "$1" | grep -c "\"check\":\"$2\""; }

hc scan >/dev/null 2>&1; eq "scan without a docroot exits 2" "$?" 2
hc scan "$T/nonexistent" >/dev/null 2>&1; eq "scan of a missing docroot exits 2" "$?" 2
hc scan --help >/dev/null 2>&1; eq "scan --help exits 0" "$?" 0
hc scan --help 2>&1 | grep -q 'A clean scan is not proof of a clean site'; check "scan --help states the limits" $?
hc scan --help 2>&1 | grep -q 'database'; check "scan --help says the database is not covered" $?
hc quarantine --help 2>&1 | grep -q 'Never deletes'; check "quarantine --help says it never deletes" $?
hc -h 2>&1 | grep -q 'scan DIR'; check "top-level help lists scan" $?

# a WordPress-shaped tree with one fixture per check
B=$S/bad
echo "<?php \$wp_version = '6.8';" | mk "$B/wp-includes/version.php"
php "$B/index.php" "$B/wp-content/uploads/2026/11/x.php" "$B/wp-content/uploads/2026/11/index.php" \
    "$B/wp-content/uploads/2026/11/photo.PHTML" "$B/wp-content/uploads/a.phar" "$B/wp-content/uploads/lib.inc" \
    "$B/wp-content/uploads/odd name${NL}x.php" "$B/wp-content/upgrade/y.php5" \
    "$B/wp-content/plugins/demo/a.php" "$B/wp-content/plugins/demo/b.php" "$B/wp-content/plugins/demo/new.php" \
    "$B/wp-content/plugins/fresh/only.php" "$B/wp-content/plugins/demo/ww.php"
echo 'not php' | mk "$B/wp-content/uploads/x.php.bak"
echo 'auto_prepend_file = "/nonexistent/howdah-marker.php"' | mk "$B/wp-content/uploads/.user.ini"
printf 'Order deny,allow\nDeny from all\n' | mk "$B/wp-content/uploads/2026/.htaccess"
mk "$B/.htaccess" <<'EOF'
# BEGIN WordPress
RewriteEngine On
RewriteRule . /index.php [L]
# AddHandler application/x-httpd-php .gif
AddType application/x-httpd-php .jpg
<FilesMatch "\.png$">
  SetHandler application/x-httpd-php
</FilesMatch>
php_value auto_append_file /nonexistent/howdah-marker.php
EOF
mk "$B/web.config" <<'EOF'
<configuration><system.webServer><handlers>
  <add name="x" path="*.jpg" verb="*" modules="FastCgiModule" scriptProcessor="C:\php\php-cgi.exe" />
</handlers></system.webServer></configuration>
EOF
awk 'BEGIN { printf "<?php $x = \""; for (i = 0; i < 500; i++) printf "filler text %d ", i; print "\";" }' | mk "$B/wp-content/plugins/demo/long.php"
awk 'BEGIN { print "<?php $d = \""; for (i = 0; i < 40; i++) { s = ""; for (j = 0; j < 19; j++) s = s "QUJD"; print s } print "\";" }' | mk "$B/wp-content/plugins/demo/blob.php"
printf 'GIF89a\000\000<?php echo "MARKER";' | mk "$B/wp-content/uploads/pic.gif"
printf 'GIF89a\000\000<?php echo "MARKER";' | mk "$B/wp-content/uploads/pic${NL}2.JPG"
printf 'GIF89a\000\001filler' | mk "$B/wp-content/uploads/clean.gif"
echo 'notes <?PHP echo "MARKER";' | mk "$B/wp-content/plugins/demo/notes.txt"
touch -t 202001010000 "$B/wp-content/plugins/demo/a.php" "$B/wp-content/plugins/demo/b.php" "$B/index.php" "$B/wp-includes/version.php"
chmod 666 "$B/wp-content/plugins/demo/ww.php"
BR=$(cd "$B" && pwd -P)

before=$(snap "$B")
J=$(hc scan "$B" --since 30d --json 2>"$S/err"); rc=$?
eq "scan with findings exits 1" "$rc" 1
[ ! -s "$S/err" ]; check "scan writes nothing to stderr on a readable tree" $?
eq "scan is read-only (tree unchanged)" "$(snap "$B")" "$before"
H=$(hc scan "$B" --since 30d 2>/dev/null)
# 1. PHP-named files in upload directories, labelled like Layer 4
jf "$J" "$BR/wp-content/uploads/2026/11/x.php" php-in-upload-dir php; check "scan: .php in uploads" $?
jf "$J" "$BR/wp-content/uploads/2026/11/index.php" php-in-upload-dir php-index; check "scan: index.php in uploads gets its own label" $?
jf "$J" "$BR/wp-content/uploads/2026/11/photo.PHTML" php-in-upload-dir phtml; check "scan: .PHTML in uploads (case-insensitive)" $?
jf "$J" "$BR/wp-content/uploads/a.phar" php-in-upload-dir phar; check "scan: .phar in uploads" $?
jf "$J" "$BR/wp-content/uploads/lib.inc" php-in-upload-dir include; check "scan: .inc in uploads" $?
jf "$J" "$BR/wp-content/upgrade/y.php5" php-in-upload-dir php; check "scan: second profile dir (wp-content/upgrade)" $?
jf "$J" "$BR/wp-content/uploads/odd name\\nx.php" php-in-upload-dir php; check "scan: a name with a space and a newline is one escaped finding" $?
printf '%s\n' "$J" | grep -q 'x\.php\.bak'; [ $? -ne 0 ]; check "scan: only the last extension counts (x.php.bak)" $?
printf '%s\n' "$J" | grep -q "\"path\":\"$BR/wp-content/plugins/demo/a.php\",\"check\":\"php-in-upload-dir\""; [ $? -ne 0 ]
check "scan: PHP outside upload dirs is not php-in-upload-dir" $?
# 2. handler-config
jf "$J" "$BR/wp-content/uploads/.user.ini" handler-config in-upload-dir; check "scan: .user.ini in uploads" $?
jf "$J" "$BR/wp-content/uploads/2026/.htaccess" handler-config in-upload-dir; check "scan: .htaccess in uploads" $?
printf '%s\n' "$J" | grep -qF "\"path\":\"$BR/wp-content/uploads/.user.ini\",\"check\":\"handler-config\",\"reason\":\"directive:auto_prepend_file\",\"line\":1,"
check "scan: .user.ini auto_prepend_file with its line number" $?
printf '%s\n' "$J" | grep -qF "\"path\":\"$BR/.htaccess\",\"check\":\"handler-config\",\"reason\":\"directive:AddType\",\"line\":5,"
check "scan: .htaccess AddType mapping .jpg to PHP, line 5" $?
printf '%s\n' "$J" | grep -qF "\"path\":\"$BR/.htaccess\",\"check\":\"handler-config\",\"reason\":\"directive:SetHandler\",\"line\":7,"
check "scan: .htaccess SetHandler inside a non-PHP FilesMatch, line 7" $?
printf '%s\n' "$J" | grep -qF "\"reason\":\"directive:auto_append_file\",\"line\":9,"; check "scan: .htaccess php_value auto_append_file, line 9" $?
printf '%s\n' "$J" | grep -q 'directive:AddHandler'; [ $? -ne 0 ]; check "scan: a commented-out directive is not reported" $?
printf '%s\n' "$J" | grep -qF "\"path\":\"$BR/web.config\",\"check\":\"handler-config\",\"reason\":\"directive:scriptProcessor\",\"line\":2,"
check "scan: web.config handler for a non-PHP path" $?
printf '%s\n' "$H" | grep -q 'reason: directive:AddType (line 5)'; check "scan: human output names the directive and line" $?
# 3. recent change and owner/mode
jf "$J" "$BR/wp-content/plugins/demo/new.php" recent-change newer-than-siblings; check "scan --since: newer than its siblings" $?
jf "$J" "$BR/wp-content/plugins/fresh/only.php" recent-change whole-directory-recent; check "scan --since: a wholly recent directory is labelled so" $?
printf '%s\n' "$J" | grep -q "plugins/demo/a.php\",\"check\":\"recent-change\""; [ $? -ne 0 ]; check "scan --since: an old file is not reported" $?
J0=$(hc scan "$B" --json 2>/dev/null)
eq "scan without --since reports no recent-change" "$(nf "$J0" recent-change)" 0
jf "$J" "$BR/wp-content/plugins/demo/ww.php" owner-mode world-writable; check "scan: world-writable PHP file" $?
eq "scan: only the 666 file is world-writable" "$(printf '%s\n' "$J" | grep -c '"reason":"world-writable"')" 1
# 4. content shape
jf "$J" "$BR/wp-content/plugins/demo/long.php" content-shape long-line; check "scan: one very long line" $?
jf "$J" "$BR/wp-content/plugins/demo/blob.php" content-shape encoded-text-ratio; check "scan: mostly encoded-looking text" $?
jf "$J" "$BR/wp-content/plugins/demo/blob.php" content-shape long-line; [ $? -ne 0 ]; check "scan: wrapped encoded text is not a long line" $?
jf "$J" "$BR/wp-content/uploads/pic.gif" content-shape php-tag-in-image-file; check "scan: PHP tag after NUL bytes in an image-named file" $?
jf "$J" "$BR/wp-content/uploads/pic\\n2.JPG" content-shape php-tag-in-image-file; check "scan: same for a newline in the name (per-file path)" $?
jf "$J" "$BR/wp-content/plugins/demo/notes.txt" content-shape php-tag-in-text-file; check "scan: PHP tag in a text-named file" $?
printf '%s\n' "$J" | grep -q 'clean\.gif'; [ $? -ne 0 ]; check "scan: an image without a PHP tag is not reported" $?
eq "scan: an ordinary PHP file has no content-shape finding" "$(printf '%s\n' "$J" | grep -c 'demo/a.php","check":"content-shape"')" 0
eq "scan --no-content skips content-shape" "$(nf "$(hc scan "$B" --json --no-content 2>/dev/null)" content-shape)" 0
# output: every field, no file content, valid JSON
printf '%s\n' "$J" | grep -F "$BR/wp-content/uploads/2026/11/x.php\",\"check\":\"php-in-upload-dir\"" | \
  grep -Eq '"line":null,"size":21,"mtime":[0-9]+,"mtime_iso":"[0-9T:Z-]+","owner":("[^"]+"|null),"uid":[0-9]+,"mode":"[0-7]+","sha256":("[0-9a-f]{64}"|null)}'
check "scan --json: size, mtime, owner, uid, mode and sha256 per finding" $?
if command -v sha256sum >/dev/null 2>&1; then
  want=$(sha256sum < "$B/wp-content/uploads/2026/11/x.php" | cut -d' ' -f1)
  printf '%s\n' "$J" | grep -qF "\"sha256\":\"$want\""; check "scan: sha256 is the file's real sha256" $?
  printf '%s\n' "$H" | grep -qF "sha256: $want"; check "scan: human output carries the sha256" $?
else skip "sha256 value (no sha256sum here)"; fi
printf '%s\n%s\n' "$J" "$H" | grep -q 'MARKER\|howdah-marker\|php-cgi'; [ $? -ne 0 ]; check "scan never prints file content or directive values" $?
printf '%s\n' "$H" | grep -q 'A clean scan is not proof of a clean site'; check "scan: human report ends with the limits" $?
printf '%s\n' "$H" | grep -q '^profiles: wordpress$'; check "scan: WordPress profile detected from the docroot" $?
cnt=$(printf '%s\n' "$J" | grep -c '^{"path":')
if command -v jq >/dev/null 2>&1; then
  eq "scan --json parses (jq) and summary.findings matches" "$(printf '%s\n' "$J" | jq 'if .summary.findings == (.findings | length) and .howdah_check_scan == 1 then (.findings | length) else "mismatch" end' 2>&1)" "$cnt"
elif command -v node >/dev/null 2>&1; then
  eq "scan --json parses (node) and summary.findings matches" "$(printf '%s\n' "$J" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s);console.log(j.summary.findings===j.findings.length?j.findings.length:"mismatch")})' 2>&1)" "$cnt"
elif command -v python >/dev/null 2>&1; then
  eq "scan --json parses (python) and summary.findings matches" "$(printf '%s\n' "$J" | python -c 'import json,sys; j=json.load(sys.stdin); print(len(j["findings"]) if j["summary"]["findings"]==len(j["findings"]) else "mismatch")' 2>&1)" "$cnt"
else skip "scan --json parses (no jq, node or python here)"; fi

# profile handling and --upload-dir
eq "scan --profile none: no upload-dir findings" "$(nf "$(hc scan "$B" --profile none --json 2>/dev/null)" php-in-upload-dir)" 0
hc scan "$B" --profile none 2>/dev/null | grep -q '^note: no upload directory is known'; check "scan says when no upload directory is known" $?
hc scan "$B" --profile nosuch >/dev/null 2>&1; eq "scan with an unknown profile exits 2" "$?" 2
hc scan "$B" --since yesterday >/dev/null 2>&1; eq "scan with a bad --since exits 2" "$?" 2
hc scan "$B" --bogus >/dev/null 2>&1; eq "scan with an unknown option exits 2" "$?" 2
C=$S/custom
php "$C/app/index.php" "$C/files/up/x.php"
CR=$(cd "$C" && pwd -P)
Jc=$(hc scan "$C" --upload-dir files/up --json 2>/dev/null)
jf "$Jc" "$CR/files/up/x.php" php-in-upload-dir php; check "scan --upload-dir (relative to the docroot)" $?
Jc=$(hc scan "$C" --upload-dir "$C/files" --upload-dir files/up --json 2>/dev/null)
eq "scan: nested upload dirs do not double-report" "$(nf "$Jc" php-in-upload-dir)" 1
hc scan "$C" --upload-dir nosuch >/dev/null 2>&1; eq "scan with a missing --upload-dir exits 2" "$?" 2

# a benign tree: media, a normal plugin layout, a legitimate root .htaccess -> nothing
G=$S/good
echo "<?php \$wp_version = '6.8';" | mk "$G/wp-includes/version.php"
php "$G/index.php" "$G/wp-content/plugins/demo/demo.php" "$G/wp-content/plugins/demo/includes/class-demo.php"
echo 'console.log(1);' | mk "$G/wp-content/plugins/demo/assets/app.js"
echo '=== Demo === A plugin.' | mk "$G/wp-content/plugins/demo/readme.txt"
printf 'GIF89a\000\001filler' | mk "$G/wp-content/uploads/2026/11/photo.gif"
printf '\377\330\377\340filler' | mk "$G/wp-content/uploads/2026/11/photo.jpg"
echo '%PDF-1.4 filler' | mk "$G/wp-content/uploads/2026/11/doc.pdf"
echo '<html></html>' | mk "$G/wp-content/cache/page.html"
mk "$G/.htaccess" <<'EOF'
# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
AddType image/webp .webp
php_value upload_max_filesize 64M
# php -- BEGIN cPanel-generated handler, do not edit
<IfModule mime_module>
  AddHandler application/x-httpd-ea-php81 .php .php8 .phtml
</IfModule>
<FilesMatch "\.(php4|php5|php3|php2|php|phtml)$">
  SetHandler application/x-lsphp74
</FilesMatch>
EOF
printf 'upload_max_filesize = 64M\nauto_prepend_file =\n; auto_append_file = /x.php\n' | mk "$G/.user.ini"
mk "$G/web.config" <<'EOF'
<configuration><system.webServer><handlers>
  <add name="php" path="*.php" verb="*" modules="FastCgiModule" scriptProcessor="C:\php\php-cgi.exe" />
</handlers><rewrite><rules><rule name="wp"><match url=".*" /></rule></rules></rewrite></system.webServer></configuration>
EOF
Jg=$(hc scan "$G" --json 2>/dev/null); rc=$?
eq "benign tree: no php-in-upload-dir finding" "$(nf "$Jg" php-in-upload-dir)" 0
eq "benign tree: no handler-config finding (rewrite rules, cPanel handler, empty prepend)" "$(nf "$Jg" handler-config)" 0
eq "benign tree: no finding at all" "$(printf '%s\n' "$Jg" | grep -c '^{"path":')" 0
eq "benign tree: scan exits 0" "$rc" 0
hc scan "$G" 2>/dev/null | grep -q '^0 finding(s) in 0 file(s)$'; check "benign tree: human report says 0 findings" $?

# owner outlier: needs root to chown a fixture
if [ "$(id -u)" = 0 ]; then
  O=$S/own
  for i in 1 2 3 4 5 6 7 8 9 10 11 12; do php "$O/f$i.php"; done
  chown 12345 "$O/f7.php"
  OR=$(cd "$O" && pwd -P)
  Jo=$(hc scan "$O" --json 2>/dev/null)
  jf "$Jo" "$OR/f7.php" owner-mode owner-differs-from-tree; check "scan: a PHP file owned by another uid than the tree" $?
  eq "scan: exactly one owner outlier" "$(printf '%s\n' "$Jo" | grep -c owner-differs-from-tree)" 1
  chown 12345 "$O/f1.php" "$O/f2.php" "$O/f3.php" "$O/f4.php"
  hc scan "$O" 2>/dev/null | grep -q '^note: owner-mode: no single owner has 90%'; check "scan: split ownership is a note, not findings" $?
else
  skip "owner-differs-from-tree (needs root to chown a fixture)"
fi

# WordPress core checksums are delegated to WP-CLI: a stub `wp` stands in
mkdir -p "$S/bin"
cat > "$S/bin/wp" <<P
#!/bin/sh
{ pwd; printf '%s\n' "\$*"; } > "$S/wp.log"
echo "Warning: File doesn't verify against checksum: wp-includes/version.php" >&2
echo "Warning: File should not exist: wp-includes/extra.php" >&2
echo "Error: WordPress installation doesn't verify against checksums." >&2
exit 1
P
chmod +x "$S/bin/wp"
Hw=$(PATH="$S/bin:$PATH" hc scan "$G" 2>/dev/null)
printf '%s\n' "$Hw" | grep -q '^note: WordPress and WP-CLI found: add --wp-checksums'; check "scan: offers --wp-checksums when wp is installed" $?
[ ! -e "$S/wp.log" ]; check "scan: WP-CLI is never run without --wp-checksums" $?
GR=$(cd "$G" && pwd -P)
Jw=$(PATH="$S/bin:$PATH" hc scan "$G" --wp-checksums --json 2>/dev/null)
jf "$Jw" "$GR/wp-includes/version.php" wp-core-checksums checksum-mismatch; check "scan --wp-checksums relays a checksum mismatch" $?
jf "$Jw" "$GR/wp-includes/extra.php" wp-core-checksums should-not-exist; check "scan --wp-checksums relays a file that should not exist" $?
printf '%s\n' "$Jw" | grep -q "wp-core-checksums: WP-CLI exit 1: Error: WordPress installation doesn't verify"; check "scan --wp-checksums relays WP-CLI's status" $?
eq "scan --wp-checksums runs wp from / (not inside the docroot)" "$(sed -n 1p "$S/wp.log" 2>/dev/null)" /
eq "scan --wp-checksums passes the docroot as --path" "$(sed -n 2p "$S/wp.log" 2>/dev/null)" "core verify-checksums --path=$GR --no-color"
hc scan "$C" --wp-checksums 2>/dev/null | grep -q 'the docroot is not WordPress'; check "scan --wp-checksums on a non-WordPress docroot is a note" $?

# The scanner's name tables agree with Layer 4 (dangerous_write_kind) and the profiles
RS=$D/../crates/howdah-core/src/behavior/mod.rs
tbl() { sed -n "s/^$1=\"\(.*\)\"\$/\1/p" "$HC" | tr ' ' '\n' | sort; }
if [ -f "$RS" ]; then
  want=$(awk '/^pub fn dangerous_write_kind/ { on = 1 } on && /^}/ { on = 0 } on' "$RS" | awk '
    /ci_eq\(name, "/ { s = $0; sub(/.*ci_eq\(name, "/, "", s); sub(/".*/, "", s); pend = s; next }
    /is\(&\[/ { s = $0; sub(/.*is\(&\[/, "", s); sub(/\]\).*/, "", s); gsub(/[" ]/, "", s); pend = s; next }
    /Some\("/ { l = $0; sub(/.*Some\("/, "", l); sub(/".*/, "", l); n = split(pend, a, ","); for (i = 1; i <= n; i++) print a[i] "=" l; pend = "" }' | sort)
  eq "file-name tables match dangerous_write_kind (Layer 4)" "$( { tbl SCAN_PHP_KINDS; tbl SCAN_HANDLER_KINDS; } | sort | tr '\n' ' ')" "$(printf '%s\n' "$want" | tr '\n' ' ')"
  [ "$(printf '%s\n' "$want" | wc -l)" -ge 13 ]; check "dangerous_write_kind was parsed (13 names or more)" $?
  miss=0
  for e in $(awk '/^pub fn has_php_ext/ { on = 1 } on && /^}/ { on = 0 } on' "$RS" | sed -n 's/.*\[\("php".*\)\].*/\1/p' | tr -d '" ' | tr ',' ' '); do
    tbl SCAN_PHP_KINDS | grep -q "^$e=" || miss=1
  done
  eq "has_php_ext's extensions are all in the scanner's table" "$miss" 0
  want=$(for f in "$D"/../profiles/*.toml; do
    n=$(basename "$f" .toml)
    sed -n 's/^# deny_exec_dirs = \[\(.*\)\]/\1/p' "$f" | tr ',' '\n' | sed -e 's/[" ]//g' -e "s|^/var/www/html/|$n=|"
  done | sort | tr '\n' ' ')
  eq "profile upload dirs match profiles/*.toml deny_exec_dirs" "$(tbl SCAN_PROFILE_DIRS | tr '\n' ' ')" "$want"
  eq "every profile has a detection marker" "$(tbl SCAN_PROFILE_MARKS | sed 's/=.*//' | tr '\n' ' ')" "$(tbl SCAN_PROFILE_DIRS | sed 's/=.*//' | uniq | tr '\n' ' ')"
else
  skip "drift tests (not in a repo checkout)"
fi

# --- quarantine: dry run, apply + restore round trip, refusals ---
Q=$S/qsite
php "$Q/up/x.php" "$Q/up/sp ace.php" "$Q/up/new${NL}line.php" "$Q/up/-dash.php" "$Q/keep.php"
echo outside | mk "$S/outside/o.php"
chmod 640 "$Q/up/x.php"; touch -t 202103040506.07 "$Q/up/x.php"
ln -s x.php "$Q/up/link.php"
ln -s "$S/outside" "$Q/outlink"
mkdir -p "$Q/up/adir"
QR=$(cd "$Q" && pwd -P)
QT=$S/quarantine
nfiles() { find "$Q" "$S/outside" "$QT" -type f ! -name manifest.tsv 2>/dev/null | wc -l | tr -d ' '; }
total=$(nfiles)

hc quarantine >/dev/null 2>&1; eq "quarantine without arguments exits 2" "$?" 2
hc quarantine --docroot "$Q" --to "$QT" >/dev/null 2>&1; eq "quarantine without paths exits 2" "$?" 2
hc quarantine --docroot "$Q" --to "$Q/up/q" "$Q/up/x.php" >/dev/null 2>&1; eq "refuses --to inside the docroot (exit 2)" "$?" 2
hc quarantine --docroot "$Q" --to "$Q/up/q" --apply "$Q/up/x.php" 2>&1 | grep -q 'must be outside the docroot'; check "refusal names the reason (--to inside the docroot)" $?
ln -s "$Q/up" "$S/qlink"
hc quarantine --docroot "$Q" --to "$S/qlink/q" --apply "$Q/up/x.php" >/dev/null 2>&1; eq "refuses --to that resolves into the docroot through a symlink" "$?" 2
mkdir "$S/openq"; chmod 777 "$S/openq"
hc quarantine --docroot "$Q" --to "$S/openq" --apply "$Q/up/x.php" >/dev/null 2>&1; eq "refuses a world-writable --to" "$?" 2
[ -f "$Q/up/x.php" ] && [ ! -e "$Q/up/q" ]; check "refused runs moved and created nothing" $?

# dry run is the default and changes nothing
before=$(snap "$Q")
out=$(hc quarantine --docroot "$Q" --to "$QT" "$Q/up/x.php" "$Q/up/sp ace.php" 2>&1); rc=$?
eq "quarantine dry run exits 0" "$rc" 0
printf '%s\n' "$out" | grep -q '^dry run: nothing is changed'; check "quarantine says it is a dry run" $?
eq "dry run lists what it would move" "$(printf '%s\n' "$out" | grep -c '^would move: ')" 2
eq "dry run changes nothing in the docroot" "$(snap "$Q")" "$before"
[ ! -e "$QT" ]; check "dry run does not create the quarantine directory" $?

# refusals (with --apply): symlink, path escape, symlinked directory, directory, missing
out=$(hc quarantine --docroot "$Q" --to "$QT" --apply "$Q/up/link.php" "$Q/../outside/o.php" "$Q/outlink/o.php" "$Q/up/adir" "$Q/up/nosuch.php" 2>&1); rc=$?
eq "quarantine exits 1 when paths are refused" "$rc" 1
printf '%s\n' "$out" | grep -q 'link.php: is a symlink'; check "refuses a symlink" $?
eq "refuses paths that escape the docroot (.. and a symlinked directory)" "$(printf '%s\n' "$out" | grep -c 'escapes the docroot')" 2
printf '%s\n' "$out" | grep -q 'adir: not a regular file'; check "refuses a directory" $?
printf '%s\n' "$out" | grep -q 'nosuch.php: not found'; check "refuses a missing path" $?
[ -L "$Q/up/link.php" ] && [ -f "$S/outside/o.php" ] && [ -f "$Q/up/x.php" ]; check "refused paths are left in place" $?
eq "nothing was quarantined by the refused run" "$(find "$QT/files" -type f 2>/dev/null | wc -l | tr -d ' ')" 0

# apply, then restore: content, mode and mtime come back byte-identical
sum=$(cksum < "$Q/up/x.php"); meta=$(stat -c '%a %u:%g %y %s' "$Q/up/x.php")
out=$(hc quarantine --docroot "$Q" --to "$QT" --apply -- "$Q/up/x.php" "$Q/up/-dash.php" 2>&1); rc=$?
eq "quarantine --apply exits 0" "$rc" 0
[ ! -e "$Q/up/x.php" ] && [ ! -e "$Q/up/-dash.php" ]; check "applied: the files left the docroot" $?
[ -f "$Q/keep.php" ] && [ -f "$Q/up/sp ace.php" ]; check "applied: files that were not named are untouched" $?
id1=$(awk -F '\t' -v p="$QR/up/x.php" '$1 == "Q" && $10 == p { print $2 }' "$QT/manifest.tsv")
[ -n "$id1" ] && [ -f "$QT/files/$id1" ]; check "applied: the file is stored under its manifest id" $?
eq "applied: the stored copy has no permissions" "$(stat -c %a "$QT/files/$id1")" 0
eq "applied: the quarantine directory is private" "$(stat -c %a "$QT")" 700
eq "applied: stored names are ids, never the original name" "$(find "$QT/files" -name '*.php' | wc -l | tr -d ' ')" 0
awk -F '\t' -v id="$id1" '$2 == id' "$QT/manifest.tsv" | grep -Eq "^Q	$id1	[0-9TZ:-]+	([0-9a-f]{64}|-)	640	[0-9]+	[0-9]+	[0-9]+	21	"
check "manifest line: id, time, sha256, mode, uid, gid, mtime, size, path" $?
eq "nothing was deleted (file count is unchanged)" "$(nfiles)" "$total"
hc quarantine --to "$QT" --list 2>&1 | grep -q "^$id1  quarantined  "; check "quarantine --list shows the entry" $?
before=$(snap "$Q")
hc quarantine --to "$QT" --restore "$id1" 2>&1 | grep -q '^would restore: '; check "restore is a dry run by default" $?
[ ! -e "$Q/up/x.php" ] && [ "$(snap "$Q")" = "$before" ]; check "restore dry run changes nothing" $?
php "$Q/up/x.php"
hc quarantine --to "$QT" --restore "$id1" --apply 2>&1 | grep -q 'something already exists'; check "restore refuses to overwrite a file at the original path" $?
rm -f "$Q/up/x.php"   # test cleanup of the stand-in created two lines above
out=$(hc quarantine --to "$QT" --restore "$id1" --apply 2>&1); rc=$?
eq "restore --apply exits 0" "$rc" 0
eq "restore: content is byte-identical" "$(cksum < "$Q/up/x.php")" "$sum"
eq "restore: mode, owner, mtime (to the nanosecond) and size are identical" "$(stat -c '%a %u:%g %y %s' "$Q/up/x.php")" "$meta"
[ ! -e "$QT/files/$id1" ]; check "restore: the stored copy is gone from the quarantine" $?
hc quarantine --to "$QT" --list 2>&1 | grep -q "^$id1  restored  "; check "quarantine --list shows it restored" $?
hc quarantine --to "$QT" --restore "$id1" --apply >/dev/null 2>&1; eq "restoring twice is refused (exit 1)" "$?" 1
hc quarantine --to "$QT" --restore "$QR/up/-dash.php" --apply >/dev/null 2>&1; eq "restore by original path" "$?" 0
[ -f "$Q/up/-dash.php" ]; check "restore by path put the file back" $?
hc quarantine --to "$QT" --restore nosuchid --apply >/dev/null 2>&1; eq "restore of an unknown id exits 1" "$?" 1

# a stored copy that changed in the quarantine is not restored
hc quarantine --docroot "$Q" --to "$QT" --apply "$Q/keep.php" >/dev/null 2>&1
id2=$(awk -F '\t' -v p="$QR/keep.php" '$1 == "Q" && $10 == p { print $2 }' "$QT/manifest.tsv")
if command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1; then
  chmod 600 "$QT/files/$id2"; echo changed >> "$QT/files/$id2"; chmod 000 "$QT/files/$id2"
  hc quarantine --to "$QT" --restore "$id2" --apply 2>&1 | grep -q 'no longer matches its manifest sha256'; check "restore refuses a stored copy that changed" $?
  [ ! -e "$Q/keep.php" ] && [ -f "$QT/files/$id2" ]; check "the changed copy stays in the quarantine" $?
else skip "tamper check (no sha256 tool here)"; fi

# scan --json piped into quarantine: only what scan listed, odd names intact
out=$(hc scan "$Q" --upload-dir up --json 2>/dev/null | hc quarantine --docroot "$Q" --to "$QT" --apply --from-scan - 2>&1); rc=$?
eq "scan --json | quarantine --from-scan - exits 0" "$rc" 0
[ ! -e "$Q/up/new${NL}line.php" ] && [ ! -e "$Q/up/sp ace.php" ]; check "piped: names with a newline and a space were quarantined" $?
eq "piped: one manifest line per file, even for a newline in the name" "$(grep -c "^Q	.*	$QR/up/new\\\\0012line.php\$" "$QT/manifest.tsv")" 1
id3=$(awk -F '\t' '$1 == "Q" && $10 ~ /0012line\.php$/ { print $2 }' "$QT/manifest.tsv")
hc quarantine --to "$QT" --restore "$id3" --apply >/dev/null 2>&1; eq "restore of the newline-named file exits 0" "$?" 0
[ -f "$Q/up/new${NL}line.php" ]; check "the newline-named file is back under its exact name" $?
[ -L "$Q/up/link.php" ]; check "piped: a symlink scan did not list was never touched" $?
eq "nothing was deleted across the whole quarantine test" "$(nfiles)" "$total"

# --- review follow-ups ---------------------------------------------------------
# A <Files>/<FilesMatch> pattern that names no extension covers every file, so
# a PHP handler inside it is a finding; a directive split over a continuation
# line is read as one line and reported where it starts.
W=$S/wild
php "$W/index.php"
mk "$W/.htaccess" <<'HTEOF'
<Files *>
  SetHandler application/x-httpd-php
</Files>
<FilesMatch ".*">
  ForceType application/x-httpd-php
</FilesMatch>
AddType \
  application/x-httpd-php .gif
<FilesMatch "\.php$">
  SetHandler application/x-httpd-php
</FilesMatch>
HTEOF
WR=$(cd -P "$W" && pwd -P)
JW=$(hc scan "$W" --profile none --json 2>/dev/null)
printf '%s\n' "$JW" | grep -qF "\"path\":\"$WR/.htaccess\",\"check\":\"handler-config\",\"reason\":\"directive:SetHandler\",\"line\":2,"
check "scan: SetHandler inside <Files *> is reported, line 2" $?
printf '%s\n' "$JW" | grep -qF "\"reason\":\"directive:ForceType\",\"line\":5,"; check "scan: ForceType inside <FilesMatch \".*\"> is reported, line 5" $?
printf '%s\n' "$JW" | grep -qF "\"reason\":\"directive:AddType\",\"line\":7,"; check "scan: a directive on a continuation line is reported where it starts, line 7" $?
eq "scan: SetHandler inside a PHP-only FilesMatch is still not reported" "$(printf '%s\n' "$JW" | grep -c 'directive:SetHandler')" 1

# a directory the scan cannot read is named in a note, not passed over in silence
if [ "$(id -u)" = 0 ]; then
  skip "scan: unreadable-directory note (root reads everything)"
else
  mkdir "$W/locked"; chmod 000 "$W/locked"
  hc scan "$W" --profile none --json 2>/dev/null | grep -q 'could not be read and were not scanned'; check "scan: an unreadable directory is reported in a note" $?
  chmod 700 "$W/locked"; rmdir "$W/locked"
fi
hc scan "$W" --profile none --json 2>/dev/null | grep -q 'could not be read'; [ $? -ne 0 ]; check "scan: no unreadable-directory note on a readable tree" $?

# --restore and --list trust the manifest, so they refuse a --to others can write to
hc quarantine --to "$S/openq" --restore q0-1 --apply >/dev/null 2>&1; eq "restore refuses a world-writable --to" "$?" 2
hc quarantine --to "$S/openq" --list >/dev/null 2>&1; eq "list refuses a world-writable --to" "$?" 2


# --- rules ---------------------------------------------------------------------
# The fixture log is harmless text: event lines of the documented shape with
# made-up paths. Times are fixed epochs; HOWDAH_CHECK_NOW pins "now".
R=$T/rules
mkdir -p "$R"
ESC=$(printf '\033')
ev() { # ts-seconds layer rule action reason uri [script]
  if [ -n "${7:-}" ]; then _s=",\"script\":\"$7\""; else _s=""; fi
  printf '{"action":"%s","client_ip":"203.0.113.7","layer":%s,"method":"GET","reason":"%s","request_id":"1a2b","rule":"%s","schema":2%s,"ts":"%s000","uri":"%s","version":"1.8.0"}\n' "$4" "$2" "$5" "$3" "$_s" "$1" "$6"
}
NOW=1796500000                      # 2026-12-05T19:46:40Z
D1=1796000000                       # 2026-11-30T00:53:20Z
D2=1796400000                       # 2026-12-04T16:00:00Z
PROP="non-allowlisted command via exec; [sinks.command_exec] allow = ['/usr/bin/convert *'] would cover it"
{
  ev $D1 3 command_exec log 'non-allowlisted command via exec' /cron.php /var/www/html/cron.php
  ev $((D1 + 10)) 3 command_exec log 'non-allowlisted command via exec' /cron.php /var/www/html/cron.php
  ev $((D1 + 20)) 3 command_exec log 'non-allowlisted command via system' /tools.php /var/www/html/tools.php
  ev $((D1 + 30)) 2 sql_injection log "sql_injection pattern in get variable 'q'" /search.php
  ev $((D1 + 40)) 2 sql_injection log "sql_injection pattern in get variable 'q'" /search.php
  ev $((D1 + 50)) 2 sql_injection block "sql_injection pattern in post variable 'body'" /post.php
  echo 'PHP Warning:  this line is not a Howdah event'
  echo ''
} > "$R/events.log.1"
{
  ev $D2 3 command_exec log "proposed: $PROP" /cron.php /var/www/html/cron.php
  ev $((D2 + 5)) 3 command_exec log "proposed: $PROP" /cron.php /var/www/html/cron.php
  ev $((D2 + 9)) 3 command_exec block 'non-allowlisted command via exec' /x.php /var/www/html/x.php
  ev $((D2 + 11)) 3 eval excepted 'exception #0 (sinks.eval): template engine' /tpl.php
  printf '<132>Dec  4 16:00:20 howdah[1429]: '; ev $((D2 + 20)) 4 unexpected_binary log 'proposed: convert' /up.php
  # a schema-1 line: no schema, layer or version
  printf '{"action":"block","client_ip":"203.0.113.7","method":"POST","reason":"multipart part count exceeds limit","request_id":"9","rule":"max_parts","ts":"%s000","uri":"/old.php"}\n' $((D2 + 30))
} > "$R/events.log"
rules() { HOWDAH_CHECK_NOW=$NOW hc rules "$@"; }
sect() { printf '%s\n' "$1" | awk -v r="$2" '$0 ~ "^" r " \\(layer" { on = 1 } on && $0 == "" { exit } on { print }'; }

hc rules >/dev/null 2>&1; eq "rules: no log file exits 2" "$?" 2
hc rules --help >/dev/null 2>&1; eq "rules: --help exits 0" "$?" 0
hc rules --bogus "$R/events.log" >/dev/null 2>&1; eq "rules: unknown option exits 2" "$?" 2
hc rules "$R/absent.log" >/dev/null 2>&1; eq "rules: a missing file exits 2" "$?" 2
hc rules "$R" >/dev/null 2>&1; eq "rules: a directory exits 2" "$?" 2
hc rules --since yesterday "$R/events.log" >/dev/null 2>&1; eq "rules: a bad --since exits 2" "$?" 2
hc rules --since >/dev/null 2>&1; eq "rules: --since without a value exits 2" "$?" 2
hc rules --top 0 "$R/events.log" >/dev/null 2>&1; eq "rules: --top 0 exits 2" "$?" 2
hc rules --top 999 "$R/events.log" >/dev/null 2>&1; eq "rules: --top 999 exits 2" "$?" 2
hc rules --rule 'a;b' "$R/events.log" >/dev/null 2>&1; eq "rules: a bad --rule exits 2" "$?" 2
hc 2>&1 | grep -q 'rules <logfile>'; check "usage names the rules subcommand" $?

sum0=$(cksum < "$R/events.log")
out=$(rules "$R/events.log.1" "$R/events.log"); eq "rules: a report exits 0" "$?" 0
eq "rules: the log file is not changed" "$(cksum < "$R/events.log")" "$sum0"
printf '%s\n' "$out" | grep -q '^howdah-check rules (read-only): 2 file(s), 12 event(s), 2026-11-30T00:53:20Z to 2026-12-04T16:00:30Z$'
check "rules: header counts files and events and gives the window in UTC" $?
printf '%s\n' "$out" | grep -q '^skipped: 1 line(s) that are not Howdah events$'; check "rules: a non-event line is counted as skipped (a blank one is not)" $?
ce=$(sect "$out" command_exec)
printf '%s\n' "$ce" | grep -q '^  log: 3  block: 1  proposed: 2  excepted: 0$'; check "rules: command_exec counts by action, proposed apart from log" $?
printf '%s\n' "$ce" | grep -q '^  first seen: 2026-11-30T00:53:20Z  last seen: 2026-12-04T16:00:09Z$'; check "rules: first and last seen" $?
printf '%s\n' "$ce" | grep -q '^  quiet for 1 day$'; check "rules: quiet for 1 day" $?
eq "rules: top scripts are ordered by count" "$(printf '%s\n' "$ce" | awk '/top scripts:/ { getline; print $1, $2; exit }')" "4 /var/www/html/cron.php"
printf '%s\n' "$ce" | grep -qF "         2  $PROP"; check "rules: the proposal is listed with its count" $?
printf '%s\n' "$ce" | grep -q 'top request paths'; [ $? -ne 0 ]; check "rules: no request paths for a Layer 3 rule" $?
sq=$(sect "$out" sql_injection)
printf '%s\n' "$sq" | grep -q '^  log: 2  block: 1  proposed: 0  excepted: 0$'; check "rules: sql_injection counts" $?
printf '%s\n' "$sq" | grep -q '^  quiet for 5 days$'; check "rules: quiet for 5 days" $?
printf '%s\n' "$sq" | grep -q '^         2  /search.php$'; check "rules: request paths for a Layer 2 rule" $?
printf '%s\n' "$sq" | grep -q 'top scripts'; [ $? -ne 0 ]; check "rules: no scripts for a Layer 2 rule" $?
sect "$out" eval | grep -q '^  log: 0  block: 0  proposed: 0  excepted: 1$'; check "rules: an excepted line is counted as excepted" $?
sect "$out" unexpected_binary | grep -q '^  log: 0  block: 0  proposed: 1  excepted: 0$'; check "rules: a syslog-framed Layer 4 proposal is read and counted" $?
printf '%s\n' "$out" | grep -q '^max_parts (layer ?)$'; check "rules: a schema-1 line (no layer) is still counted" $?
eq "rules: sections are ordered by layer" "$(printf '%s\n' "$out" | sed -n 's/^\([a-z_]*\) (layer .*/\1/p' | tr '\n' ' ')" "sql_injection command_exec eval unexpected_binary max_parts "
printf '%s\n' "$out" | grep -q 'not that the rule is armed'; check "rules: says an absent rule is not proof of an armed, quiet one" $?

out=$(rules --since "@$D2" "$R/events.log.1" "$R/events.log")
printf '%s\n' "$out" | grep -q '6 event(s)'; check "rules: --since leaves older events out" $?
printf '%s\n' "$out" | grep -q '(6 older event(s) left out)'; check "rules: --since says how many were left out" $?
sect "$out" command_exec | grep -q '^  log: 0  block: 1  proposed: 2  excepted: 0$'; check "rules: --since counts only the window" $?
printf '%s\n' "$out" | grep -q '^sql_injection'; [ $? -ne 0 ]; check "rules: --since drops a rule with no event in the window" $?
out=$(rules --rule sql_injection --since=@$D1 "$R/events.log.1" "$R/events.log")
eq "rules: --rule shows one section" "$(printf '%s\n' "$out" | grep -c '(layer ')" 1
out=$(rules --top 1 "$R/events.log.1" "$R/events.log")
eq "rules: --top 1 lists one script" "$(sect "$out" command_exec | grep -c '/var/www/html/')" 1
sect "$out" command_exec | grep -q '(2 more distinct)'; check "rules: --top says how many more there are" $?
out=$(rules --since "@$((NOW - 60))" "$R/events.log")
printf '%s\n' "$out" | grep -q '^no events since then in these files$'; check "rules: an empty window says so and exits 0" $?
out=$(HOWDAH_CHECK_NOW=$((D2 + 9 + 7200)) hc rules --rule command_exec "$R/events.log")
printf '%s\n' "$out" | grep -q '^  quiet for 0 days (last event 2h ago)$'; check "rules: under a day, the hours since the last event" $?
eq "rules: '-' reads stdin" "$(rules - < "$R/events.log" | sed -n 's/.*: 1 file(s), \([0-9]*\) event.*/\1/p')" 6
if command -v gzip >/dev/null 2>&1; then
  gzip -c "$R/events.log.1" > "$R/events.log.2.gz"
  eq "rules: a .gz rotated log is read" "$(rules "$R/events.log.2.gz" | sed -n 's/.*: 1 file(s), \([0-9]*\) event.*/\1/p')" 6
else
  skip "rules: .gz rotated log (no gzip here)"
fi

J=$(rules --json "$R/events.log.1" "$R/events.log")
printf '%s\n' "$J" | grep -q '^{"howdah_check_rules":1,$'; check "rules --json: versioned object" $?
printf '%s\n' "$J" | grep -q '^"events":12,$'; check "rules --json: event count" $?
printf '%s\n' "$J" | grep -q '^"skipped_lines":1,$'; check "rules --json: skipped count" $?
printf '%s\n' "$J" | grep -qF '{"rule":"command_exec","layer":3,"log":3,"block":1,"proposed":2,"excepted":0,"first_seen":1796000000,"last_seen":1796400009,'; check "rules --json: command_exec counts and times" $?
printf '%s\n' "$J" | grep -qF '"scripts":[{"value":"/var/www/html/cron.php","count":4},'; check "rules --json: scripts with counts" $?
printf '%s\n' "$J" | grep -qF '{"rule":"max_parts","layer":null,'; check "rules --json: an unknown layer is null" $?
printf '%s\n' "$J" | grep -qF '"quiet_days":5,'; check "rules --json: quiet_days" $?
eq "rules --json: ends as one object" "$(printf '%s\n' "$J" | tail -n 1)" ']}'

# hostile lines: a path or a script is whatever a client or an uploaded file chose
H=$R/hostile.log
{
  # as Howdah writes it: the escape character and the quotes JSON-escaped
  ev $D2 3 eval log 'dynamic code evaluation via eval' /a.php '/up/x\u001b[31mRED\"rule\":\"forged_rule\",\"action\":\"block\".php'
  # not as Howdah writes it: raw control and high bytes in the file
  ev $((D2 + 1)) 1 max_parts log 'multipart part count exceeds limit' "/raw${ESC}[2Jpath$(printf '\302\233')x"
  # an invalid escape, an unterminated string, a rule that is not a rule name
  ev $((D2 + 2)) 3 eval log 'bad \q escape' /b.php
  printf '{"action":"log","rule":"eval","ts":"%s000","reason":"never closed\n' $((D2 + 3))
  ev $((D2 + 4)) 3 'Eval Rule' log 'x' /c.php
  ev $((D2 + 5)) 3 eval allow 'x' /d.php
} > "$H"
out=$(rules "$H"); eq "rules: a hostile log is read without error" "$?" 0
if printf '%s\n' "$out" | LC_ALL=C grep -q "$ESC"; then bad "rules: an escape byte reached the terminal report"; else ok "rules: no escape byte in the text report"; fi
if printf '%s\n' "$out" | LC_ALL=C grep -q "$(printf '\302')"; then bad "rules: a raw high byte reached the text report"; else ok "rules: no raw high byte in the text report"; fi
printf '%s\n' "$out" | grep -qF '/raw\x1b[2Jpath\xc2\x9bx'; check "rules: raw control and high bytes are shown as \\xNN" $?
printf '%s\n' "$out" | grep -qF '/up/x\u001b[31mRED\"rule\":\"forged_rule\",\"action\":\"block\".php'; check "rules: a JSON-escaped script is shown as escaped, not decoded" $?
printf '%s\n' "$out" | grep -q '^forged_rule'; [ $? -ne 0 ]; check "rules: a script name cannot forge a rule" $?
sect "$out" eval | grep -q '^  log: 1  block: 0  proposed: 0  excepted: 0$'; check "rules: a script name cannot forge a block" $?
printf '%s\n' "$out" | grep -q '^skipped: 4 line(s)'; check "rules: bad escape, unterminated string, bad rule name and reserved action are skipped" $?
J=$(rules --json "$H")
if printf '%s\n' "$J" | LC_ALL=C grep -q "$ESC"; then bad "rules --json: an escape byte in the output"; else ok "rules --json: no raw control byte"; fi
printf '%s\n' "$J" | grep -qF '{"value":"/raw\u001b[2Jpath'; check "rules --json: a raw control byte is written as \\u001b" $?
printf '%s\n' "$J" | grep -qF '"rule":"forged_rule"'; [ $? -ne 0 ]; check "rules --json: no forged rule object" $?

# a variable assignment is not a program: an allow entry for it would let any command pass
{
  ev $D2 4 unexpected_binary log 'proposed: convert' /up.php
  ev $D2 4 unexpected_binary log 'proposed: MYSQL_PWD=' /up.php
  ev $D2 4 unexpected_binary log 'proposed: true;_A1+=' /up.php
  ev $D2 4 unexpected_binary log "proposed: 'B=" /up.php
  ev $D2 4 unexpected_binary log 'proposed: OLD_PWD=hunter2' /up.php    # as written before 1.11
  ev $D2 4 unexpected_binary log 'proposed: 9a=b' /up.php
  ev $D2 3 command_exec log "proposed: $PROP" /cron.php
} > "$R/assign.log"
out=$(rules "$R/assign.log"); ub=$(sect "$out" unexpected_binary)
eq "rules: an assignment is not listed as a proposal" "$(printf '%s\n' "$ub" | awk '/top proposals:/ { on = 1; next } on && $1 == "1" { print $2 }' | tr '\n' ' ')" "convert 9a=b "
printf '%s\n' "$ub" | grep -q '^  log: 0  block: 0  proposed: 6  excepted: 0$'; check "rules: a line with an assignment is still counted" $?
printf '%s\n' "$ub" | grep -q '^    4 not listed: they start with a variable assignment, not with a program$'; check "rules: says how many proposals it left out" $?
printf '%s\n' "$out" | grep -qF "         1  $PROP"; check "rules: a Layer 3 proposal with '=' in it is still listed" $?
rules --json "$R/assign.log" | grep -qE 'MYSQL_PWD|_A1|hunter2'; [ $? -ne 0 ]; check "rules --json: no assignment among the proposals" $?

# bounded: distinct scripts per rule are capped
awk -v t="$D2" 'BEGIN { for (i = 1; i <= 2010; i++) printf "{\"action\":\"log\",\"layer\":3,\"reason\":\"r\",\"rule\":\"eval\",\"schema\":2,\"script\":\"/s/%d.php\",\"ts\":\"%d000\",\"uri\":\"/\"}\n", i, t }' > "$R/many.log"
out=$(rules "$R/many.log")
sect "$out" eval | grep -q '^  log: 2010 '; check "rules: every line past the cap is still counted for the rule" $?
sect "$out" eval | grep -q '(1995 more distinct, and 10 line(s) past the 2000-entry cap)'; check "rules: distinct scripts are capped at 2000 per rule, and it says so" $?

[ $fail -eq 0 ] && echo "all passed"
exit $fail
