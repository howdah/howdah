#!/bin/sh
# In-container mod_php half of the body_gate lab (see body_gate.sh): Apache
# prefork with ONE child.
# Args: $1 cargo feature (php5|php7|php8); $2 results TSV.
set -u
FEATURE="$1"; RESULTS="$2"; SAPI=mod_php; APP=/var/www/html
. /src/lab/integration/body_gate_site.sh
CONFD=$(php -r 'echo PHP_CONFIG_FILE_SCAN_DIR;'); [ -z "$CONFD" ] && CONFD=/usr/local/etc/php/conf.d
mkdir -p "$CONFD"; INI=$CONFD/zz-howdah.ini

# NoDecode: without it Apache answers 404 itself to a path with %2f. It is not
# inherited from the main server, so it goes in the virtual host.
cat > /etc/apache2/sites-enabled/000-default.conf <<CONF
<VirtualHost *:80>
  DocumentRoot $APP
  ErrorLog /out/apache.err
  AllowEncodedSlashes NoDecode
  FallbackResource /index.php
</VirtualHost>
CONF
cat > /etc/apache2/conf-enabled/zz-body-gate.conf <<'CONF'
ServerName lab
KeepAlive On
KeepAliveTimeout 2
<IfModule mpm_prefork_module>
  StartServers 1
  MinSpareServers 1
  MaxSpareServers 1
  ServerLimit 1
  MaxRequestWorkers 1
  MaxConnectionsPerChild 0
</IfModule>
CONF
rm -f /etc/apache2/mods-enabled/mpm_prefork.conf
sed -i "s#^ErrorLog .*#ErrorLog /out/apache.err#" /etc/apache2/apache2.conf
: > /out/apache.err

# apache <set> <config> [ini line...]
apache() {
  _set=$1; _cfg=$2; shift 2
  write_ini "$_cfg" "$@"
  apache2ctl start 2>"$WORK/ap.err"
  wait_up 80; rows "$_set" 80
  apache2ctl stop 2>/dev/null; wait_down 80
}
apache block block
apache no-post-reading block enable_post_data_reading=0
apache observe observe
apache off off
apache detect detect
if [ "$FEATURE" = php5 ]; then apache raw-post-data block always_populate_raw_post_data=1; fi
case "$PHPVER" in 8.3.*)
  other_ext replaces; other_ext chains -DCHAIN
  apache hook-replaced no-gate "extension=$WORK/replaces.so"
  apache hook-chained block "extension=$WORK/chains.so"
  FIRST="extension=$WORK/replaces.so"; apache loaded-before block; FIRST=""
  apache graceful default
  apache graceful-replaced default "extension=$WORK/replaces.so"
esac
if grep -q 'panic' "$WORK/php.err" /out/apache.err; then record no-panic FAIL "a panic was caught"; else record no-panic PASS "no panic note in any log"; fi
if grep -qE 'exit signal' /out/apache.err; then record no-crash FAIL "$(grep 'exit signal' /out/apache.err | head -1)"; else record no-crash PASS "no Apache child died from a signal"; fi
