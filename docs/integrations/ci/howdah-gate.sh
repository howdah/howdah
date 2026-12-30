#!/bin/sh
# Run an application's own tests with Howdah loaded in log mode, then fail when
# Howdah logged a rule in a place that the committed baseline does not list.
#
#   howdah-gate.sh --baseline FILE [--root DIR] [--events FILE] [--update] -- COMMAND [ARG...]
#
#   --baseline FILE  the committed list of known "rule <tab> place" pairs
#   --root DIR       the application (default: the current directory)
#   --events FILE    keep a copy of the raw event lines here
#   --update         write the baseline instead of checking against it
#
# Exit: 0 nothing new, 1 something new, 2 Howdah or the setup did not work;
# if the tests fail, their own exit code.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
baseline=''; root=$PWD; keep=''; mode=check
while [ $# -gt 0 ]; do
  case "$1" in
    --baseline) baseline=${2:?}; shift 2 ;;
    --root) root=${2:?}; shift 2 ;;
    --events) keep=${2:?}; shift 2 ;;
    --update) mode=update; shift ;;
    --) shift; break ;;
    *) echo "howdah-gate: unknown option: $1" >&2; exit 2 ;;
  esac
done
[ -n "$baseline" ] && [ $# -gt 0 ] || { sed -n '5p' "$0" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# The tests may start a PHP server under another user, so it must reach the log.
chmod 755 "$work"; mkdir "$work/ini"; : > "$work/events.log"; chmod 666 "$work/events.log"
printf 'howdah.config = "%s"\nhowdah.log = "%s"\n' \
  "$here/howdah-ci.toml" "$work/events.log" > "$work/ini/zz-howdah-ci.ini"
# The empty first entry keeps PHP's own ini directory. Every php that the tests
# start inherits this, "php -S" included.
export PHP_INI_SCAN_DIR=":$work/ini"

# An empty log must mean "nothing happened", never "Howdah was not there".
if ! php --ri howdah 2>/dev/null | grep -q '^Config status => ok$'; then
  echo 'howdah-gate: Howdah is not loaded, or it cannot read howdah-ci.toml:' >&2
  php --ri howdah 2>&1 | grep -E 'not present|^Version|^Config status' >&2 || true
  exit 2
fi
php -r 'exec("true");'
if ! grep -q '"rule":"command_exec"' "$work/events.log"; then
  echo 'howdah-gate: a test event did not reach the log (is exec() disabled?)' >&2; exit 2
fi
: > "$work/events.log"

rc=0; "$@" || rc=$?
[ -z "$keep" ] || cp "$work/events.log" "$keep"
if [ "$rc" -ne 0 ]; then
  echo "howdah-gate: the tests failed (exit $rc); events not compared" >&2; exit "$rc"
fi
php "$here/howdah-gate.php" "$mode" "$baseline" "$root" "$work/events.log"
