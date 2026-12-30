#!/bin/sh
# In-container half of monitoring_recipes.sh: howdah-textfile against log
# rotation, partial lines and hostile lines, with real event lines from
# /in/events.log. Runs on Debian (dash) and on Alpine (busybox).
# Arg: name of the system, for the output. Exit 1 if a check fails.
set -u
name=$1 fails=0
W=$(mktemp -d); L=$W/log/events.log
mkdir -p "$W/log" "$W/st" "$W/tf"
export HOWDAH_LOG="$L" HOWDAH_STATE_DIR="$W/st" HOWDAH_TEXTFILE_DIR="$W/tf"
P=$W/tf/howdah.prom
check() { if [ "$2" = "$3" ]; then echo "PASS  reader/$name: $1 ($2)"; else echo "FAIL  reader/$name: $1: got $2, want $3"; fails=$((fails + 1)); fi; }
sum() { awk '/^howdah_events_total/ {n += $NF} END {print n + 0}' "$P"; }
metric() { awk -v m="$1" '$1 == m {print $2}' "$P"; }
run() { howdah-textfile || echo "exporter exit $?"; }
more() { sed -n "$1,$2p" /in/events.log >> "$L"; }

run; check "no log yet: zero series exist" "$(grep -c '^howdah_layer_events_total.* 0$' "$P")" 16
more 1 5; mv "$L" "$L.1"; more 6 10; run
check "first lines, rotated before the first look" "$(sum)" 10
run; check "nothing new: nothing added" "$(sum)" 10
printf '%s' "$(sed -n 11p /in/events.log)" >> "$L"; run
check "a half-written line waits" "$(sum)" 10
echo >> "$L"; run; check "and counts once when complete" "$(sum)" 11
# rename rotation, with lines the exporter has not seen in the old file
more 12 20; mv "$L" "$L.1"; more 21 25; run
check "rename: old rest and new file" "$(sum)" 25
more 26 27; mv "$L" "$L-20261230"; run
check "rename, new file not there yet" "$(sum)" 27
more 28 30; run; check "new file appears" "$(sum)" 30
# copytruncate
cp "$L" "$L.1"; : > "$L"; more 31 40; run
check "copytruncate, new file already longer" "$(sum)" 40
check "no gap so far" "$(metric howdah_log_gaps_total)" 0
# the old file was compressed before it was read to the end
more 41 42; run; more 43 43; gzip -c "$L" > "$L.2.gz"; rm "$L"; rm -f "$L".1 "$L"-*; more 44 50; run
check "old file gone: a gap is reported" "$(metric howdah_log_gaps_total)" 1
check "and the new file is counted" "$(sum)" 49
# a small limit per run catches up over several runs
more 51 60; i=0; while [ "$i" -lt 12 ]; do HOWDAH_MAX_BYTES=1500 howdah-textfile; i=$((i + 1)); done
check "a small read limit catches up" "$(sum)" 59
# hostile lines: 500 made-up rules, a label escape, a future time, junk
{ i=0; while [ "$i" -lt 500 ]; do echo "{\"rule\":\"fake_$i\",\"action\":\"log\",\"layer\":4,\"ts\":\"9999999999999\"}"; i=$((i + 1)); done
  printf '%s\n' '{"rule":"x\"} 1\nevil_metric 1\n#","action":"q\"","layer":"4","ts":1}'
  echo 'not json'; echo '[1,2]'; head -c 300 /dev/zero; echo; } >> "$L"
run
check "hostile lines are counted" "$(sum)" 560
check "at most 300 series, plus one for the overflow" "$([ "$(grep -c '^howdah_events_total' "$P")" -le 301 ] && echo yes)" yes
check "no injected metric" "$(grep -c '^evil_metric' "$P")" 0
check "junk lines counted apart" "$(metric howdah_log_unreadable_lines_total)" 3
check "no time in the future" "$(awk -v now="$(date +%s)" '/^howdah_last_event/ && $2 > now' "$P" | wc -l | tr -d ' ')" 0
[ "$fails" -eq 0 ]
