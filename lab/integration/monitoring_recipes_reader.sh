#!/bin/sh
# In-container half of monitoring_recipes.sh: howdah-textfile against log
# rotation, partial lines, and what code running as the PHP user could write
# into the log, starting from real event lines in /in/events.log. Runs on
# Debian (dash, jq 1.6) and on Alpine (busybox).
# Arg: name of the system, for the output. Exit 1 if a check fails.
set -u
name=$1 fails=0
W=$(mktemp -d); L=$W/log/events.log
mkdir -p "$W/log" "$W/st" "$W/tf"
export HOWDAH_LOG="$L" HOWDAH_STATE_DIR="$W/st" HOWDAH_TEXTFILE_DIR="$W/tf" HOWDAH_DECOY_PATHS="/a.php /old-admin/login.php"
P=$W/tf/howdah.prom
check() { if [ "$2" = "$3" ]; then echo "PASS  reader/$name: $1 ($2)"; else echo "FAIL  reader/$name: $1: got $2, want $3"; fails=$((fails + 1)); fi; }
sum() { awk '/^howdah_events_total/ {n += $NF} END {print n + 0}' "$P"; }
metric() { awk -v m="$1" '$1 == m {print $2}' "$P"; }
run() { timeout 100 howdah-textfile || echo "exporter exit $?"; }
more() { sed -n "$1,$2p" /in/events.log >> "$L"; }
# made RULE LAYER URI: a whole event line that Howdah did not write
made() { printf '{"action":"log","client_ip":"192.0.2.1","layer":%s,"method":"GET","reason":"x","request_id":"1","rule":"%s","schema":2,"ts":"1798654772925","uri":"%s"}\n' "$2" "$1" "$3"; }

run; check "no log yet: zero series exist" "$(grep -c '^howdah_layer_events_total.* 0$' "$P")" 20
more 1 5; mv "$L" "$L.1"; more 6 10; run; run
check "first lines, rotated before the first look" "$(sum)" 10
run; check "nothing new: nothing added" "$(sum)" 10
printf '%s' "$(sed -n 11p /in/events.log)" >> "$L"; run
check "a half-written line waits" "$(sum)" 10
echo >> "$L"; run; check "and counts once when complete" "$(sum)" 11
# rename rotation, with lines the exporter has not seen in the old file
more 12 20; mv "$L" "$L.1"; more 21 25; run
check "rename: old rest and new file" "$(sum)" 25
more 26 27; mv "$L" "$L-$(date +%Y%m%d)"; run
check "rename, new file not there yet" "$(sum)" 27
more 28 30; run; check "new file appears" "$(sum)" 30
# copytruncate
cp "$L" "$L.1"; : > "$L"; more 31 40; run
check "copytruncate, new file already longer" "$(sum)" 40
check "no gap so far" "$(metric howdah_log_gaps_total)" 0
# a small limit per part: one run still reads everything
more 41 60; HOWDAH_MAX_BYTES=1500 run
check "many small parts in one run" "$(sum)" 60

# the PHP user removes lines, or cuts the log
sed -i 2d "$L"; run
check "a line removed from the middle: gap" "$(metric howdah_log_gaps_total)" 1
: > "$L"; run
check "the log emptied: gap" "$(metric howdah_log_gaps_total)" 2
more 1 2; run; rm -f "$L" "$L".1 "$L"-*; run
check "the log deleted: gap" "$(metric howdah_log_gaps_total)" 3
check "the time of the gap is there for the alert" "$([ "$(metric howdah_log_last_gap_timestamp_seconds)" -gt 1700000000 ] && echo yes)" yes

# invented rule names must not hide a real rule or a Layer 4 line
l4() { metric 'howdah_layer_events_total{layer="4",action="log"}'; }
before=$(l4)
i=0; while [ "$i" -lt 500 ]; do made "fake_$i" 4 /x.php; i=$((i + 1)); done >> "$L"
made upload_exec 4 /uploads/x.php >> "$L"; run
check "500 invented rules at layer 4 stay at layer 4" "$(($(l4) - before))" 501
check "in one series" "$(metric 'howdah_events_total{rule="unknown",action="log",layer="4"}')" 500
check "a real rule after them has its own series" "$(grep -c '^howdah_last_seen_timestamp_seconds{rule="upload_exec",action="log",layer="4"}' "$P")" 1
made upload_exec 1 /uploads/x.php >> "$L"; before=$(l4); run
check "a known rule keeps its layer, whatever the line says" "$(($(l4) - before))" 1
# the line above is as old as its ts, but was read now
check "an old line counts as seen now" "$(awk -v now="$(date +%s)" '/^howdah_last_seen.*upload_exec/ && now - $2 < 60' "$P" | wc -l | tr -d ' ')" 1

# decoy pages
before=$(l4); made upload_exec 4 /old-admin/login.php >> "$L"; run
check "a decoy visit is not Layer 4" "$(($(l4) - before)) $(metric 'howdah_layer_events_total{layer="decoy",action="log"}')" "0 1"
before=$(l4); { made unexpected_binary 4 /old-admin/login.php; made upload_exec 4 /old-admin/login.php/x; } >> "$L"; run
check "another rule or another path there is" "$(($(l4) - before))" 2

# text without a line break before a real event
bad=$(metric howdah_log_unreadable_lines_total); before=$(l4)
for p in '{' '{"action":"log","rule":"xxe","x":"' '{"a":[' '{}' '"'; do printf '%s' "$p"; made upload_exec 4 /uploads/real.php; done >> "$L"; run
check "an event with something stuck to its front counts" "$(($(l4) - before))" 5
check "and is reported (a lone quote is no harm)" "$(($(metric howdah_log_unreadable_lines_total) - bad))" 4
# the same text inside a string of a real event changes nothing
before=$(l4); { made xxe 3 '/{\"action\":\"log\",\"rule\":\"upload_exec\",\"layer\":4}'; } >> "$L"; run
check "text inside a string is not taken for an event" "$(($(l4) - before))" 0
# a part of 4 MiB without a line break that ends in the middle of an event
{ head -c 4194254 /dev/zero | tr '\0' x; made upload_exec 4 /uploads/real.php; } >> "$L"; run
check "an event across the end of an oversized part counts" "$(($(l4) - before))" 1
check "the time is there for the alert" "$([ "$(metric howdah_log_last_unreadable_timestamp_seconds)" -gt 1700000000 ] && echo yes)" yes

# hostile text
bad=$(metric howdah_log_unreadable_lines_total)
{ made 'x\"} 1\nevil_metric 1\n#' '"4\"}"' /; echo 'not json'; printf '[1,2]%0100d\n' 0; head -c 300 /dev/zero; echo; head -c 300 /dev/zero; made ssrf 3 /; } >> "$L"; run
check "no injected metric" "$(grep -c '^evil_metric' "$P")" 0
check "junk lines counted apart" "$(($(metric howdah_log_unreadable_lines_total) - bad))" 3
check "an event behind NUL bytes counts" "$(metric 'howdah_events_total{rule="ssrf",action="log",layer="3"}')" 1
made xxe 3 / | sed 's/1798654772925/9999999999999/' >> "$L"; run
check "no time in the future" "$(awk -v now="$(date +%s)" '/^howdah_last_event/ && $2 > now' "$P" | wc -l | tr -d ' ')" 0
check "state is private, metrics are readable" "$(stat -c %a "$W/st/textfile.json" "$P" | tr '\n' ' ')" "600 644 "

# 45,000 files that look like rotated ones, and the real log cut
seq 10000 55000 | sed "s|^|$L.|" | xargs touch
: > "$L"; g=$(metric howdah_log_gaps_total); before=$(l4); made php_write 4 / >> "$L"
s=$(date +%s); run; s=$(($(date +%s) - s))
check "45,000 planted names: event counted, gap reported" "$(($(l4) - before)) $(($(metric howdah_log_gaps_total) - g))" "1 1"
check "and it took under 10 s" "$([ "$s" -lt 10 ] && echo yes)" yes
rm -rf "$W/log"; mkdir "$W/log"

# floods: each run must end well before the unit's 100 s, and get through
flood() { # NAME COMMAND...
  what=$1; shift; "$@" | head -c 33554432 >> "$L"; echo >> "$L"; before=$(l4); made php_write 4 /flood.php >> "$L"
  n=0 worst=0
  while [ "$n" -lt 6 ]; do
    s=$(date +%s); run; s=$(($(date +%s) - s)); n=$((n + 1)); [ "$s" -le "$worst" ] || worst=$s
    [ "$(metric howdah_log_unread_bytes)" -gt 0 ] || break
  done
  if [ "$worst" -lt 50 ] && [ "$(($(l4) - before))" = 1 ]; then echo "PASS  reader/$name: 32 MiB of $what: the event after it is counted ($n run(s), slowest $worst s)"
  else echo "FAIL  reader/$name: 32 MiB of $what: $n runs, slowest $worst s, $(($(l4) - before)) counted"; fails=$((fails + 1)); fi
}
flood "empty lines" yes ""
flood "tiny JSON lines" yes '{"rule":"xxe"}'
flood "invented events" yes "$(made fake 1 /)"
[ "$fails" -eq 0 ]
