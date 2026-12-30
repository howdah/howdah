# Metrics, alerts and copies of the log

Howdah writes one JSON line per event ([schema](../log-schema.md)). These
recipes answer four questions with it: how much is happening, is something new
happening, is Howdah still working, and is there a copy an intruder cannot edit.

| Recipe | Use it when |
|---|---|
| [Prometheus](#prometheus-counters-and-alerts) | you run Prometheus and node_exporter |
| [Heartbeat](#heartbeat-proof-that-silence-is-real) | always, if you can: a quiet log and a broken log look the same |
| [Grafana](#grafana-dashboard) | you use the Prometheus recipe |
| [Chat and push](#chat-and-push-messages) | you have no Prometheus and want a message on your phone or in a channel |
| [Vector](#vector-one-log-three-destinations) | you want the lines off the host, or in more than one place |
| [auditd or Falco](#idea-join-with-a-kernel-sensor-not-tested) | an idea, not tested |

Everything here only reads the log and sends information. Nothing blocks or
bans anybody, so a wrong alert costs only attention. That makes these recipes
a good first step while Howdah is in log-only mode.

`lab/integration/monitoring_recipes.sh` runs the files below in the real tools
with lines that Howdah 1.11.0 (PHP 8.3) wrote: Prometheus 3.17.0,
node_exporter 1.13.1, Grafana 13.4.1, ntfy 2.41.0 and Vector 0.64.0. The
scripts ran on Debian 12 (dash, jq 1.6); the counter script also on Alpine 3.21
(busybox). The systemd units were only checked with `systemd-analyze verify`:
the lab starts the scripts itself. Vector runs from its Debian package, with the
command and environment file of its unit, but not under systemd. Not tested: RHEL and
its relatives, where the PHP user, the group `adm`, the directories and SELinux differ.

## Before you start: a user that may read the log

The PHP user can write the event log, so the tools that watch it run as a
different user:

```sh
sudo useradd -r -G adm howdah-monitor
sudo install -d -m 2750 -o www-data -g adm /var/log/howdah
```

The `2` in `2750` makes new files in that directory belong to the group `adm`.
Without it, a log file that PHP creates itself belongs to PHP's own group, and
`howdah-monitor` cannot read it. In logrotate use `create 0640 www-data adm`
and `delaycompress`, as in [config.md](../config.md#file-destination). An event
file that already exists keeps its old group: `sudo chgrp adm` it once.

The scripts need `jq` and `curl`. They read a file, so use
`[log] destination = "file"`, the default.

## Prometheus: counters and alerts

Files, in [`prometheus/`](prometheus/): `howdah-newlines`, `howdah-events.jq`, `howdah-textfile`,
`howdah-alerts.yml`, its tests, and the systemd units.

Once a minute, `howdah-textfile` reads the new lines, adds them to counters it
keeps in a state file, and writes `howdah.prom` for node_exporter's textfile
collector.

We chose the textfile collector over a log-to-metric daemon because it adds no
service and no open port, and because the counters live on disk. They do not
go back to zero when the log is rotated or a program restarts. Do not build
these numbers from the output of `howdah-check rules`: it counts what is in
the files now, so its numbers fall when an old file is deleted. It is the right
tool for a look by hand.

### Install

```sh
cd docs/integrations/prometheus
sudo install -m 0755 howdah-newlines howdah-textfile /usr/local/bin/
sudo install -D -m 0644 howdah-events.jq /usr/local/share/howdah-monitor/howdah-events.jq
sudo chgrp howdah-monitor /var/lib/prometheus/node-exporter
sudo chmod g+w /var/lib/prometheus/node-exporter
sudo cp howdah-textfile.service howdah-textfile.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now howdah-textfile.timer
```

`/var/lib/prometheus/node-exporter` is the directory Debian's package uses. On
other systems, start node_exporter with `--collector.textfile.directory` and
put the same path in both units.

On the Prometheus server, add `howdah-alerts.yml` to `rule_files`, and check it:

```sh
promtool check rules howdah-alerts.yml
promtool test rules howdah-alerts.test.yml
```

### The metrics

| Metric | Labels | Meaning |
|---|---|---|
| `howdah_events_total` | `rule`, `action`, `layer` | events since the exporter was installed |
| `howdah_last_event_timestamp_seconds` | `rule`, `action`, `layer` | time of the newest event |
| `howdah_last_seen_timestamp_seconds` | `rule`, `action`, `layer` | when the exporter last read such an event |
| `howdah_layer_events_total` | `layer`, `action` | the same events without `self_test`; every series exists from zero |
| `howdah_log_gaps_total`, `howdah_log_last_gap_timestamp_seconds` | | how often, and when last, the log was cut, deleted or edited |
| `howdah_log_unread_bytes` | | what one run could not finish; normally 0 |
| `howdah_log_unreadable_lines_total`, `howdah_log_last_unreadable_timestamp_seconds` | | how many lines were not clean Howdah events, and when the last one was read |
| `howdah_textfile_last_run_timestamp_seconds` | | when these numbers were updated |

From a lab run:

```
howdah_events_total{rule="command_exec",action="log",layer="3"} 4
howdah_events_total{rule="max_input_vars",action="block",layer="1"} 3
howdah_events_total{rule="sql_injection",action="log",layer="2"} 150
howdah_events_total{rule="unexpected_binary",action="log",layer="4"} 3
```

- `action` is `block`, `log`, `excepted` or `proposed`. `proposed` is a `log`
  line from an observe mode, counted apart as `howdah-check rules` does.
- There is no address, path or reason in any label. An address would make one
  series per visitor, and it is personal data.
- Two counters, because `increase()` does not see the first event of a series
  that did not exist before. Use the layer counter for rates and sums.
- The PHP user can write what it likes into the log. So the exporter knows the rule
  names of [log-schema.md](../log-schema.md) and their layers. Any other name
  becomes `rule="unknown"` and keeps its action and layer. After a Howdah update
  that adds rules, update `howdah-events.jq` too. A time in the future becomes the
  present.
- `layer` is `1` to `4`, or `decoy` (below).

### Decoy pages

The [decoy page](smarter-bans.md#3-a-decoy-page) we recommend is answered by nginx. It
writes no Howdah event, and you need nothing from this section.

An older or home-made decoy in PHP, one that runs from a `deny_exec_dirs` directory,
writes a Layer 4 `upload_exec` line for every visitor. So anybody could set off the most
serious alert, or bury a real one under it. Better replace it with the nginx one. Until
then, tell the scripts the exact `uri` values of your decoys, with spaces between them, in `howdah-textfile.service` and in `notify.env`:

```
Environment="HOWDAH_DECOY_PATHS=/old-admin/login.php"
```

Those lines then count as `layer="decoy"`. Only `upload_exec` at exactly that
path does: if an intruder replaces the decoy with a real shell, what the shell does
is still Layer 4. So is a longer path such as `/old-admin/login.php/x.php`.

**Never list a page that your site uses.** `HOWDAH_DECOY_PATHS=/index.php` would hide
every `upload_exec` that goes through `/index.php`, which on many sites is every
request. The match does not look at the host name: if several sites share one log, the
path is a decoy on all of them.

### The alerts

| Alert | Fires when |
|---|---|
| `HowdahAfterBreachEvent` | the exporter read any Layer 4 line in the last hour, also in log-only mode. One alert per rule |
| `HowdahRuleFirstInDays` | a rule had an event in the last hour and none in the 7 days before |
| `HowdahUnknownRule` | there was a rule name the exporter does not know: a newer Howdah, or invented lines |
| `HowdahLogGap` | the log was cut, deleted or edited |
| `HowdahLogForeignLines` | the log has lines that are not events, or an event with text containing `{` stuck to its front. Only Howdah should write there |
| `HowdahLogBehind` | the exporter has not caught up with the log for 5 minutes |
| `HowdahBurst` | there were more than 100 events in 5 minutes. Set the number to fit your traffic |
| `HowdahSilent` | the heartbeat has not worked for 20 minutes |
| `HowdahMetricsStale` | the numbers are more than 10 minutes old, or a host that had them has them no longer |

`HowdahRuleFirstInDays` works best on a site where most rules are quiet. It
often means a deployment brought new code, and sometimes that somebody found a
way in. It needs one hour of data, not seven days.

Layer 4 is quiet until you configure it. Set at least
`deny_exec_dirs` to your upload directories
([config.md](../config.md#behavior--layer-4-after-breach-behaviour-log-only-by-default-plus-two-enforced-file-guards)).

The Layer 4 alert depends on when the line was read, not on when it was written, so
it also comes when the exporter was down for a while. If Prometheus itself was down
for more than an hour, look at the dashboard.

The lab saw `HowdahAfterBreachEvent`, `HowdahBurst` and `HowdahLogGap` fire in a
running Prometheus. The others are covered by the `promtool` tests. Sending the
alerts on (Alertmanager) is not tested here.

### Limits

- If the log is rotated more than once between two runs, lines are missed. If the old
  file is compressed at once (no `delaycompress`), `HowdahLogGap` can fire although
  nobody touched the log.
- If the log was empty when a run started, and it is filled and rotated during that same
  run, those lines can be lost without a gap.
- The PHP user can plant a huge `events.log.1`. The scripts may then read that file for
  hours before they come back to the real log. `HowdahLogBehind` fires meanwhile.
- The old file is looked for as `events.log.1` to `.7` and as `events.log-YYYYMMDD` of the
  last seven days, logrotate's own names. With other names, every rotation looks like a
  gap.
- After a gap the log is read again from its start, so some events count twice.
- Code that runs as the PHP user can still hide things: it can stop Howdah from
  writing, or change old text to other text of the same length. The exporter
  notices missing or moved text, not every edit. A line that is added and cut off again
  between two runs leaves no gap.
- The log is read in parts of 4 MiB, and each part is saved. One run stops after about
  25 seconds and the next goes on. In the lab, 32 MiB of junk lines took one run.
- Undo: take `howdah-alerts.yml` out of `rule_files` and reload Prometheus, or
  `HowdahMetricsStale` fires for up to a day. Then
  `systemctl disable --now howdah-textfile.timer` and delete `howdah.prom` and
  `/var/lib/howdah-monitor/textfile.json`. The heartbeat uses the same directory, so
  delete the directory only if you remove both. Deleting the state sets the counters
  back to what is in the log now.

## Heartbeat: proof that silence is real

An empty security log can mean "nothing happened". It can also mean that a PHP
upgrade dropped the extension, that the config was rejected, or that the disk is full.

`howdah-heartbeat` finds out every five minutes. It runs `howdah-check web`,
which sends Howdah's harmless self-test marker through your web server. It
takes the request id from the answer and looks for the line with that id in the
event log. So it tests the whole way: web server, PHP, Howdah, log file.

```sh
sudo install -m 0755 docs/integrations/prometheus/howdah-heartbeat tools/howdah-check /usr/local/bin/
sudo cp docs/integrations/prometheus/howdah-heartbeat.service \
        docs/integrations/prometheus/howdah-heartbeat.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl edit --full howdah-heartbeat.service    # if your URL is another one
sudo systemctl enable --now howdah-heartbeat.timer
```

Copy [`howdah-check.php`](prometheus/howdah-check.php), a page that does nothing, into
your document root. The default URL is `http://127.0.0.1/howdah-check.php`. If
`127.0.0.1` leads to another site, change the URL. If you use the
[body gate](../config.md#body_gate--which-paths-may-receive-uploads-off-by-default),
add `"/howdah-check.php"` to `multipart_paths`: the self-test marker is a multipart
form, and the gate refuses it anywhere else. The
[strict settings for an incident](incident-response.md) already list it. If you use other PHP
pools or versions on the host, each needs its own heartbeat: this one speaks
only for the pool that answered.

What it prints when all is well, when the page does not reach PHP, and when
Howdah works but the log cannot be written:

```
heartbeat ok: request 15670d7ac6b49ecc6 is in the log

heartbeat FAILED: Howdah did not answer the self-test at http://nginx/static
selftest marker:   NOT flagged (HTTP 200): Howdah is not active in this web SAPI (or mode=off)

heartbeat FAILED: Howdah answered request 52b5b7ed2c4bb74609, but no line with that id is in /var/log/howdah/events.log
```

It exports `howdah_heartbeat_web_ok`, `howdah_heartbeat_log_ok` and
`howdah_heartbeat_last_success_timestamp_seconds`. The age is
`time() - howdah_heartbeat_last_success_timestamp_seconds`. We export the time
and not the age, because an age in a file stops growing when the script stops.

Without Prometheus, set `Environment=HOWDAH_TEXTFILE_DIR=` (empty) in
`howdah-heartbeat.service`. Then it writes no metrics, and the exit status tells the
result: 1 marks the unit as failed.

**Do not put a plain `howdah-check web` in a timer.** Its second request goes
one part over the limit on purpose, and Howdah logs it as a `max_parts` block.
Three of those within ten minutes are enough for the
[fail2ban jail](README.md#fail2ban) to ban the sender, unless it is on the
ignore list. The heartbeat sets `HOWDAH_CHECK_PARTS=1`, which makes the second
request an ordinary one. The lab checks that a heartbeat adds one `self_test`
line and no block line.

Limit: the heartbeat proves that the chain works, not that nobody touched the
log. Code that runs as the PHP user can delete other lines and leave these in.
A copy on another host helps against that ([Vector](#vector-one-log-three-destinations)).
The heartbeat lines travel there too, so the other side can also notice when
they stop.

Undo: `systemctl disable --now howdah-heartbeat.timer`, then delete
`howdah_heartbeat.prom`, `/var/lib/howdah-monitor/heartbeat.last` and `howdah-check.php`.
Take `/howdah-check.php` out of `multipart_paths`. If you keep the alert rules,
`HowdahMetricsStale` can fire for up to a day after this.

## Grafana dashboard

[`grafana/howdah-dashboard.json`](grafana/howdah-dashboard.json) shows the age
of the oldest heartbeat, Layer 4 events, blocked and logged events, events per
minute by layer and by action, and a table of rules with the newest event of
each. Choose the host at the top.

Import it by hand (Dashboards, New, Import), or use provisioning:

```sh
cd docs/integrations/grafana
sudo cp provisioning/dashboards/howdah.yaml /etc/grafana/provisioning/dashboards/
sudo install -D -m 0644 howdah-dashboard.json /var/lib/grafana/dashboards/howdah/howdah-dashboard.json
sudo systemctl restart grafana-server
```

`provisioning/datasources/howdah.yaml` is for a Grafana that has no Prometheus
data source yet. Set `timeInterval` to your scrape interval.

The lab loads all of this into Grafana and sends every panel's query through
Grafana's API. For the event lines themselves, use the
[Loki recipe](README.md#loki); the dashboard has only numbers.

Undo: delete the two `howdah.yaml` files under `/etc/grafana/provisioning/` and
`/var/lib/grafana/dashboards/howdah/`, then restart Grafana. If you imported the dashboard
by hand, delete it in Grafana.

## Chat and push messages

[`notify/howdah-notify`](notify/howdah-notify) reads the new lines every minute
and sends a summary to [ntfy](https://ntfy.sh) or to a chat webhook that takes
`{"text": "..."}`. The lab tested a real ntfy server and a local stand-in for
the webhook, not a commercial chat service.

It counts every `block`, Layer 3 `log` lines, every Layer 4 line, rule names it does
not know, and visits to [decoy pages](#decoy-pages) as a group of their own. It ignores
Layer 1 and 2 `log` lines, Layer 3 proposals and `excepted` lines.

After the first message it sends at most one per ten minutes
(`HOWDAH_NOTIFY_INTERVAL`) and adds up what happens in between. A Layer 4 event
or a problem with the log does not wait behind a message about something else. So
there are at most two messages in ten minutes.

If there is no answer, or the answer is HTTP 408, 425, 429 or 5xx, the next run tries
again. Every other answer that is not 2xx counts as a refusal, a redirect (3xx) too. Then a
short message with two numbers and nothing else from the log goes out instead:

```
Howdah on web1: 12 events, 3 of them Layer 4. The summary was refused (HTTP 400). Look at the event log.
```

If that is refused too, the address, the topic or the token is wrong, and every run tries
again. A chat server that takes a message but answers only after 10 seconds gets the same
message again every minute.

A summary is at most 3500 bytes, because ntfy takes 4096. Slack cuts a text only after
40,000 characters. Layer 4 stands first, then rule names that `howdah-notify` does not
know, then the rest. If not everything fits, one line for each Layer 4 rule comes before
any path, and "(shortened)" at the end shows that lines were left out.

That rule has a limit: right after a message with a Layer 4 event, a second Layer 4
event waits up to ten minutes too. A decoy page that you did not list in
`HOWDAH_DECOY_PATHS` lets any visitor cause that wait. In the next message, a path or a
script that no message has named before comes first in its rule and is marked "new". A
rule shows four places. If more new ones are waiting, the top of the message says
`NOT SHOWN: 13 new places`: somebody who makes many new places can still push a real one out
of the text, so then look at the log.

You also get a message when the log was cut, deleted or edited, when it has lines that do
not come from Howdah, when it cannot be read (at once, then every hour), and when it grows
faster than it can be read. If the
timer itself stops, there is no message: only the Prometheus alerts and the
[heartbeat](#heartbeat-proof-that-silence-is-real) notice that.

```sh
cd docs/integrations
sudo install -m 0755 prometheus/howdah-newlines notify/howdah-notify /usr/local/bin/
sudo install -D -m 0644 prometheus/howdah-events.jq /usr/local/share/howdah-monitor/howdah-events.jq
sudo install -D -m 0600 notify/howdah-notify.env /etc/howdah/notify.env
sudoedit /etc/howdah/notify.env
sudo cp notify/howdah-notify.service notify/howdah-notify.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now howdah-notify.timer
```

The first run sends nothing: it starts at the end of the log. A message from
the lab:

```
Howdah on web1: 16 events
upload_exec (layer 4, log): 3x from 2 address(es)
  `/uploads/x.php` 2x, file d1fb24ad, new
  `/uploads/??channel????here???b?.php` 1x, file d1fb24ad, new
unexpected_binary (layer 4, log): 3x from 2 address(es)
  `/uploads/x.php` 2x, file d1fb24ad, new
  `/uploads/??channel????here???b?.php` 1x, file d1fb24ad, new
command_exec (layer 3, log): 4x from 3 address(es)
  `/uploads/x.php` 2x
  `/report.php` 1x
  `/uploads/??channel????here???b?.php` 1x
max_input_vars (layer 1, block): 3x from 1 address(es)
  `/index.php` 3x
multipart_not_allowed (layer 1, block): 2x from 1 address(es)
  `/index.php` 2x
upload_exec (layer decoy, log): 1x from 1 address(es)
  `/old-admin/login.php` 1x, file 00aba392, new
```

`file` is the start of the script's SHA-256. The strange path is on purpose. The lab uploaded a file whose name contains
`<!channel>` and `@here`, which in some chat tools would call everybody. An attacker
chooses such names. Only letters, digits and `/ _ . -` are kept, and everything
else becomes `?`. Addresses are counted, not sent, because the
chat service is usually somebody else's computer.

- This is a log reader, not a `[log] exec` program. The hook runs as the PHP
  user, once per event, and would need your webhook's secret where PHP can
  read it.
- On a public ntfy server, anybody who knows the topic name can read it.
  Use your own server or access control (`HOWDAH_NOTIFY_TOKEN`).
- If you run Prometheus, use its alerts and Alertmanager instead of this.
- Two destinations need two units, each with its own
  `HOWDAH_NOTIFY_STATE_DIR` and settings.
- Undo: `systemctl disable --now howdah-notify.timer`, then delete
  `/etc/howdah/notify.env` and `/var/lib/howdah-notify`.

## Vector: one log, three destinations

The PHP user can edit the event file. After a breach, the copy to trust is one
on another host that the web server can add to but not change. If the web
server is allowed to delete lines there, the copy proves nothing.

[`vector/howdah.yaml`](vector/howdah.yaml) reads the file once and sends:

| Destination | Gets | If it is down |
|---|---|---|
| `archive` | every line up to 65,536 bytes, unchanged, also lines that are not valid events | lines wait on disk, up to 512 MB; after that Vector stops reading, for all three, until it is back |
| `alerts` | Layer 3 and 4 and unknown rules, without `excepted`, at most 10 a minute per group | up to 500 events wait in memory, newer ones are dropped |
| `statistics` | every event, only `ts`, `layer`, `rule` (or `unknown`, or `decoy`), `action`, `version` and a hash of the address | up to 5000 events wait in memory, newer ones are dropped |

A line in `statistics`:

```json
{"action":"log","client":"becdac3e9d301f6e49b39e55f91a882569abd34577aebfec3abca1ac76b67dad","layer":4,"rule":"unexpected_binary","ts":"1798654880374","version":"1.11.0"}
```

You can still count different visitors, but not see who they are. The hash
needs a key (HMAC): without one, anybody can hash all four billion IPv4
addresses and look yours up. Whoever has the key can still do that, so this is
pseudonymous data, not anonymous data. Change the key from time to time. To
drop the address completely, remove `"client": client` from the `no_address`
step. The path and the reason are left out because a path can hold personal data.

A group is the rule. All rule names that are not in the list in the file share one
group, so invented names cannot get around the limit, and decoy visits have a group
too: put their `uri` values into `decoys = []`. Lines over the limit are only in the
archive.

Install Vector and copy the file to `/etc/vector/howdah.yaml`. Change the three `uri`
values and create the key as the first lines of the file say. The Debian package puts
the user `vector` into the group `adm`, so it can read the log.

The packaged service reads only `/etc/vector/vector.yaml`. Tell it to read this
file instead (if you already have a `vector.yaml` of your own, list both, with a comma
between them; that form was only checked with `vector validate`):

```sh
echo VECTOR_CONFIG=/etc/vector/howdah.yaml | sudo tee -a /etc/default/vector
sudo -u vector vector validate /etc/vector/howdah.yaml
sudo systemctl restart vector
```

Then make sure that a line arrives. Run `howdah-heartbeat`, or
`howdah-check web` with your URL, and look for the `self_test` line in the archive.

The lab changes only the three addresses and the decoy list. It checks that the archive has
exactly the lines of the log, across a logrotate run and across a few seconds
in which the archive answers with errors. TLS and logins at the destinations
are not tested. Vector may send a batch twice after a failure, so an archive
can hold the same line two times.

Vector drops a line over 65,536 bytes. So code running as the PHP user can hide one event
from it by writing that much text without a line break just before. The exporter and
`howdah-notify` still find the event. They report the foreign text only if it contains a
`{`: they skip any other text in front of an event, as they do with a syslog prefix.

Undo: remove the `VECTOR_CONFIG` line from `/etc/default/vector` first, or Vector will not
start again. Then delete `/etc/vector/howdah.yaml` and `/etc/vector/secrets/howdah_ip_key`,
and restart Vector, or stop it if you use it for nothing else. Nothing on the Howdah side
changes.

## Idea: join with a kernel sensor (not tested)

Howdah knows which PHP function and which script started a program. The kernel
knows which program really ran, and what that program did next. Each fills the
other's gap, and code that has taken over PHP can edit Howdah's log file but
not, without root, the audit log.

**What we tested:** the two views share a key. With
`[log] destination = "syslog"`, the number in the syslog tag is the process id
of the PHP worker. A program that worker starts has it as its parent. The
lab let PHP run `echo parent=$PPID` and got:

```
parent=9
<133>Dec 30 18:21:34 howdah[9]: {"action":"log","client_ip":"","layer":3,"method":"","reason":"non-allowlisted command via system","request_id":"123da9aa3c0c8d2a8","rule":"command_exec","schema":2,"ts":"1798654894424","uri":"","version":"1.11.0"}
```

The JSON line itself has no process id, so this works only with syslog.

**What we did not test**, because a container cannot run its own audit daemon.
From the [auditctl](https://man7.org/linux/man-pages/man8/auditctl.8.html) and
[ausearch](https://man7.org/linux/man-pages/man8/ausearch.8.html) manual pages:
a rule on the exit list can match a system call (`-S`) and a user (`-F uid=`)
and give the records a key (`-k`), and `ausearch -pp` finds records by parent
process id. So a rule for `execve` by the PHP user, plus the number from the
syslog tag, should find the matching records. The manual warns that too many
system call rules hurt performance.

[Falco's fields](https://falco.org/docs/reference/rules/supported-fields/)
include `proc.ppid` ("the pid of the parent of the process generating the
event") and `proc.pvpid`, the same as seen from inside the container. In a
container, Howdah logs the inside number, so `proc.pvpid` is the one to compare.

Process ids are reused, so always compare the time as well. An interesting
result is a program that the kernel saw and Howdah did not.
