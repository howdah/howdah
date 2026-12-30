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
the lab starts the scripts itself.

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

Files, in [`prometheus/`](prometheus/): `howdah-newlines`, `howdah-textfile`,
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
| `howdah_layer_events_total` | `layer`, `action` | the same events without `self_test`; every series exists from zero |
| `howdah_log_gaps_total` | | times the reader lost its place, so events may be missing |
| `howdah_log_unreadable_lines_total` | | lines that are not Howdah events |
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
- The PHP user can write what it likes into the log. A rule name must look
  like one, the other labels come from a fixed list, there are at most 301
  series, and a time in the future becomes the present.

### The alerts

| Alert | Fires when |
|---|---|
| `HowdahAfterBreachEvent` | there is any Layer 4 line, also in log-only mode, for 15 minutes. One alert per rule |
| `HowdahRuleFirstInDays` | a rule had an event in the last hour and none in the 7 days before |
| `HowdahBurst` | there were more than 100 events in 5 minutes. Set the number to fit your traffic |
| `HowdahSilent` | the heartbeat has not worked for 20 minutes |
| `HowdahMetricsStale` | the numbers are more than 10 minutes old, or a host that had them has them no longer |

`HowdahRuleFirstInDays` works best on a site where most rules are quiet. It
often means a deployment brought new code, and sometimes that somebody found a
way in. It needs one hour of data, not seven days.

Layer 4 is quiet until you configure it. Set at least
`deny_exec_dirs` to your upload directories
([config.md](../config.md#behavior--layer-4-after-breach-behaviour-log-only-by-default-plus-two-enforced-file-guards)).

The lab saw `HowdahAfterBreachEvent` and `HowdahBurst` fire in a running
Prometheus. The other three are covered by the `promtool` tests. Sending the
alerts on (Alertmanager) is not tested here.

### Limits

- If the log is rotated more than once between two runs, or the old file is
  compressed at once, lines are missed. The second case usually raises
  `howdah_log_gaps_total`.
- One run reads at most 32 MiB; the rest waits for the next run.
- Undo: `systemctl disable --now howdah-textfile.timer`, then delete
  `howdah.prom` and `/var/lib/howdah-monitor`. Deleting the state sets the
  counters back to what is in the log now.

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
sudo systemctl edit --full howdah-heartbeat.service    # set HOWDAH_HEARTBEAT_URL
sudo systemctl enable --now howdah-heartbeat.timer
```

The URL must be a page on this host that PHP answers. If you use other PHP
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
Without Prometheus, use the exit status: 1 marks the unit as failed.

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

## Chat and push messages

[`notify/howdah-notify`](notify/howdah-notify) reads the new lines every minute
and sends a summary to [ntfy](https://ntfy.sh) or to a chat webhook that takes
`{"text": "..."}`. The lab tested a real ntfy server and a local stand-in for
the webhook, not a commercial chat service.

It counts every `block`, Layer 3 `log` lines and every Layer 4 line. It ignores
Layer 1 and 2 `log` lines, Layer 3 proposals and `excepted` lines.

After the first message it sends at most one per ten minutes
(`HOWDAH_NOTIFY_INTERVAL`) and adds up what happens in between. A Layer 4 event
does not wait behind a message about something else, so nobody can hold it back
with noise. That makes two messages per ten minutes the maximum, whatever an
attacker sends. A failed send is tried again.

```sh
cd docs/integrations
sudo install -m 0755 prometheus/howdah-newlines notify/howdah-notify /usr/local/bin/
sudo install -D -m 0600 notify/howdah-notify.env /etc/howdah/notify.env
sudoedit /etc/howdah/notify.env
sudo cp notify/howdah-notify.service notify/howdah-notify.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now howdah-notify.timer
```

The first run sends nothing: it starts at the end of the log. A message from
the lab:

```
Howdah on web1: 13 events
upload_exec (layer 4, log): 3x from 2 address(es), first path `/uploads/??channel????here???b?.php`
unexpected_binary (layer 4, log): 3x from 2 address(es), first path `/uploads/??channel????here???b?.php`
command_exec (layer 3, log): 4x from 3 address(es), first path `/report.php`
max_input_vars (layer 1, block): 3x from 1 address(es), first path `/index.php`
```

The strange path is on purpose. The lab uploaded a file whose name contains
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
| `archive` | every line, unchanged, also lines that are not valid events | lines wait on disk, up to 512 MB; after that Vector stops reading, for all three, until it is back |
| `alerts` | Layer 3 and 4 without `excepted`, at most 10 a minute per rule | up to 500 events wait in memory, newer ones are dropped |
| `statistics` | every event, only `ts`, `layer`, `rule`, `action`, `version` and a hash of the address | up to 5000 events wait in memory, newer ones are dropped |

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

Install Vector, copy the file to `/etc/vector/`, change the three `uri` values,
and create the key as the first lines of the file say. Vector's user must be
able to read the log (`sudo usermod -aG adm vector`). Then:

```sh
sudo -u vector vector validate /etc/vector/howdah.yaml
```

The lab changes only the three addresses. It checks that the archive has
exactly the lines of the log, across a logrotate run and across a few seconds
in which the archive answers with errors. TLS and logins at the destinations
are not tested. Vector may send a batch twice after a failure, so an archive
can hold the same line two times.

Undo: stop Vector and remove the file. Nothing on the Howdah side changes.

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
