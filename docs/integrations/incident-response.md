# After something looks wrong: use the events

You got an alert, or `howdah-check rules` shows an `upload_exec` line. These three
recipes help with the next hour:

1. [Was this file ours, and was it changed?](#1-was-this-file-ours-and-was-it-changed)
2. [From one event to evidence, and a quarantine command](#2-from-one-event-to-evidence)
3. [Shields up: a stricter config for a set time](#3-shields-up)

None of them moves or deletes a site file by itself.

**Do not trust the log too much.** The PHP worker user writes it. After a break-in, the
attacker may be that user, and can add, change or remove lines. If you ship the lines to
another host, use that copy. Everything in a line can be chosen by an attacker; the
scripts here pass values on only as data and replace unusual characters when they print
them. Run them as root or as your own user, never as the PHP user.

Recipes 1 and 2 need `jq`. Recipe 1 needs `script_sha256` in the events: Howdah 1.8 or
later, and `[behavior] script_identity` not switched off.

## 1. Was this file ours, and was it changed?

A Layer 4 event has the SHA-256 of the script it is about. If you made a list of digests
at deploy time, you can compare.

**File:** [`incident/howdah-manifest.sh`](incident/howdah-manifest.sh)

At every deploy, before the site gets traffic:

```sh
howdah-manifest.sh make /var/www/site > site-2026-12-30.manifest
```

Keep the list where the web server cannot write, best on another machine. Later:

```sh
howdah-manifest.sh check site-2026-12-30.manifest /var/www/site /var/log/howdah/events.log
```

From the lab. The site has a `lib/locale.php` that sets an environment variable. After the
first requests somebody edited it, and a new PHP file appeared in `uploads`:

```
CHANGED    risky_env         log       1 event(s)  054cc8f195bb  ./lib/locale.php
NOT OURS   upload_exec       log       1 event(s)  53ba96691ff0  ./uploads/it's a note.php
OURS       risky_env         log       3 event(s)  74c67768e5ff  ./lib/locale.php
```

| Word | Meaning |
|---|---|
| `OURS` | The digest is in the list: at that moment the file was as you deployed it. |
| `CHANGED` | The path is in the list, with another digest. |
| `NOT OURS` | The file is there now, and its path is not in the list. |
| `GONE` | Not in the list, and no file has that digest now. It was removed, or changed again. |
| `NO DIGEST` | The event has none, for example for code in `eval()` or a file over 4 MiB. |

`lib/locale.php` is there twice because the events are from before and after the edit.
So you also learn when it changed: look at the times of those lines. The exit code is 1
if any digest is not in the list.

**Limits.** It looks only at files that caused a Layer 4 event. Use `diff` on two manifests
to see every changed file. `OURS` does not mean harmless: your own code can have a hole.
Files that the application writes itself, such as compiled templates, are `NOT OURS`.
**Undo:** nothing to undo, it only reads.

## 2. From one event to evidence

`upload_exec` means that a PHP file ran, or was about to run, from a directory that
should only hold uploads. It needs `[behavior] deny_exec_dirs`
([config.md](../config.md#behavior--layer-4-after-breach-behaviour-log-only-by-default-plus-two-enforced-file-guards)).

**File:** [`incident/howdah-evidence.sh`](incident/howdah-evidence.sh). Give it the
`request_id` of the event:

```sh
howdah-evidence.sh --request-id 1a2d239820e2f06bc --docroot /var/www/site \
  --upload-dir uploads --quarantine /root/quarantine --out /root/case1 \
  /var/log/howdah/events.log
```

It does this, and stops:

1. Copies all lines of that request, and all lines of the same address within 24 hours,
   to a new folder.
2. Runs [`howdah-check scan`](../scan.md), which only reads, and keeps the report.
3. Looks for the file in the upload directory that has the digest of the event.
4. Shows the `howdah-check quarantine` dry run and prints the command for a person.

The real output in the lab. A PHP file that prints a few words stands in for the upload:

```
Same request (2 line(s)):
2026-12-30T18:19:42Z  log  upload_exec  GET  /uploads/it's a note.php
2026-12-30T18:19:42Z  log  status_injection  GET  /uploads/it's a note.php
Same address, 24 hours around it (4 line(s), first 20):
2026-12-30T18:19:42Z  log  risky_env  GET  /index.php
2026-12-30T18:19:42Z  log  sql_injection  GET  /index.php
2026-12-30T18:19:42Z  log  upload_exec  GET  /uploads/it's a note.php
2026-12-30T18:19:42Z  log  status_injection  GET  /uploads/it's a note.php
Scan: 1 finding(s) in 1 file(s), see scan.json

Dry run (nothing is moved):
dry run: nothing is changed (add --apply)
would move: /var/www/site/uploads/it's a note.php -> /root/quarantine/files/q20261230T181942Z-226-1 (sha256 53ba96691ff0899cc2d48bcc03222fb78b867b2bb4af77b5baeb188ec7bbdb06, mode 644, owner 33:0, 27 bytes)
1 would be quarantined, 0 refused

If a person agrees, stop PHP or close the hole first, then run:
  howdah-check quarantine --docroot '/var/www/site' --to '/root/quarantine' --apply -- '/var/www/site/uploads/it'\''s a note.php'
Evidence: /root/case1
```

**Before you run the last command**, look at the file, and read the whole `scan.json`. An
attacker often leaves more than one file. Then find out how the file got there; without
that, it comes back. The web server's access log has the requests that Howdah had no
reason to log.

**Limits.**

- The address part is a hint, not proof. An office or a mobile network shares one address,
  and an attacker can use many. Behind a proxy that is not set up, every visitor has the
  proxy's address ([README](README.md#behind-a-proxy-the-client-address)).
- If the file was removed or changed since the event, no command is printed.
- A file name with control characters or non-ASCII letters gets no command either. The
  path is in `match.json`.
- `SHA256SUMS` in the folder shows later changes only if you also keep a copy elsewhere.

**Undo:** `howdah-check quarantine --to /root/quarantine --restore PATH --apply` puts the
file back ([scan.md](../scan.md#quarantine)). The evidence folder is yours to keep or delete.

## 3. Shields up

**Use it when** you are under attack, or a serious hole in your application was announced
and you have no fix yet. You accept that some things stop working for an hour, for example
uploads. `howdah-shields` puts a stricter config in place that you prepared and tested
earlier, reloads php-fpm, checks that it works, and puts the normal one back by itself.

| File | Copy to |
|---|---|
| [`incident/howdah-shields`](incident/howdah-shields) | `/usr/local/sbin/howdah-shields`, mode 0755 |
| [`incident/shields.conf`](incident/shields.conf) | `/etc/howdah/shields.conf`, mode 0600. Set the paths, the reload command and `CHECK_URL` |
| [`incident/howdah.strict.toml`](incident/howdah.strict.toml) | `/etc/howdah/howdah.strict.toml`, mode 0644. An example to change |
| [`incident/shields.cron`](incident/shields.cron) | `/etc/cron.d/howdah-shields`, mode 0644. Switches back |

All owned by root, and so is `/etc/howdah` itself. Also put a small page at `CHECK_URL`,
such as `<?php echo "check";`. `howdah-check` must be installed.

### Prepare the strict file

Start from a copy of your normal file. Keep `[log]` and all `[[exceptions]]`, then tighten.
The example refuses all uploads and lets Layer 2 and the two "it arrived" rules block.
Two things are needed for the check: `max_parts` below 600, and the path of `CHECK_URL` in
`[body_gate] multipart_paths`.

**Try it on staging, and once on the live site at a quiet time.** Layer 2 in block mode
refuses harmless text that looks like SQL, for example in a CMS editor or a support form.
Do not set `[sinks.command_exec] mode = "block"` without its `allow` list: everything not
on the list is refused.

### Use it

```sh
howdah-shields up 30m      # s, m or h; at most 24h
howdah-shields status
howdah-shields down        # earlier than planned
```

```
howdah-shields: shields up until Wed Dec 30 18:20:00 UTC 2026
howdah-shields: shields down, normal config is live
```

A second `up` sets a new end time. In the lab an upload gets 403 while shields are up, and
200 after cron switched back.

### What can go wrong, and what the script does

A broken file is dangerous in a quiet way: Howdah then ignores the **whole** file and uses
its built-in defaults. Your exceptions are gone and the body gate is off
([config.md](../config.md#on_invalid_config)). The same happens when the file has a key
that your installed Howdah is too old to know. So:

- **Before the switch** the script asks the installed php-fpm whether it accepts the
  strict file and the current file. If not, it changes nothing:
  ``php-fpm does not accept /etc/howdah/howdah.strict.toml: Config status => INVALID (fell back to block): at line 1, column 1: unknown field `from_a_newer_version` ``
- **After the reload** it asks the web server, not the command line. It runs
  `howdah-check web` with 600 form fields. The normal config allows that many, the strict
  one does not, so the answer shows which one is live. If the strict config is not live
  within 15 seconds, the normal one goes back at once.
- **Switching back does not depend on the script still running.** The end time is in
  `/var/lib/howdah-shields`, and cron looks every minute. If the cron job has not run in the
  last 3 minutes, `up` refuses. It can take up to a minute longer than you asked.
- **If somebody edits `howdah.toml` meanwhile**, for example a deploy or a config management
  tool, the script does not overwrite it. It says so, stops, and leaves the decision to
  you. The strict settings can then stay, so read cron's mail.

**A reload has a cost.** By default php-fpm drops requests that are running when it
reloads. In our test, a slow page got a 502. With `process_control_timeout = 10s` in the
`[global]` part of `php-fpm.conf` it finished normally. The OPcache is empty after a reload.

### Should an alert start it?

Better not: send the alert to a person, and let the person run it. If events switch it on,
**an attacker can switch it on too**, with a few odd requests. Then your visitors cannot
upload, some get refused, and the attacker paid nothing for it. If the switch goes back
and forth, every reload also drops requests and empties the OPcache. And whoever can write
the event log can fake the event.

If you still want it, for example at night, use `--from-alert` and tell a person every
time:

```sh
howdah-shields up 30m --from-alert
```

With it, a running period is never extended, and after it ends nothing happens for two
hours (`COOLDOWN_MIN` in the script). An attacker can then still cause 30 minutes out of
every 150. Choose a strict file that you can live with for that long. Trigger only on
events that mean something arrived, such as `upload_exec`, `input_reaches_sink` or
`sql_injection_at_query`, not on Layer 2 lines. Do not start it from `[log] exec`: that
runs as the PHP user, which must not be able to change Howdah's config.

### Limits

- One host and one php-fpm. For several, run it on each.
- The live file must be a normal file, not a symlink. In a container, mount the directory
  and not the single file, because the script replaces the file.
- **Not tested:** `systemctl reload` (the lab sends php-fpm the same signal, `USR2`), a
  reboot while shields are up, Apache mod_php, and a file managed by a config
  management tool.

**Undo:** `howdah-shields down`, then remove the four files and `/var/lib/howdah-shields`.

## Test these recipes

`lab/integration/incident_recipes.sh` runs all three with Howdah 1.11.0, php-fpm 8.3,
nginx and cron in throwaway containers. It needs Docker.
