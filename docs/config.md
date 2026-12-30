# Configuration

Howdah is configured by a TOML file whose path is given to PHP as an ini
setting. Two more ini settings pick the global mode and the log destination:

```ini
; php.ini (or a conf.d/*.ini, or -d on the CLI)
extension=howdah.so
howdah.config=/etc/howdah/howdah.toml   ; path to the TOML below (optional)
howdah.mode=block                       ; block | detect | off (TOML can override)
howdah.log=/var/log/howdah.log          ; event log file (wins over [log] path)
```

If `howdah.config` is unset, or the file is missing or unreadable, Howdah uses
`howdah.mode` with the built-in limits below. If the file is present but
malformed, Howdah falls back to its **safe defaults** (block mode, the limits
below) and keeps serving — a bad config never takes PHP down. The fallback is
loud, not silent: at startup Howdah writes one line to the SAPI error log
(PHP's `error_log`, or stderr on the CLI) naming the file and the parse error,
once per process, and `phpinfo()` / `php --ri howdah` shows a row
`Config status => INVALID (fell back to block): at line 3, column 1: unknown
field ...` (it reads `ok` for a good file). Validate the file before deploying;
the [config editor](https://howdah.org/config/) does this with the extension's
own parser. A file that cannot be read at all is reported as `UNREADABLE`, and
Howdah then uses `howdah.mode`.

### `on_invalid_config`

```toml
on_invalid_config = "block"   # "block" (default) | "off"
```

Chooses the mode Howdah runs in when the file does not parse. `"block"` is the
long-standing behaviour. `"off"` runs with Howdah disabled instead, for a site
where a typo must not start refusing requests.

The parser is all-or-nothing, so the key cannot be read from the parsed file.
When parsing fails, Howdah scans the raw text for a top-level
`on_invalid_config = "off"` line (before the first `[table]` header, value in
double or single quotes, optional trailing comment) and uses that. Anything else
(no such line, another value, a bare word, the key inside a table, a file that
is not valid UTF-8) means `block`. So the key works even when a sub-table is the
broken part, but it is not a general parse: a typo in the line itself falls back
to `block`. It is a TOML key, not a php.ini directive.

`[body_gate]` is always off while the file is invalid, with either value.

### `oom_exit`

```toml
oom_exit = true   # true (default) | false
```

On by default. If PHP runs out of memory — or hits a fatal error during request
startup — on an engine without upstream's fix, Howdah ends the worker before any
code runs on the half-built request state (the PHP2Shell backstop,
CVE-2026-109618 / CVE-2026-109619). The worker is replaced; the one request that
ran out of memory gets a dropped connection (nginx answers 502). The event is
logged with rule `out_of_memory` (or `startup_fatal`) and action `block`.

The backstop runs only on web SAPIs (`apache2handler`, `fpm-fcgi`, `cgi-fcgi`,
`litespeed`), never on the command line, and turns itself off on PHP versions
that ship the upstream fix (8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 and later),
detected at runtime so distro backports count too. It is also off whenever the
global `mode` is `off` (including the `on_invalid_config = "off"` fallback) —
`off` disables every layer, this one included; `detect` keeps it armed, since a
worker running out of memory cannot be "detected only". The
`OOM backstop (oom_exit)` row in `phpinfo()` served by the **web SAPI** shows
the decision (`php --ri howdah` runs under the CLI SAPI, where it always reads
off).

The event names the script and line in its `reason` (the worker exits before
PHP writes its own "exhausted in … on line …" message, so this is the operator's
locus); it carries no URI.

Set `oom_exit = false` to keep PHP's default behaviour (a fatal error page, the
worker surviving) — on an unpatched engine that reopens the PHP2Shell window.
Howdah does not fix the underlying PHP bug; patching remains the fix. It is a
TOML key, not a php.ini directive.

### `recycle_on_fatal`

```toml
recycle_on_fatal = false   # false (default) | true
recycle_observe  = false   # true -> log a "would-recycle" event, do not recycle
```

Off by default. `oom_exit` ends the worker when PHP runs out of memory.
`recycle_on_fatal` does the same after the other fatal errors that stop a script
midway: an uncaught `Error`, a parse or compile error, a failed `require`, or
`max_execution_time`. On a PHP with one of the bugs below, such an error can leave
broken state in the worker for the next request to use.

**When to turn it on.** When you run a PHP without the fixes for CVE-2026-109619,
CVE-2026-129481 or CVE-2026-129182 and cannot upgrade it soon. It matters on
servers where one worker serves many requests, which is the normal php-fpm and
mod_php setup.

**What it costs.** The request that hit the error loses its response. The visitor
gets a 502 behind nginx, or a closed connection on mod_php, instead of your error
page. **PHP's own error log loses the message too:** the worker ends before PHP
writes it. All that is left of an uncaught error, a failed `require` or a timeout is
Howdah's line with the file and line number, without the error text. Each such error
also costs a new worker.

Set `recycle_observe = true` together with `recycle_on_fatal = true` first. Howdah
then only logs what it would have done, so you can count, and PHP still writes its
own message and sends its error page.

It runs on web servers only, never on the command line. Unlike `oom_exit` it does
**not** turn itself off on a PHP that has the out-of-memory fix, because 8.3.36,
8.4.27 and 8.5.12 have that fix and still have CVE-2026-129481. Turn it off
yourself once your PHP has all three fixes. A global `mode = "off"` disables it.

Each event is one `fatal_recycle` line. It never has a client address, method or
path. Its `reason` ends with the file and line of the error; if the error came after
the script had ended, while PHP was cleaning up, those are missing as well.

Tested with `lab/integration/recycle.sh`. For CVE-2026-129182 the lab does not run
the PHP bug itself. A test extension raises a fatal error at the same point, while
PHP restores its settings after a request; the worker was replaced on php-fpm
8.4.27 and mod_php 8.3.30. LiteSpeed was not tested.

The event line of `oom_exit` and `recycle_on_fatal` is written without allocating
memory and with a single `write(2)`, using only calls that are safe in a signal
handler. So a `max_execution_time` timeout on PHP &le; 7.0, which raises its fatal
from the `SIGPROF` handler, and a genuine *system* out-of-memory (where the allocator
itself fails) both log and `_exit` cleanly.

### `nested_request`

```toml
nested_request = true   # true (default) | false
```

New in 1.10. Needs Howdah 1.10 or later; older versions reject the file (see
[`on_invalid_config`](#on_invalid_config)). Apache mod_php only; it does nothing on
php-fpm, php-cgi or the
command line. Under mod_php, Apache can start a second PHP request inside a worker
that is still busy with the first one. PHP is not built for that, and on a PHP
without the fix for CVE-2026-151113 the first request then goes on with memory that
has been freed. Howdah ends the worker before the second request runs.

**What you see.** The client's connection closes without a response. Howdah writes
one `nested_request` line with action `block`; it names the first request. With
`[log] destination = "syslog"` that line goes to Apache's error log, not to syslog
([details](#lines-written-while-a-worker-is-ended)). Apache starts a new worker.
This also happens with the global mode `detect`, because a
worker cannot be ended "in the log only". A global `mode = "off"` disables it.

**What it can break: `xbithack`.** With `php_flag xbithack on`, Apache runs
executable `.html` files through PHP. If such a page calls `virtual()` on a PHP
file, a PHP without the fix for CVE-2026-151113 really does start a second request,
and Howdah ends the worker. The page seems to work without Howdah on PHP 7.4 and
8.3.30; on 5.6 it crashes PHP. A PHP with the fix (8.2.37, 8.3.38, 8.4.29, 8.5.14 and 8.6.1,
or a distribution's backport) runs the file as an ordinary include: on mod_php 8.3.38
the page works with the guard on. If you have such pages, update PHP, replace `virtual()` with `include`, or set
`nested_request = false` and accept the risk.

`phpinfo()` shows the state in the row `Nested request guard (nested_request)`:
`armed`, or `off` with the reason.

Tested on mod_php 5.6, 7.4 and 8.3 with harmless requests
(`lab/integration/nested_request.sh`). A second request that starts while the first
one is reading its body was stopped on all three. One that starts because the
running script sent an invalid header was stopped on 7.4 and 8.3; the older Apache
in the 5.6 image does not start a second request there.

### `aborted_include`

```toml
aborted_include = true   # true (default) | false
```

New in 1.10. Needs Howdah 1.10 or later; older versions reject the file.
Apache mod_php with PHP 8.0 or later only. A script can include another
Apache page with `virtual()`. If a PHP script included that way is aborted, a PHP
without the fix for CVE-2026-150630 returns to the outer script although its memory
is already gone. Howdah ends the worker instead.

"Aborted" means: an unhandled `E_USER_ERROR`, a timeout, running out of memory, or a
visitor who disconnects while the included script is sending output. A script that
ends normally, calls `exit`, or ends with an exception does not count.

**What you see.** The connection closes and the page stays incomplete. Howdah writes
one `aborted_include` line with action `block`, to the same place as a
`nested_request` line. A global `mode = "off"` disables the guard; `detect` does not.

**What it can break.** On a PHP without the fix: a page that includes a script with
`virtual()`, where that script ends in an unhandled `E_USER_ERROR`, a timeout or PHP's memory limit. Without
the guard the outer script carries on and the page renders to its end, so nobody may
have noticed the error. With it, the page is cut off and the worker ends, on every
view that hits the error. The guard is on by default because PHP carries on there
with a broken internal stack. Fix the error in the included script, or set
`aborted_include = false` and accept the risk. For the memory limit that setting is
often not enough: where [`oom_exit`](#oom_exit) acts, it ends the worker first and logs
`out_of_memory`.

**Not covered.** PHP that Apache's SSI filter includes (`<!--#include -->`). And if
you set `nested_request = false`, a `virtual()` call that started a second PHP
request is skipped by this guard as well.

`phpinfo()` row: `Aborted include guard (aborted_include)`.

Tested on mod_php 8.3.30 (`lab/integration/aborted_include.sh`). On 7.4 the guard
stays off, as intended. On 8.4 and 8.6 we only built Howdah and loaded it on the
command line, where this guard is never active. On mod_php 8.3.38, which has upstream's
fix, the guard did not act (checked by hand, 26 December 2026): PHP itself cut the page
off after an `E_USER_ERROR` or a timeout, and carried on safely after the memory limit.

> **If you ban addresses from the log.** `nested_request` and `aborted_include`
> write `block` lines with the visitor's address, and an ordinary visitor can cause
> them: by opening an `xbithack` page, or by closing the browser during an include.
> The sample fail2ban and CrowdSec setups from 1.10 skip `aborted_include` and count
> `nested_request`: a visitor who opens three such `xbithack` pages within ten minutes
> is banned. If you have `xbithack` pages, fix them or turn that guard off
> before you ban. If you copied the samples earlier, or wrote your own rules, skip
> `aborted_include` there too.

### Uploaded files when a worker is ended

PHP stores an upload in a temporary file and deletes it when the request ends. A
worker that is ended early never gets that far. Since 1.10 Howdah deletes the
temporary files of the request itself, whenever `oom_exit`, `recycle_on_fatal`,
`nested_request` or `aborted_include` ends a worker, and when php-fpm stops a worker
after a request failed to start. There is nothing to configure.

A file your script has moved or kept is left alone. One exception: if a script
"moves" an upload onto its own temporary path and the worker is ended in that same
request, the file may be deleted.

Limits: at most 64 files per request, paths up to 255 bytes, and not the file PHP
was still writing when the error struck. Buffers PHP makes for other large request
bodies are not included. If you run a job that clears old `php*` files from the
upload directory, keep it.

Tested on php-fpm and mod_php 5.6, 7.4 and 8.3 (`lab/integration/temp_files.sh`).

### When another extension replaces Howdah's hooks

Some extensions take over the same places in PHP that Howdah uses. If one that loads
after Howdah does so without passing calls on, some of Howdah's checks no longer
run. Howdah notices this and writes one warning per worker to PHP's error log (on
plain CGI, one per request). It names the checks that are off and starts:

```
howdah: another extension replaced Howdah's request-start hook, so these guards are off:
```

A similar warning covers the checks on request values. To fix it, load `howdah.so`
after the other extension and restart php-fpm or Apache. `phpinfo()` shows the body
gate and the two mod_php guards as off in that case; it has no row for the request
value checks, so look in the error log too.

An extension that replaces a hook later, each time a request starts, is not noticed.
Tested on PHP 8.3.

### What these guards cannot do

Howdah is not a fix for PHP. It stops certain bugs from being reached, or ends the
worker before damaged memory is used again. It does not make PHP memory-safe, and
other memory bugs in PHP are not affected by it.

Howdah runs inside the PHP process. If an attacker gets native code to run in that
process, that code can go around every hook Howdah has. Limits against that have to
come from outside PHP: seccomp or AppArmor/SELinux rules for the PHP service, a user
with few rights, and a file system that user cannot write to. And install the PHP
updates. The next setting is one such limit: the kernel enforces it, not Howdah.

### `no_new_privs`

```toml
no_new_privs = false   # false (default) | true
```

New in 1.11. Needs Howdah 1.11 or later; older versions reject the file (see
[`on_invalid_config`](#on_invalid_config)). It is a top-level key, so it goes before the
first `[table]`. Off by default. With `true`, no program that PHP starts for a web
request can gain rights through a setuid or setgid bit, and neither can the programs it
starts in turn. Such a program still runs, but with the rights of the PHP worker. The
Linux kernel enforces this, and PHP code cannot switch it off again.

**When to turn it on.** When your site does not need `sudo` and sends its mail by SMTP.
It closes one way from a hacked PHP site to root: starting a setuid program that has a
bug. CVE-2026-136270 in glibc, which can make any local user root, is one.
**Update glibc first** (fixed packages exist since 8 December 2026). Howdah does not fix
that bug, and a setuid program started outside PHP is not affected by this setting.

**You can get the same protection without Howdah.** Put `NoNewPrivileges=yes` in the
systemd unit of php-fpm, or start the container with
`--security-opt no-new-privileges`. If you control the unit or the container, that is
just as good. But without `no_new_privs = true`, Howdah does not stop `mail()`
early, so with Postfix it can hang instead of failing. Switch mail to SMTP first either
way. You can set both.

**What stops working:**

- **`sudo` and `su`** started from PHP. Newer versions of `sudo` say why, older ones do
  not.
- **Mail through a local mail program** that needs extra rights: Postfix, Exim,
  Sendmail, dma, nullmailer and OpenSMTPD. SMTP senders such as msmtp keep working.
- **On Apache mod_php, the CGI programs of the whole server** are covered too, so suEXEC
  cannot work. (That follows from how suEXEC works; we did not test it.)
- **The program in [`[log] exec`](#exec-a-program-per-event).** It cannot use `sudo` or
  such a mail program either.

**SELinux and AppArmor.** Tested on PHP 8.3 with php-fpm: AlmaLinux 9 with SELinux
enforcing, and Ubuntu 24.04 with AppArmor. mod_php was not tested on either. Pages,
database, uploads, sessions and ordinary programs worked the same with the setting on.

- **SELinux:** a program that normally gets its own domain still starts, but stays in PHP's
  domain, `httpd_t`. So it has PHP's permissions instead of its own. msmtp delivered mail;
  `mail()` through Postfix fails at once with Howdah's warning. A [small local policy
  module](../lab/vm/README.md) gave programs in `httpd_sys_script_t` and `system_mail_t`
  their domain back; any other domain needs its own rule. It does not help Postfix:
  `mail()` still fails, and a `sendmail` that a script starts directly then hangs.
- **AppArmor:** if php-fpm has no profile, which is the default on Ubuntu, AppArmor adds
  no further change.
  **Warning: if you wrote a profile for php-fpm that starts programs under another profile
  (`Cx` or `Px`), those programs do not start** (exit code 126). `aa-status` shows whether
  php-fpm has a profile. What worked instead of `Px` is a stacked rule, such as
  `/usr/local/bin/own-cat Pix -> &own-lab,` for a program `own-cat` with its own separate
  profile `own-lab`. Both profiles must then allow what the program does, and if `own-lab`
  is not loaded, the program runs under php-fpm's profile alone. For a child profile
  (`Cx`) the stacked form did not work: give the program a separate profile.

**Before you turn it on:**

1. Switch the site's mail to SMTP. Look at `sendmail_path` in every php-fpm pool and
   virtual host.
2. Search your code for `sudo` and `su`.
3. Set [`[sinks] observe = true`](#observe-mode-from-detect-to-block) for a while, then
   run `howdah-check rules --top 50 --rule command_exec <logfile>`. It names the first
   program of each command that is not already on your `allow` list or excepted. 50 is
   the most it lists; if it says that there are more, this shows them all:
   `zcat -f <logfile> | grep -ao "allow = \['[^']*'\]" | sort -u`. A program is setuid or setgid if
   `ls -lL` shows an `s` in its permissions. Later programs in the same command line
   (`cd /x && sudo y` shows `cd`) and what a shell script calls are not shown. A command is
   named only if it starts with a plain program name followed by a space or the end.
   Others, such as `VAR=x cmd`, one with a leading quote, space or `(`, `ls;id`, or a tab
   or line break after the program, are logged but not named. That is why step 2 is
   needed. While observe is on, most sinks that you had set to `block` only log.
4. Turn observe off, set `no_new_privs = true`, and restart PHP or Apache. On mod_php,
   turning it off later needs a full stop and start.

**Mail.** With the setting on, `mail()`, `mb_send_mail()` and `error_log()` with message
type 1 return `false` at once if the mail program needs rights that it can no longer
get. PHP writes a warning that names the program, and nothing is sent. At startup, one
line in PHP's error log says so too, but not with plain CGI, where every request is a
new start. Without this check Postfix's `sendmail` can keep
retrying and hold the worker.

- Howdah looks at the `sendmail_path` of the pool or virtual host at each call, so you
  need no reload after you replace the mail program itself.
- A program counts as needing rights if it is setuid; if it is named `sendmail`,
  `sendmail.*` or `dma` and is setgid; or if it is named `sendmail` or `sendmail.*` and
  `postdrop`, `nullmailer-queue` or `qmail-queue` on this server has such a bit. So a
  script of your own that is named `sendmail` or `sendmail.something` is refused on a
  server with Postfix. Give it another name.
- A worker that already has the rights is not refused: one that runs as root, or whose
  user is in the group of the helper program.
- A refused mail does not reach the [`mail_injection`](#legacy-era-sinks) check.
- **Not covered:** libraries that start `sendmail` themselves with `popen()` or
  `proc_open()`, wrapper scripts around `sendmail`, and `imap_mail()` (not tested).
  With Postfix these can still hang. Switch them to SMTP first.

**What it does not cover:**

- The command line, so cron jobs and queue workers can still use `sudo`.
- A script in `opcache.preload` on php-fpm, php-cgi and LiteSpeed. It runs before the
  setting takes effect. On mod_php it is covered (tested on 8.3).
- Bugs in the kernel, and anything that needs no extra rights.

**There is no log line when it acts.** The kernel ignores the setuid bit without telling
anyone, so Howdah cannot report it.

**Turning it off again.** On php-fpm, php-cgi and LiteSpeed the setting takes effect at
the first request of each worker, so a reload is enough. On mod_php it is set for the
whole of Apache when it starts, because Apache's workers also start CGI programs. It
stays on through a graceful restart and through `apachectl restart`: stop Apache and
start it again.

It works on web servers only. A global `mode = "off"` disables it; `detect` does not,
because the kernel has no "log only". If the config file does not parse, it is off.

`phpinfo()` shows what the kernel says in the row `No new privileges (no_new_privs)`:

| Row | Meaning |
|---|---|
| `on` | On. |
| `on (set outside Howdah)` | On, and something else set it, such as systemd or Docker. With Apache before 2.4 Howdah cannot tell and shows `on`. |
| `off` | Not turned on. |
| `off (not a web SAPI)` | Turned on in the config, but this is the command line or PHP's built-in server (`php -S`). |
| `off (mode = off)` | Turned on in the config, but the global mode is `off`. |
| `FAILED` | The kernel refused, as Linux before 3.5 does. PHP's error log has one line, and PHP keeps serving. |

Tested with a setuid and a setgid copy of `id`, not with an exploit
(`lab/integration/no_new_privs.sh`): php-fpm and php-cgi 5.4, 5.6, 7.4, 8.3 and 8.6,
mod_php 5.6, 7.4 and 8.3, and LiteSpeed with lsphp 8.3.36 (`lsapi.sh`). The mail check
(`no_new_privs_mail.sh`) was tested on php-fpm 5.4 (Postfix only), 5.6, 7.4, 8.3 and
8.6, and on mod_php 5.6, 7.4 and 8.3, but not on php-cgi or LiteSpeed.

## Build a config in the browser

[howdah.org/config/](https://howdah.org/config/) builds `howdah.ini` and
`howdah.toml` from a form, with every setting's default and effect next to it,
and validates the TOML with the extension's own parser (`howdah-core` compiled
to WebAssembly), so what it calls valid is what the extension accepts. The
result can be copied, downloaded, or fetched with one `curl` command from
`cfg.howdah.org`, a stateless service that re-validates the config with the
same core and stores nothing (the URL carries the whole file).

## The TOML file

```toml
# Global enforcement mode: "block" refuses offending requests, "detect" logs
# only, "off" disables everything. Per-rule overrides live in [rules].
mode = "block"

[limits]
# --- multipart body limits (0.1) ---
max_parts              = 2000        # parts in one multipart body
max_files              = 200         # file parts in one body
max_part_headers       = 16          # header lines in any one part
max_part_header_bytes  = 8192        # bytes (name+value) of any one part header
max_field_name_bytes   = 1024        # bytes of a form-field name
max_filename_bytes     = 512         # bytes of an uploaded filename
max_parse_memory_bytes = 268435456   # total body bytes Howdah will process (256 MiB)

# --- input-shape limits (1.0) ---
max_input_vars           = 2000      # GET+POST+cookie variables in one request
max_input_nesting_depth  = 64        # array nesting of one name: a[b][c] = 2
max_input_key_bytes      = 1024      # bytes of any single variable name / array key

# --- request-header limits (1.0) ---
max_request_headers      = 200       # request headers in one request
max_request_header_bytes = 16384     # bytes (name+value) of any one request header

[log]
# Where event lines go: "file" (default), "syslog" or "stderr". See the [log]
# section below. The howdah.log ini value wins over `path` when both are set.
destination = "file"
path = "/var/log/howdah/events.log"

[rules]
# Override the mode for a single rule by its name (see the table below).
# Example: watch the header-count rule before enforcing it.
max_request_headers = "detect"
self_test           = "off"
```

Any limit set to `0` is rejected (`0` would block every request); set a large
number instead. There is no "unlimited".

## `[limits]` directives and their defaults

Defaults are validated by the cross-version lab matrix and the false-positive
corpus (`lab/integration/matrix.sh`, `lab/integration/corpus/`); the corpus is
zero-block at every value below. See `docs/coverage.md` /
`docs/coverage-data.md`.

| directive | default | one-line rationale |
|---|---|---|
| `max_parts` | 2000 | 2× stock PHP `max_input_vars` (1000); a memory-exhausting flood needs tens of thousands of parts, so it fires with a wide margin and never false-positives a stock-config form |
| `max_files` | 200 | no legitimate form uploads hundreds of files at once; caps a raised-`max_file_uploads` flood before the per-file temp-file cost dominates |
| `max_part_headers` | 16 | browsers send 1–3 headers per part; best-effort lower bound (only Content-Disposition reaches the callback) |
| `max_part_header_bytes` | 8192 | a part header is normally <200 bytes; 8 KiB tolerates long UTF-8 filenames |
| `max_field_name_bytes` | 1024 | field names are identifiers/array keys; 1 KiB is very generous |
| `max_filename_bytes` | 512 | filesystems cap names near 255 bytes; 512 allows percent-encoded forms |
| `max_parse_memory_bytes` | 256 MiB | well above PHP's default `post_max_size` (8 MiB) and common raised values, below host memory exhaustion |
| `max_input_vars` | 2000 | 2× stock PHP `max_input_vars` (1000): a real 1500-field form passes, while a hash-collision / variable flood is var-dropped and logged well before it stresses the symbol table |
| `max_input_nesting_depth` | 64 | real forms nest a handful of levels (our legit corpus peaks at 5); 64 is far beyond legitimate use yet below depths that stress recursive array handling |
| `max_input_key_bytes` | 1024 | same generous bound as field names: keys are identifiers |
| `max_request_headers` | 200 | browsers send ~10–30 headers and proxies add a few; 200 is far beyond legitimate use (our 50-header corpus request passes) |
| `max_request_header_bytes` | 16384 | 16 KiB tolerates large cookies and auth tokens in one header line (servers commonly cap a header line at 8–16 KiB) |
| `max_nesting_levels` | 10000 | summed array-nesting levels across every variable/field/file name in one request (gap C); file names are weighted (PHP builds several metadata arrays per file). Bounds total array-building cost, which a flood of nested names drives up regardless of any one depth |

`memory_ceiling_bytes` (default `0`) is a related `[limits]` key that overrides the
§4.5 parse-memory estimate ceiling: `0` means automatic — the request's live
`memory_limit / 4`, or a fixed fallback when `memory_limit = -1`; a byte value
pins it. It is the one `[limits]` key whose `0` is valid (it selects the
automatic ceiling). On a host with a **small `memory_limit` and a large
`post_max_size`** (`post_max_size > memory_limit / 4`), the automatic ceiling can
sit below `post_max_size`, so a single very large non-file field could trip
`parse_memory_estimate` before PHP's own `post_max_size` would reject it; raise
`memory_ceiling_bytes` or lower `post_max_size` there. `nesting_budget`
(`max_nesting_levels`) fires before `max_parts` only once the summed, file-weighted
levels pass 10000, so a form needs either very many fields or deep nesting to
reach it — a benign 1500-field form at shallow depth stays well under.

## `[rules]` — per-rule mode and severity

Each `[rules]` key is a **rule name**; the value is `block`, `detect`, or `off`.
Rule names: `max_parts`, `max_files`, `max_part_headers`, `max_part_header_bytes`,
`max_field_name_len`, `max_filename_len`, `parse_memory_budget`,
`malformed_multipart`, `upload_progress_abuse`, `self_test`, `max_input_vars`,
`max_input_nesting_depth`, `max_input_key_bytes`, `max_request_headers`,
`max_request_header_bytes`, `post_too_large`, `nesting_budget`,
`parse_memory_estimate`, `fastcgi_smuggle`. (A few byte-limit **rule**
names end `_len` where the matching `[limits]` **directive** ends `_bytes`.)
The core also accepts the Layer 2 and 3 names (`sql_injection`,
`path_traversal`, `command_injection`, `command_exec`, `include`, `eval`,
`unserialize`) under `[rules]`, but the extension does not read them there:
set Layer 2 classes in `[inspect.rule_modes]` and sinks in `[sinks.<sink>]
mode`. Nor does it read `input_encoding` there: use
`[inspect] encoding`. The same goes for `out_of_memory`, `startup_fatal`, `fatal_recycle`,
`nested_request` and `aborted_include`: they are switched by the top-level keys above.
`multipart_not_allowed` under `[rules]` is a config error; use
[`[body_gate]`](#body_gate--which-paths-may-receive-uploads-off-by-default).
For `risky_env`, use [`[behavior] risky_env`](#risky_env). `no_new_privs` is not a rule,
so it cannot be set here.

Rules carry a **severity**:

- **Critical** rules (`max_parts`, `max_files`, `max_input_vars`,
  `max_input_nesting_depth`, and the byte/memory limits)
  block even when the global `mode` is `detect` — a detect-mode deployment still
  refuses the unambiguous resource-exhaustion shapes. Set the rule to `off` to
  fully disable it. This includes `parse_memory_estimate`: a body that is too large
  for the memory limit is refused in `detect` too.
- **Standard** rules (`malformed_multipart`, `upload_progress_abuse`,
  `max_input_key_bytes`, `max_request_headers`, `max_request_header_bytes`,
  `self_test`) log in `detect` and block only in `block` mode — these are the
  shapes an unusual-but-legitimate client can hit.

## `[body_gate]` — which paths may receive uploads (off by default)

New in 1.10. When a request has a `multipart/form-data` body, PHP reads and parses it
before your application runs. So anyone can make PHP parse such a body on any URL,
without logging in, and several serious PHP bugs were in that parser. The body gate
lets you say which paths accept multipart bodies. On all others the request is
refused before PHP parses the body.

Needs Howdah 1.10 or later; older versions reject the file, table and all.

```toml
[body_gate]
mode = "off"            # off (default) | observe | block
multipart_paths = []    # the paths that may receive multipart bodies
```

- `off`: nothing is checked.
- `observe`: nothing is refused. Howdah logs a proposal for most unlisted paths that
  receive a multipart body. Some paths get none; see step 4 below.
- `block`: a multipart body on a path that is not listed gets a 403 with the
  "Howdah blocked" page. The script does not run, no temporary file is written and
  no upload-progress entry is made. The log gets a `multipart_not_allowed` line.

**What a listed path means.** It accepts multipart bodies from anyone. The gate runs
before your application can check a login. So every listed path is as open as it was
without the gate, and the gate is strongest when nothing is listed: a site without
uploads can use `mode = "block"` with an empty list. That refuses every multipart
body.

**Not only uploads are multipart.** A form that JavaScript sends as `FormData` is
multipart too, even when it has no file. Many contact forms, shopping carts and admin
screens work this way. That is why you run `observe` first.

### From observe to block

1. Set `mode = "observe"` and let the site run through its normal work, including
   rare jobs such as a monthly import.
2. Collect the proposals:

   ```sh
   howdah-check rules --rule multipart_not_allowed /var/log/howdah/events.log*
   ```

   Each one looks like this:

   ```
   proposed: [body_gate] multipart_paths = ['/orders/*/files']
   ```

3. Check every proposal before you copy it. Howdah proposes a path when the answer
   had a status below 400. Many applications send everything through one `index.php`
   and answer 200 to any path, also to one that a scanner made up. List a path only
   if you know the form behind it.
4. Look for paths that got no proposal. **No new proposals does not prove that the list
   is complete.** Howdah proposes nothing when

   - the path has a character other than `A-Z a-z 0-9 _ . ~ / -`, or is longer than
     255 bytes;
   - the answer had a status of 400 or higher, for example an upload form that failed
     while you watched, or Howdah refused the request for another reason;
   - the worker has already proposed 256 different paths (it says so in one line);
   - the web server does not pass `REQUEST_URI` to PHP.

   `block` refuses all of these unless you list them. So compare your list with the
   POST requests in the web server's access log, or with the routes of your
   application. Look for upload URLs with unusual characters. A path with a `%` cannot
   be listed at all: change that URL, or do not use `block`.
5. Put the paths in `multipart_paths`, set `mode = "block"` and restart php-fpm or
   Apache.

A path is proposed once per worker, so the same proposal can appear several times. A
part of the path that is only digits becomes `*`, except the first part.

### How paths are compared

```toml
[body_gate]
mode = "block"
multipart_paths = [
  "/account/avatar",      # exactly this path
  "/orders/*/files",      # * is one part of the path: /orders/17/files
  "/admin/media/**",      # ** is anything below /admin/media/
]
```

- Howdah compares the path the browser asked for, without the query string. It is not
  the script's file name. If the server does not pass that path on, Howdah uses the
  script's path instead.
- Upper and lower case count, and so does a slash at the end.
- `*` also matches a script name, and anything after the script name is part of the
  path. `/shop/*/upload` therefore matches `/shop/admin.php/upload`. Write the full
  path where you can.
- Under `block`, a multipart body is always refused on a path that contains `%`, a
  backslash, `//`, a `.` or `..` part, `#` or a control character, or that is not
  valid UTF-8, whatever the list says. Such a path can mean something else to the web server than to Howdah. You
  cannot list one either: it is a config error. If your upload URLs contain encoded
  characters, the gate cannot allow them.

### Good to know

- **The gate has its own mode.** A global `mode = "detect"` does not weaken
  `mode = "block"` here. A global `mode = "off"` turns the gate off.
- **A broken config file turns the gate off**, whatever `on_invalid_config` says,
  because Howdah then has no list. Check the file before you deploy it.
- `multipart_not_allowed` is not accepted in `[rules]` or `[[exceptions]]`. Use
  `mode` and `multipart_paths`.
- **Finding a refused path.** The `uri` in the log line is the path the client asked
  for, so you can see what to list. It is cut after 512 bytes.
- **`howdah-check web`** sends its two test requests as multipart. Under `block`, give
  it the URL of a listed path. On another path the gate answers first, and the tool
  reports the marker as not flagged.
- **Bans.** A refusal is a `block` line with the visitor's address, and a path you
  forgot to list causes them for normal visitors. The sample fail2ban and CrowdSec
  setups from 1.10 skip `multipart_not_allowed`. Do the same in your own rules.
- Behind nginx, a large refused body makes nginx close its connection to php-fpm. The
  client still gets the 403.
- **Not checked:** a body the script reads itself with `request_parse_body()` (PHP 8.4
  and later), and any body when `enable_post_data_reading` is off. Bodies that are
  not multipart are not affected by the gate at all.

`phpinfo()` row: `Body gate ([body_gate])`, with `off`, `observe`, or
`block, N path(s)`.

Tested on php-fpm behind nginx and on the CLI server with PHP 5.4, 5.6, 7.0, 7.4,
8.3, 8.4 and 8.6, and on mod_php 5.6, 7.4 and 8.3 (`lab/integration/body_gate.sh`).
LiteSpeed and php-cgi were not tested.

## `[inspect]` — Layer 2 input inspection (log-only by default)

**The three content classes only LOG; they do not block any request.** Layer 2
looks at decoded request values for SQL-injection, path-traversal and
command-injection shapes and writes an event when it sees one. A global
`howdah.mode = block` does **not** arm them. To block, set `inspect.mode` (or
one class via `[inspect.rule_modes]`) to `block` explicitly. The one
exception is `cgi_arg_injection` (php-cgi argument injection, below), which is
enforced by default.

Signature inspection is best-effort and can be bypassed by a determined
attacker. That is why it logs by default: use the log to see what is
happening, and fix the application (parameterized queries, path
normalization, no shell calls on user input) rather than rely on this layer.

**What is scanned.** Decoded GET, POST and cookie values, the request path,
and the **string values of a JSON request body**. A body is read as JSON when
its `Content-Type` is `application/json`, `text/json` or a `+json` type, or
when it starts with `{` or `[` (applications call `json_decode` without
checking the header, so the header is not trusted). Strings are decoded as
`json_decode` decodes them (`\"`, `\\`, `\n`, `\uXXXX` and surrogate pairs), at
any nesting depth; object keys are not scanned. Each string counts as one
value against `[inspect.limits]`; at most the first 256 KiB of a body are
read. The event reason is `<class> pattern in json body value` and names no
key. A POST body is read by PHP before the script, so `block` refuses the
request before the script runs; a PUT or PATCH body is seen only when the
script reads `php://input`, by which time the script is running, and `block`
is then best-effort at the end of the request. JSON bodies carry more free
text than form fields; expect more Layer 2 lines from JSON APIs. The scan
costs what it costs for any value, about 20 microseconds per KB of strings
(some 75 for a 4 KB body with 81 strings, measured in the core);
`json = false` turns it off for JSON bodies only. Request headers, XML bodies
and uploaded file contents are not scanned.

`[inspect]` lives in the TOML file named by the `howdah.config` php.ini
setting, not in `howdah.ini` itself. Its mode is independent of the global
`mode`.

```toml
[inspect]
enabled = true          # master on/off for Layer 2
mode = "detect"         # detect = log only (default); block; off. INDEPENDENT of the global howdah.mode.
sqli = true             # per-class toggles
traversal = true
cmdi = true
json = true             # also scan the string values of JSON request bodies
cgi_arg = "block"       # php-cgi argument injection (CVE-2012-1823, CVE-2024-4577): block (default), detect = log only, off
encoding = "detect"     # text that is not valid in the site's charset: detect = log only (default), off. See below.
charset = "auto"        # charset for that check: auto (default_charset), utf-8, gb18030, gbk, single-byte

[inspect.limits]
max_value_bytes = 16384   # scan at most this many bytes of one value
max_total_bytes = 2097152 # per-request aggregate scan budget
max_values = 2000         # per-request value count budget

[inspect.rule_modes]      # optional per-class mode override; keys are the rule names
# sql_injection = "block" # example only: opt ONE class into blocking (default is log-only). Also: path_traversal, command_injection
# cgi_arg_injection = "detect" # overrides inspect.cgi_arg for that rule
```

The rule names are `sql_injection`, `path_traversal`, `command_injection` and
`cgi_arg_injection`.
A `[inspect.rule_modes]` entry overrides `inspect.mode` for that class only (for
`cgi_arg_injection`, it overrides `inspect.cgi_arg`).
The `[inspect.limits]` budgets bound the scanning work per value and per
request; values past a budget are not scanned.

When a class is armed (`block`), the refusal happens **before the script
runs** on php-fpm, Apache mod_php, php-cgi and the CLI server: GET, POST and
cookie values are scanned while PHP builds the superglobals at request
startup, and Howdah then builds `$_SERVER` at RINIT so the request path
(`REQUEST_URI`, `PATH_INFO`) is scanned there too, instead of whenever the
script first touches `$_SERVER`. Header values are not a Layer 2 input (only
the path is taken from `$_SERVER`); what the forced `$_SERVER` also buys is
that the Layer 1 header count and size limits move in front of the script.
That `$_SERVER` build is the one cost of arming Layer 2 on an application that
never reads it; log-only mode does not pay it. Details and
what stays post-hoc: "Enforcement timing" below.

### From detect to block

`[inspect]` has no `observe` key (`[inspect] observe = true` is rejected as an
unknown key). Layer 2 runs before any script does, so there is no script to
propose an exception for, and a detect line already holds everything a Layer 2
exception can use: the rule, the variable name (in `reason`) and the request
path (`uri`). The path to `block` is:

1. Leave the classes in `detect`.
2. `howdah-check rules /var/log/howdah/events.log*` shows, per rule, how
   often it fired, when it last did, and the request paths it fired on most.
3. For each legitimate case write an `[[exceptions]]` entry scoped by `param`
   or `uri_prefix` ([exceptions.md](exceptions.md)).
4. When a class has been quiet for long enough, arm it under
   `[inspect.rule_modes]`.

### `input_encoding` — text that is not valid in the site's charset (log only)

New in 1.10, on by default. The two settings below need Howdah 1.10 or later; older
versions reject the file. **It only writes log lines.** It refuses nothing,
changes nothing in the request and does not fix a PHP bug. There is no `"block"` for
it yet, because we have no figures from real sites on how often normal visitors
cause a line.

Several attacks on PHP and on databases use text that is broken in the site's
charset: half a multibyte character, or a NUL byte in the middle of a word. On a site
that uses UTF-8 and says so, normal browsers do not send that. Howdah logs a GET or
POST value (form fields of a multipart body included) or a request path when it is
not valid in the site's charset, or holds a NUL byte. The line names the variable,
never its value:

- `GET variable 'q' is not valid utf-8`
- `POST variable 'p' holds a NUL byte`
- `request path is not valid gb18030`

A path is reported only when it is invalid in both the site's charset and UTF-8.
Cookies, headers, JSON bodies and file contents are not checked.
At most one `input_encoding` line is written per request, next to whatever other line
Layer 1 or 2 writes. The values share the `[inspect.limits]` budgets.

```toml
[inspect]
encoding = "detect"   # detect (default, log only) | off
charset  = "auto"     # auto (default) | utf-8 | gb18030 | gbk | single-byte
```

`charset = "auto"` uses PHP's `default_charset`; when that is empty, UTF-8. For a
charset that is not UTF-8, gb18030 or GBK, only NUL bytes are reported. The
`phpinfo()` row `Input encoding check (input_encoding)` shows what is in use.

**If you see many lines from normal visitors**, one of these is usually the reason:

- The site is in ISO-8859-1 or Windows-1252, but `default_charset` still has PHP's
  default, `UTF-8`. Every accented word is then reported. Correct `default_charset`,
  or set `charset = "single-byte"`.
- The site is in gb18030 or GBK, and its JavaScript sends values with `fetch` or
  `encodeURIComponent`. Those are always UTF-8, and may be reported.
- Another system, such as a payment provider, posts to you in its own charset. Write
  an exception for that variable, path prefix or address.

An exception on `uri_prefix` never matches a path that contains `%`, so it cannot
silence a finding about the path itself. Use `client_cidr` for that, or
`encoding = "off"`.

Anyone can cause one such line per request. If you use `[log] exec`, your program runs
for these events too, and they use up its rate limit like all others.

`encoding = "off"` turns the check off. So do `[inspect] enabled = false`,
`[inspect] mode = "off"` and a global `mode = "off"`. `input_encoding` is not accepted
in `[inspect.rule_modes]`.

Tested on php-fpm and the CLI server with PHP 5.4, 5.6, 7.4, 8.3 and 8.6
(`lab/integration/input_encoding.sh`), and by hand on mod_php 8.3.

### `cgi_arg_injection` — php-cgi argument injection (blocks by default)

When PHP runs as php-cgi behind a CGI front end (Apache `mod_cgi`, IIS), a
query string that contains **no literal `=`** is handed to php-cgi as
command-line words (RFC 3875 section 4.4: split on `+`, percent-decoded). A
client can then drive php-cgi's own options: `?-d+allow_url_include%3d1+-d+auto_prepend_file%3dphp://input`
is code execution and `?-s` is source disclosure (CVE-2012-1823).
CVE-2024-4577 revives the same shape on Windows, where a soft hyphen (byte
`0xAD`, written `%AD`) stands in for the `-` that the 2012 fix filters. Howdah
refuses such a request **before the script runs** (clean 403, the worker
survives) because the check reads only the request's query string. One caveat
for the php-cgi SAPI itself: php-cgi parses the options during its own startup,
before RINIT, so the refusal is in time only for what takes effect *after*
RINIT — the code-execution shape (`-d auto_prepend_file`, `allow_url_include`),
where the injected prepend compiles with the script. The `-s`/`-i`
source/info-disclosure forms php-cgi emits during that same startup, before
RINIT, so the check does not stop them under php-cgi (instrumentation: RINIT
fired for `?x=1` but not `?-s`); under php-fpm, Apache and the CLI server, which
never interpret the query string as argv, a `?-s` request is harmless anyway.
Keep a web-server or front-proxy rule, or a patched php-cgi, for the `-s` form
and for CVE-2019-11043.

The match is deliberately narrow. The raw query string must contain no literal
`=` (every working exploit writes it `%3d`), and then one of these:

- a `+`/space-separated word that is a php-cgi option: a flag used on its own
  (`-s`, `-w`, `-i`, `-m`, `-v`, `-h`, `-n`, `--info`, ...), or an option that
  takes an argument (`-d`, `-c`, `-z`, `-f`, `-b`, `-T`, `-r`, `--define`, ...) followed by its
  argument word or carrying an attached `name=value` or `scheme://` argument.
  The dash may be a literal `-`, `%2d`, or a soft hyphen (`%AD`, `%C2%AD`);
- a word that names a php-cgi directive (`auto_prepend_file`,
  `auto_append_file`, `allow_url_include`, `cgi.force_redirect`,
  `cgi.redirect_status_env`, `cgi.fix_pathinfo`);
- a stray soft-hyphen byte (`0xAD`) in the decoded query that is not the
  continuation byte of a well-formed UTF-8 character. (A bare `0xAD` test
  would block every query containing an accented `i`, `C3 AD`, or many CJK
  characters, `E4 B8 AD`; the UTF-8 walk avoids that.)

Ordinary `=`-less queries stay clean: search words, ids, dates, slugs,
negative numbers (`?-1`), dash-leading words (`?-sale`, `?-created`), base64 and
base64url tokens, front-controller paths (`?/users/12/edit`) and UTF-8 text.
Any query with a literal `=`, which is every ordinary form or API request, is
never a match.

Unlike the three classes above this rule is **on and enforcing by default**,
under every global mode except `off`: `inspect.cgi_arg` is `"block"`, and
neither `inspect.mode` nor the global `howdah.mode` changes it (a shipped
`howdah.mode = detect` install still blocks it, as it does a Critical limit).
The rule is Standard severity and Layer 2. Set `inspect.cgi_arg = "detect"` to
log without refusing, or `"off"` to disable it. `inspect.enabled = false` (the
Layer 2 master switch) and `howdah.mode = off` also silence it. The query
string is scanned, never logged: the event carries the rule and a fixed reason
only. It does not use the per-request value and byte budgets, so a flood of
ordinary variables cannot spend a budget ahead of it. An `[[exceptions]]`
entry for `inspect.cgi_arg_injection` with a `client_cidr` or `uri_prefix`
facet exempts a scanner or a path.

## `[sinks]` — Layer 3 sink hardening (log-only by default)

**Sinks log by default; they do not block.** Layer 3 watches dangerous PHP
functions ("sinks") and writes an event when one is called with something your
allowlist does not cover. Two checks are enforced by default instead: `xxe`
(XML external entities, under "Legacy-era sinks" below), but only when a
dangerous libxml parse flag and an external entity meet in the same XML string;
and the include/open stream-wrapper firewall (`wrapper` and `poison`, under
"`include` / `require` and `eval`" below). Layer 3 **actively guards six sinks**
(four since 1.2; `phar` and `ssrf` were added in 1.3):

- `command_exec` — `system`, `exec`, `shell_exec`, `passthru`, `popen` and
  `proc_open`.
- `unserialize` — object unserialization. Off by default.
- `include` / `require` — inert until `allow_paths` is set. Active on every PHP
  version since 1.3 (PHP 5.x via a compile-pointer swap; see below).
- `eval` — active on every PHP version since 1.3.
- `phar` — `phar://` use. **Off by default** (1.3).
- `ssrf` — outbound requests to internal addresses. **Off by default** (1.3).

| Sink | PHP 5.4–5.6 | PHP 7.0–7.4 | PHP 8.0–8.5 |
|------|-------------|-------------|-------------|
| `command_exec` | detect + block | detect + block | detect + block |
| `unserialize` (off by default) | detect + block | detect + block | detect + block |
| `include` / `require` | detect + block (opcache caveat) | detect + block | detect + block |
| `eval` | detect + block | detect + block | detect + block |
| `phar` (off by default) | detect + block, with deserialization | detect + block, with deserialization | detect + block, **no deserialization claim** |
| `ssrf` (off by default) | detect + block | detect + block | detect + block |

Provenance: verified on PHP 5.4, 5.6, 7.4, 8.3 and 8.5. Other minors build and
are expected to work but are not independently verified. A debug-build leak
review is still pending.

`sinks.mode` defaults to `detect` (log only) and is **independent of the global
`howdah.mode`**: a global `howdah.mode = block` does **not** arm any sink. To
block, set a sink's mode to `block` explicitly, and **set its allowlist first**
— with an empty allowlist every call is "not allowlisted". Every active sink
except `tls` (detect-only in this release) can block when explicitly armed.

**The sink argument is never logged.** An event records only the sink and the
function name (plus the class name for `unserialize`) — never the command line
or the serialized payload. With `observe = true` (off by default, below) a
line also names what an allowlist entry would have to name: the program a
command starts with, or the directory of an include target. Never the rest.

Like `[inspect]`, `[sinks]` lives in the TOML file named by the `howdah.config`
php.ini setting. It adds **no new php.ini directives**.

```toml
[sinks]
enabled = true            # master on/off for Layer 3
mode = "detect"           # detect = log only (default); block; off. INDEPENDENT of the global howdah.mode.
observe = false           # true -> the log-first sinks never block and write `proposed: ` lines that
                          # name the allow entry or exception that would cover each call. See below.
# hook = "auto"           # include/eval mechanism on PHP 7.0+: "auto" (default: "compile" when
                          # only eval needs it, "opcode" when include has allow_paths or
                          # [behavior] deny_exec_dirs is set), "opcode" (full coverage, OPcache JIT
                          # off) or "compile" (JIT stays on; a warm-opcache include is not
                          # re-inspected). See below.

[sinks.command_exec]      # system/exec/shell_exec/passthru/popen/proc_open
# mode = "block"          # optional per-sink override; unset inherits sinks.mode. Set allow FIRST.
allow = []                # commands that are fine; anything else is logged (or blocked in block mode)

[sinks.unserialize]       # OFF by default: object unserialize is high-volume
# mode = "detect"         # opt in (log only). "block" refuses non-allowlisted classes.
allow_classes = []        # class names that may be unserialized

[sinks.include]           # include/require. The allowlist check is inert until allow_paths is set.
# mode = "block"          # optional per-sink override for the ALLOWLIST check; unset inherits sinks.mode
allow_paths = []          # directories include/require may load from
# wrapper = "block"       # include/open wrapper-scheme firewall (default BLOCK; "detect"/"off"). See below.
# poison  = "block"       # poisonable-local-target firewall (default BLOCK; "detect"/"off"). See below.
[sinks.eval]              # eval

[sinks.input_correlation] # input_reaches_sink: a request value reached a sink verbatim. See below.
# mode = "detect"         # detect (default, log only) | block | off. Its OWN mode: not inherited from sinks.mode.
# min_value_bytes = 8     # request values shorter than this are not remembered (4..128)
# headers = true          # remember request header values (HTTP_* in $_SERVER)
# body = true             # remember the raw body and the string values of a JSON body
# unserialize = true      # also flag a request value with object tokens reaching unserialize() whole
# outbound_url = false    # opt-in: also flag a request value that is the URL or host of an outbound call (log only, always)

[sinks.sql_query]         # sql_injection_at_query: a request value changes the structure of a database query. See below.
# mode = "detect"         # detect (default, log only) | block | off. Its OWN mode: not inherited from sinks.mode.

[sinks.mysql_escape]      # gb18030 escaping on unpatched PHP (CVE-2026-151070). See below.
# mode = "fix"            # fix (default) | detect (log only, does NOT protect) | off. Its OWN mode: not inherited from sinks.mode.

# New in 1.3. Both are OFF by default and are armed only by an explicit
# per-sink mode (neither sinks.mode nor howdah.mode arms them).
[sinks.phar]              # phar:// guard
# mode = "detect"         # opt in (log only); "block" denies
allow_paths = []          # realpath prefixes allowed even under block
[sinks.ssrf]              # outbound requests to internal addresses
# mode = "detect"         # opt in (log only); "block" denies
allow_hosts = []          # hostname | IP | CIDR; no wildcards
# Hardening on top of the range check (T6). Each is OFF by default, takes
# "detect" or "block", and is independent of mode and of the other two:
# rebind   = "block"      # resolve-at-connect (anti DNS rebinding)
# scheme   = "block"      # only http/https may leave (curl gopher/dict/file/ldap/... refused)
# redirect = "block"      # a curl 3xx to an internal target is not followed
```

### Observe mode: from detect to block

A sink in `detect` tells you a call was not on the list. It does not tell you
what to put on the list. `observe = true` does, the way `[behavior] observe`
does for Layer 4:

- **The log-first sinks never block**, whatever their mode says:
  `command_exec`, the `include` allowlist, `eval`, `unserialize`, `phar`,
  `ssrf` (with `rebind`, `scheme`, `redirect`), `mail`, `preg_eval`,
  `create_function`, `assert`, `callback`, `tls`, `input_reaches_sink` and
  `sql_injection_at_query`.
- **Each of their lines is a proposal.** `action` is `"log"` and `reason` is
  `proposed: <the usual reason>; <what would cover it>`.
- **Every Layer 3 `log` and `block` line gains a `script` field**: the PHP
  file that made the call, spelled exactly as a `script` exception must spell
  it.
- **The `include` allowlist is checked even while `allow_paths` is empty**, so
  you can build the list from nothing. Each directory is proposed once per PHP
  worker.

It does not touch the guards that block by default: `xxe`, `soap_request`,
the include/open firewall (`wrapper`, `poison`), `phar.signature`,
`scheme_case` and `mysql_escape` keep their own modes and keep protecting. (This differs from
Layer 4, whose observe also relaxes its file guards.) A sink that is `off`
stays off: to observe `unserialize`, `phar` or `ssrf`, set its `mode` to
`"detect"` as well.

What a proposal names, and what it never does:

| Rule | Proposes | Never in the line |
|---|---|---|
| `command_exec` | `[sinks.command_exec] allow = ['/usr/bin/convert *']`: the program the command starts with (for `proc_open`'s array form, `argv[0]`) | the arguments, or anything after the first space |
| `include` | `[sinks.include] allow_paths = ['/var/www/html/lib']`: the directory of the file | the file name |
| `phar` | `[sinks.phar] allow_paths = ['/var/www/vendor']`: the directory that holds the archive | the archive name, the path inside it |
| `unserialize` | `[sinks.unserialize] allow_classes = ['App\Cart', 'Item']`: the class names not on the list, at most 8 | properties, values, the payload |
| `ssrf` | `[sinks.ssrf] allow_hosts = ['internal.example']`: the host (already in the detect line) | path, query, credentials |
| the others | `[[exceptions]] rule = 'sinks.eval' with script = this line's script` | the argument |

A program or directory is shown only when it is a plain name: a program is at
most 128 bytes of letters, digits and `_ . + / -`; a directory is at most 255
printable ASCII bytes with no quote or backslash. `DB_PASSWORD=x backup.sh`
starts with an environment assignment, not a program, so nothing of it is
shown. When a list entry cannot be shown, or cannot cover the call (a relative
include, a stream wrapper), the line proposes the script-scoped exception
instead. `mail_injection` lines are marked `proposed: ` and propose nothing:
that rule has no list and does not consult `[[exceptions]]`.

A line from the lab (`lab/integration/observe.sh`, PHP 8.3, built-in server):
`exec('/bin/echo ...')` with `[sinks] mode = "block"` and `observe = true`.
The call ran.

```json
{"action":"log","client_ip":"","layer":3,"method":"GET","reason":"proposed: non-allowlisted command via exec; [sinks.command_exec] allow = ['/bin/echo *'] would cover it","request_id":"1a0c4f2b7d9e3c5a1","rule":"command_exec","schema":2,"script":"/tmp/howdah-obs/app/index.php","ts":"1796522122480","uri":"/index.php","version":"1.8.0"}
```

**The path to `block`.**

1. Set `observe = true` and leave it on for as long as it takes the
   application to do everything it does (a release cycle, a month end, the
   cron jobs).
2. Read what was proposed: `howdah-check rules /var/log/howdah/events.log*`
   lists, per rule, the proposals and the scripts with counts
   ([log-schema.md](log-schema.md#summarising-the-log-howdah-check-rules)).
3. Review each proposal and write the entries you accept. Prefer an exact
   command to `program *`: the pattern allows anything after the program,
   `; another-command` included.
4. When a rule's proposals have stopped (`quiet for N days`), set
   `observe = false` and set that sink's `mode` to `"block"`.

**Read before you paste.**

- A proposal is evidence of what ran, not a recommendation. If the site is
  already compromised, the attacker's commands and include paths are proposed
  like everyone else's. Under local file inclusion the proposed directory is
  the attacker's (`/etc`, `/proc/self`).
- Observe is a phase, not a setting to leave on. While it is on, a log-first
  sink you had already armed does not block. `php --ri howdah` shows a
  `Layer 3 observe` row while it is on.
- The `script` field and the proposed program or directory are paths on your
  server. If those are sensitive in your logs, keep observe off.
- Observing `include` selects the same hook an `allow_paths` list does
  (`hook = "auto"` picks `opcode`, which turns the OPcache JIT off), so that
  what you observe is what arming will see.
- The include proposals are deduplicated per worker in a fixed table of 256
  directories. Past that, one line says the table is full and no further
  directories are proposed by that worker.
- With `observe = false` nothing here applies: no line, field, verdict or
  per-call cost changes.

Layer 2 has no observe key: see "From detect to block" under `[inspect]`.

Verification: `lab/integration/observe.sh` passed on PHP 5.4, 5.6, 7.4, 8.3, 8.4
and 8.6 (the built-in server): observe off leaves the detect line as it was;
observe on with every log-first sink set to `block` blocks nothing and
proposes the program, the include directories (once each), the class names
and the script-scoped exceptions, with no argument, file name or request
value in the log; the include wrapper firewall still blocks; a script whose
name contains `"action":"block"` cannot produce a line a log consumer bans
on; the proposals pasted into the config let the same requests run under
`block` while a command that was never proposed is refused. The `xxe`,
`phar`, `ssrf`, `mail` and `sql_injection_at_query` cases are covered by unit
tests in the core, not by the lab.

### `command_exec`

`allow` patterns are **anchored literal strings with an optional single
trailing `*`** (any suffix). They are not regular expressions.

- `"id"` matches only the command `id`.
- `"/usr/bin/convert *"` matches any command starting with `/usr/bin/convert `.
- A bare `"*"` allows every command (useful to keep the sink silent).

**`proc_open` with an array command (PHP 7.4+).** PHP runs the first element
directly, with the rest as its arguments and no shell. Howdah matches the same
`allow` patterns against the array written as a command line: the elements
joined by single spaces, with any element that is empty or contains a byte
outside `A-Z a-z 0-9 _ @ % + = : , . / -` wrapped in single quotes (a `'`
inside it written `'\''`).

- `"true"` allows `['true']` and nothing else.
- `"/usr/bin/convert *"` allows `['/usr/bin/convert', 'a b.png', 'out.png']`
  (matched as `/usr/bin/convert 'a b.png' out.png`).
- Patterns are anchored at the start, so the program (`argv[0]`) is always
  what is matched first: `['/bin/echo', 'true']` is not allowed by `"true"`,
  and a program whose *name* is `convert x` is written `'convert x'` and is
  not allowed by `"convert *"`.
- Howdah looks at the first 64 elements and the first 8192 bytes. A longer
  command can only be allowed by a `*` pattern whose prefix lies in that
  part; an exact pattern never allows it.
- Elements that are not strings (numbers, objects with `__toString`) are
  converted the way PHP converts them, once, and the caller's array is not
  modified.

### `unserialize`

Off by default. Opt in with `[sinks.unserialize] mode = "detect"` to log
unserialize calls that create objects of classes not listed in `allow_classes`.
Set `mode = "block"` only after the log shows your application's legitimate
classes are all in `allow_classes`.

### `include` / `require` and `eval`

Active in detect and block modes. `include`/`require` is **inert until
`allow_paths` is set**. Blocking stops the included file or evaluated code from
running and the script continues. As always, the argument is never logged.

- **PHP 7.0+:** a runtime opcode handler by default, which is not affected by
  opcache; or, with `[sinks] hook = "compile"`, the compile-time check below.
  An operand that is not a string (`include $obj` with a `__toString`,
  `eval($n)`) is converted by PHP first and judged at compile time even under
  the opcode handler, so for that operand alone the warm-opcache limit below
  applies to `include` (`eval` is never cached and is always judged).
- **PHP 5.x (new in 1.3):** a compile-time check (`zend_compile_file` /
  `zend_compile_string`). `eval` is never cached, so it is fully covered. An
  `include` served from a **warm opcache** is not compiled again and is **not
  re-inspected**, so already-cached application files are not checked.

#### `wrapper` / `poison`: the include/open stream-wrapper firewall

Separate from the `allow_paths` allowlist above, and **enforced by default**,
is a firewall that classifies the fully resolved target (the string after
concatenation, variables and decoding, which an in-process hook sees but a
network WAF cannot). It governs both `include`/`require` and the file-open sinks
`fopen`, `file_get_contents` and `readfile`, through two keys under
`[sinks.include]`:

- **`wrapper`** (default `block`) — the stream-wrapper scheme. For
  `include`/`require`, every non-`file` wrapper is refused: `php://filter`
  chains, `php://input`, any other `php://*`, `data:`, `expect://`, remote
  `http(s)`/`ftp(s)` and any other scheme (`zip://`, `compress.*://`, …).
  Including a stream wrapper is never legitimate. `phar://` is **left to the
  `phar` sink** (not double-guarded). For the file-open sinks the set is tighter
  — only the near-zero-benign-use wrappers `php://filter`, `data:` and
  `expect://` — so `file_get_contents('php://input')` (reading the request
  body), `fopen('php://temp'|'php://memory', …)` and remote fetches (the `ssrf`
  sink's job) are never false positives.
- **`poison`** (default `block`) — a tight poisonable-local-target set:
  `/proc/self/environ` and other `/proc/*`, a file under the runtime
  `session.save_path`, and PHP's configured `error_log`. These are the classic
  LFI->RCE log/session/proc poisoning sinks; nothing legitimate includes or
  opens them. The match is anchored at the effective root (so a relative
  `templates/…` or a plain app path never matches) and the `error_log` match is
  exact.

Both keys are **independent of the global `howdah.mode` and of `sinks.mode`**,
like `xxe` and `cgi_arg_injection`: `block` (the default) refuses, `detect`
logs only, `off` disables. A global `howdah.mode = off` or `[sinks] enabled =
false` silences them. A block is a clean sink neutralization, not a
request-level refusal: the `include` is skipped (returns `false`) or the open
returns `false`, and the **script continues and the worker survives**. Rules:
`include_wrapper` (the include path) and `file_open` (the open sinks), both
Layer 3, Standard. Only a scheme/category label (`php://filter`, `data://`,
`proc_environ`, `session`, `log`, …) and the guarded function name are logged;
the target content is not. The file-open sinks are hooked whenever this firewall
is armed. On PHP 5.x the firewall rides the compile-swap and shares its
warm-opcache caveat (an already-cached include is not re-inspected); an attack
include of a wrapper/poison target is a dynamic cache-miss, so it is compiled
and seen.

#### `hook`: the include/eval mechanism and OPcache JIT

PHP's OPcache JIT refuses to run alongside any extension that installs a user
opcode handler (`zend_jit_check_support` logs "JIT is incompatible with third
party extensions that setup user opcode handlers. JIT disabled."). The
`include`/`eval` guard on PHP 7.0+ is such a handler. Up to 1.4.0 Howdah
installed it unconditionally at startup, so loading Howdah turned the JIT off
on PHP 8 even with `[sinks] enabled = false`. Now:

- **A hook is installed only when something needs it**, decided once at
  startup from the config: the include/open firewall (`wrapper`/`poison`) is on
  (it is, in the shipped defaults: `block`), or the `eval` sink is on (it is:
  `detect`), or the `include` sink is on **and** has `allow_paths` (with no
  `allow_paths` it never produces an event, so it needs no hook), or Layer 4
  `[behavior] deny_exec_dirs` is set (its `require`d-file check runs in the same
  hook). With all of those off nothing is installed and the JIT stays on. Like
  every other key, changing these needs a php-fpm/Apache restart.
- **`hook = "auto"` (the default)** picks the mechanism from what needs it:
  `compile` when only `eval` and/or the include firewall need it (the compile
  pointers cover every `eval`, and an attack include of a wrapper/poison target
  is a dynamic cache-miss that the compile swap still sees, so the opcode
  handler would only cost the JIT), `opcode` when `include` has `allow_paths` or
  `deny_exec_dirs` is set (the cases where an *already-cached* include matters).
  So **a default install keeps the JIT on** with the firewall and `eval` fully
  guarded.
- **`hook = "opcode"`:** the opcode handler. Full coverage: every
  `include`/`require` and `eval`, including files served from a warm opcache.
  The JIT is off. Whenever the opcode handler is what gets installed
  (explicitly, or `auto` choosing it) and `opcache.jit` /
  `opcache.jit_buffer_size` in php.ini say the JIT is on, Howdah writes one
  line to the SAPI error log at startup saying PHP will turn it off and naming
  `hook = "compile"` as the way to keep it on.
- **`hook = "compile"`:** the `zend_compile_file` / `zend_compile_string`
  pointer swap, the mechanism PHP 5.x always uses. The JIT check does not look
  at it, so the JIT stays on. `eval` is still fully covered (it is never
  cached). The trade-off is the 5.x one: **an `include` served from a warm
  opcache is not compiled again and is not re-inspected**; only the first
  compile of a file after a worker starts or the cache is invalidated is
  checked (`lab/integration/jit.sh` shows two includes of the same file
  logging two events in `opcode` mode and one in `compile` mode).
  `opcache_compile_file()` also goes through this hook and is treated as an
  include. Files `require`d by an `opcache.preload` script (PHP 7.4+) are
  compiled at server startup, outside any request, and are chained through
  unguarded: no event, nothing refused. A blocked `require_once` /
  `include_once` still marks the file as included (PHP records it before
  compiling), so a later `include_once` of the same path in that request
  returns `true` without running it, as on 5.x. The Layer 4 `deny_exec_dirs`
  `require`d-file check runs in whichever mechanism is installed and shares
  its caveat.
- **Load Howdah from php.ini, never with `dl()`.** The hooks are installed
  for the life of the process; a `dl()`'d module is unloaded at request end
  and would leave them dangling, so MINIT refuses a `dl()` load with one line
  in the SAPI error log and PHP reports the `dl()` as failed.
- `php --ri howdah` / `phpinfo()` show the result and why:
  `Include/eval hook => none | opcode handler (JIT disabled by PHP; <why>) | compile pointer (JIT compatible; <why>)`
  where `<why>` is `auto: include firewall on`, `auto: eval only`,
  `auto: include allow_paths set`, `auto: deny_exec_dirs set` or `configured`
  (the JIT parentheticals appear on PHP 8.0+, where the JIT exists).

The rest of Layer 3 (`command_exec`, `unserialize`, `phar`, `ssrf`) and
Layers 1, 2 and 4 are function-table swaps, stream-wrapper proxies and
request hooks; none of them affects the JIT. Verified on PHP 8.1 and 8.3
(`opcache_get_status()['jit']['on']`), with the compile-mode behaviour also
checked on 7.4 and 5.6.

### `phar`

**Off by default.** Enable with `[sinks.phar] mode = "detect"` (log) or
`"block"` (deny). `[sinks] mode = "block"` and the global `howdah.mode` do
**not** arm it; only an explicit `[sinks.phar] mode` does. `allow_paths` is a
list of realpath prefixes that stay allowed even under `block` (for example your
own vendored phars). Blocking makes the open fail the way a missing file does:
PHP raises its normal "failed to open stream" warning and the script continues.

- **PHP 5.x and 7.x:** covers phar metadata deserialization triggered through the
  wrapper (filesystem functions and `include` on a `phar://` URL).
- **PHP 8.x:** detection and denial of `phar://` use only. PHP 8.0 removed the
  automatic deserialization, so there is **no deserialization claim** here.
- **Not covered:** the direct Phar API (`new Phar`, `PharData`,
  `Phar::loadPhar`, `Phar::mapPhar`, `Phar::getMetadata`) unserializes before
  any wrapper operation. Calling `stream_wrapper_unregister('phar')` then
  `stream_wrapper_restore('phar')` is untested and could drop the guard. If
  another extension re-registers `phar` after Howdah, or phar is built
  statically into PHP, the guard fails open.

### `ssrf`

**Off by default.** Enable with `[sinks.ssrf] mode = "detect"` or `"block"`.
Like `phar`, it is armed only by an explicit per-sink mode, never by
`[sinks] mode` or `howdah.mode`. `allow_hosts` takes exact hostnames, IP
addresses and CIDRs; wildcards and malformed CIDRs are rejected when the config
loads.

Hooked: `file_get_contents`, `fopen`, `get_headers`, `fsockopen`, `pfsockopen`,
`stream_socket_client`, and curl (`curl_exec`, tracked through
`curl_init`/`curl_setopt`/`curl_setopt_array`). Every address a host resolves to
is checked, and a hit on a reserved or internal range is a match.

- **DNS cost:** enabling it adds one `getaddrinfo` per distinct outbound host
  (cached for the request). There is **no timeout**: a stalled DNS server stalls
  the call. This is why it is off by default.
- **Best effort, not a connection-time boundary.** `mode` alone resolves the
  host when the call is made and PHP / libcurl resolve it again at connect. It is
  bypassed by DNS rebinding, redirects to a new host, `curl_multi_*` (not
  hooked), `CURLOPT_RESOLVE` / `CURLOPT_CONNECT_TO`, and a non-string or absent
  `CURLOPT_URL`. The opt-in `rebind`, `scheme` and `redirect` knobs below close
  several of these where PHP allows it, and say plainly where they cannot.
- **Not hooked:** `copy`, `file`, `readfile`, `SoapClient`, `DOMDocument::load*`
  and `simplexml_load_file` can still make outbound requests unseen.
- **Side effects of a block:** a blocked `fsockopen` / `stream_socket_client`
  leaves `$errno` and `$errstr` unset; a blocked `curl_exec` returns false with
  `curl_errno` 0 and an empty `curl_error`.
- A host that resolves to **more than 32 addresses**, or a host longer than 256
  bytes, is treated as suspicious — logged, and blocked when armed — never
  silently skipped, so an attacker DNS answer cannot hide an internal address
  past the cap. A curl URL longer than 8192 bytes is likewise treated as
  suspicious rather than parsed from a truncated copy, so a padded `#fragment`
  or a long userinfo cannot steer the cut to drop the handle out of the guard. Literal-IP decoding mirrors glibc `inet_aton`; libcurl and musl
  parse some encoded forms differently, so the resolved addresses are the
  authority. The host parse matches PHP and libcurl on the tricky shapes: a
  `\` before `@` stays in the userinfo (the host is taken after the last `@`),
  an unknown or nesting scheme (`dict://`, `compress.zlib://http://…`) is peeled
  so the inner host is still classified, and an out-of-range or garbage port
  classifies the host with no port rather than dropping it. A **NUL anywhere in
  the authority** is treated as suspicious (blocked when armed): no legitimate
  host has one, and PHP's URL parser (keeps the userinfo) and libc (stops at the
  NUL) would otherwise resolve to different hosts, so both `public\0@127.0.0.1`
  and its mirror `127.0.0.1\0@public` are caught.
- **`allow_hosts` requires every resolved address.** A name is allowed by an IP
  or CIDR entry only when *all* of its resolved addresses match it; a name that
  answers `[an allowed address, 169.254.169.254]` is **not** allowed (PHP could
  connect to the internal one). A hostname entry trusts the name itself — pair
  it with the `rebind` knob for resolve-time safety.
- **Not tracked:** a URL handed to curl (`curl_init`, `curl_setopt`,
  `curl_setopt_array`) as a `Stringable` object instead of a string (the
  stream functions `fopen`, `file_get_contents`, `get_headers`, `fsockopen`,
  `pfsockopen` and `stream_socket_client` do see a `Stringable`), a
  `curl_setopt` using the numeric option id (`10002`) instead of the
  `CURLOPT_URL` constant, and more than 256 live curl handles at once (the
  per-request handle map is bounded and fails open when full).

#### SSRF hardening: `rebind`, `scheme`, `redirect`

Three opt-in knobs sit beside the range check. Each is **off by default**,
takes `"detect"` or `"block"`, and is **independent** of `mode`, of
`[sinks] mode` and of the other two (a global `howdah.mode = off` or
`[sinks] enabled = false` still silences them). They log as the same `ssrf`
rule (so `[[exceptions]]` `rule = "ssrf"` applies) and never log a URL, path or
query: only a scheme *category*, or host, port, resolved IP and class.

```toml
[sinks.ssrf]
mode     = "block"        # the range check at call time (above)
rebind   = "block"        # resolve-at-connect
scheme   = "block"        # only http/https may leave
redirect = "block"        # a curl 3xx to an internal target is not followed
allow_hosts = ["api.partner.example", "10.0.5.0/24"]
```

**`scheme`: only `http` and `https` may leave.**

- *curl:* `gopher://`, `dict://`, `file://`, `ldap(s)://`, `tftp://`,
  `ftp(s)://`, `sftp`, `scp`, `smb`, `imap`, `pop3`, `smtp`, `telnet`, `rtsp`,
  `rtmp`, `mqtt` and any unknown scheme are refused, plus libcurl's host-prefix
  protocol guess for a scheme-less URL (`ftp.example.com` is FTP; likewise
  `dict.`, `ldap.`, `imap.`, `smtp.`, `pop3.`). `file://` reads a local file and
  `gopher://` / `dict://` smuggle raw bytes to an internal service (Redis,
  memcached), which is why curl gets an allowlist, not a denylist.
- In `block` the curl handle is also given `CURLOPT_PROTOCOLS = HTTP|HTTPS` at
  `curl_exec`, so libcurl itself refuses anything else, redirect hops included,
  even where Howdah's URL parse and libcurl's differ. That **overrides a script's
  own `CURLOPT_PROTOCOLS`** on that handle.
- *`file_get_contents`, `fopen`, `get_headers`:* only the remote wrappers are
  refused (`ftp`, `ftps`, `sftp`, `scp`, `gopher`, `dict`, `ldap(s)`, `tftp`,
  `telnet`, `smb`, `imap`/`pop3`/`smtp`, `ssh2.*`). `http`, `https` and the local
  wrappers (`file`, `php`, `data`, `glob`, `zip`, `compress.*`) are untouched;
  `phar` stays the `phar` sink's and `php://filter` / `data:` / `expect://` the
  include/open wrapper firewall's. The socket openers (`fsockopen`, ...) take
  `tcp://` / `ssl://` transports, not URLs, so `scheme` does not apply to them.
- `allow_hosts` does not apply (it names destinations; this is a protocol
  policy). Exempt a trusted script with `[[exceptions]]`.
- Log: `ssrf scheme via curl: scheme=gopher is not http/https`. The label is the
  scheme (`other` for an unknown one, `guessed-ftp` for the host-prefix guess).

**`rebind`: validate the address the connection really uses.** The range check
resolves the host when the call is made and PHP / libcurl resolve it again when
they connect, so a name can answer "public" to the first lookup and "internal"
to the second. `rebind` closes that gap *where PHP lets it be closed*, and the
guarantee differs per path:

| Path | What `block` does | What it guarantees | What it cannot do |
|---|---|---|---|
| `curl_exec`, PHP 5.5+ | Judges the resolved set, then **pins** it into the handle with `CURLOPT_RESOLVE` (`host:port:ip`; a comma list on libcurl 7.59+, otherwise the first address). After the transfer it judges `CURLINFO_PRIMARY_IP`. | For the first hop libcurl connects to exactly the addresses that were checked; a rebinding name's second answer is never asked for. | Redirect hops are not pinned (the last hop is judged after the fact, see below). An IPv6-only host is not pinned (only the after-the-fact check applies). A literal IP has nothing to rebind. |
| `curl_exec`, PHP 5.4 | PHP 5.4 has no `CURLOPT_RESOLVE`, so **nothing is pinned**. After the transfer `CURLINFO_PRIMARY_IP` (the address libcurl connected to) is judged and an internal one discards the response. | The response never reaches the script. | The request **was sent** to the internal address (a body already streamed to `CURLOPT_FILE` / `WRITEFUNCTION`, or echoed without `RETURNTRANSFER`, is out too). |
| `fsockopen`, `pfsockopen`, `stream_socket_client` | After the connect, the **peer address of the returned stream** (what `getpeername` reports) is judged; an internal peer closes the stream the way `fclose` would and the call returns false. | Authoritative for the address the kernel used, however the name was resolved; nothing has been written yet (the script never held the stream). | The TCP handshake happened (a connect oracle). An unconnected `STREAM_CLIENT_ASYNC_CONNECT` socket and `unix://` are not judged. |
| `fopen` of a URL | The same peer check on the returned stream. | The script cannot read the response. | The HTTP request had already been sent when `fopen` returned. |
| `file_get_contents`, `get_headers` | **Nothing**: no stream or peer comes back. Only the call-time range check applies. | none beyond `mode` | A rebinding name is served. |

- It judges with the same classifier and `allow_hosts` as `mode`, so a host,
  IP or CIDR you allow is accepted at connect time too. It does not need `mode`:
  `rebind = "block"` alone refuses a curl name that resolves to an internal
  address at call time, before the connect, on every PHP version (pin or no pin).
- *Ordering:* Howdah resolves with `getaddrinfo(AF_UNSPEC)` through the system
  resolver (RFC 6724 sorting and `gai.conf` apply) and pins the IPv4 addresses in
  the order returned; a name with A and AAAA records is pinned to its IPv4 set.
  On libcurl before 7.59 only the first address is pinned, so a dead first A
  record is not retried against the others.
- *Resolve failure is fail-open (as for `mode`):* a name that does not resolve
  when Howdah looks it up is allowed and cannot be pinned, so a resolver that
  fails the first query and answers the second still gets through to libcurl's own
  lookup; the after-the-fact check then judges the address it connected to (the
  request has been sent by then).
- A pin lives on the handle (libcurl keeps `CURLOPT_RESOLVE` entries until the
  handle is freed or the entry is replaced); Howdah re-pins at every `curl_exec`
  from that request's own resolution.
- A proxy (`CURLOPT_PROXY`, or `http_proxy` / `https_proxy` / `all_proxy` in the
  environment) means the connection goes to the proxy, which resolves the target
  itself: neither the pin nor the connected-address check is applied. A script's
  own `CURLOPT_RESOLVE` / `CURLOPT_CONNECT_TO` also suppresses the pin; the
  connected-address check still catches it.
- Log: `ssrf rebind via curl-connect: host=H port=P ip=I class=C` (the connected
  address), `curl-resolve` (the set about to be pinned), `tcp-connect` (sockets),
  `stream-connect` (`fopen`). `detect` pins nothing and discards nothing.

**`redirect`: a curl `3xx` to an internal target is not followed.**

- When `CURLOPT_FOLLOWLOCATION` is on (via `curl_setopt` or `curl_setopt_array`)
  and the script has not set its own `CURLOPT_HEADERFUNCTION`, Howdah installs an
  internal function, `howdah_curl_header_guard`, as the handle's header callback
  at `curl_exec`. libcurl hands it every response header line *before it acts on
  it*. On a `3xx` `Location` that is absolute or scheme-relative (`//host/..`),
  whose host resolves to a reserved or internal address (the `mode` classifier,
  `allow_hosts` honoured), or whose scheme is not http(s) while `scheme` is armed,
  it returns a wrong length and libcurl aborts with `CURLE_WRITE_ERROR`
  (`curl_errno` 23): the redirect is never followed, so the internal service is
  never contacted. A relative `Location`, a `Location` on a non-3xx response and
  `FOLLOWLOCATION` off are not new targets.
- The function is registered at PHP startup, and only when `redirect` or `scheme`
  is armed (it is visible in `get_defined_functions()['internal']`); a default
  install registers nothing.
- Log: `ssrf redirect via http: host=H port=P ip=I class=C`.
- **Not covered:** a script that sets its own `CURLOPT_HEADERFUNCTION` together
  with `FOLLOWLOCATION` (its hops are only judged after the fact when `rebind` is
  armed); `curl_multi_*`; the PHP http stream wrapper's own redirect following
  (`file_get_contents` / `fopen` follow up to 20 redirects internally and Howdah
  never sees the hops: pass `'follow_location' => 0` in the stream context, or use
  curl); and a hop to a *rebinding name*, which passes the hop check and is only
  caught after the fact by `rebind` (the request was sent). Libraries that follow
  redirects themselves (WordPress's curl transport and Guzzle do) call `curl_exec`
  once per hop, so every hop gets the full call-time check.

**Why not `CURLOPT_PREREQFUNCTION` / `CURLOPT_OPENSOCKETFUNCTION`?** They are the
right tools (they see the address libcurl is about to connect to, once per hop)
but they are C callbacks on the `CURL*`, which PHP keeps in a private `php_curl`
struct whose layout differs per PHP version and whose headers are not installed
on 5.x/7.x builds. PHP exposes `CURLOPT_PREREQFUNCTION` as a PHP callable only
from 8.5 (libcurl 7.80+) and `CURLOPT_OPENSOCKETFUNCTION` not at all, so Howdah
uses the controls every supported PHP shares: `CURLOPT_RESOLVE`,
`CURLOPT_PROTOCOLS`, `CURLOPT_HEADERFUNCTION`, `CURLINFO_PRIMARY_IP` and the
stream peer name. Howdah sets `CURLOPT_PROTOCOLS` (`scheme = "block"`) and
`CURLOPT_RESOLVE` (`rebind = "block"`) only in `block`; the header callback for
`redirect` / `scheme` is installed in `detect` too (it only observes there and
never aborts). All of it goes through `curl_setopt` with errors silenced and is
not logged.

Verified by `lab/integration/sinks_fastfollow.sh` on PHP 5.4, 5.6, 7.0, 7.4, 8.0,
8.1, 8.3 and 8.5 against a loopback target, a DNS server that rebinds a name from
a decoy to `127.0.0.1` after the first answer, and a self-signed HTTPS target; the
known gaps above are pinned by checks that fail if they ever close. Results in
`docs/coverage-data.md`.

### Input-to-sink correlation (`input_reaches_sink`)

Howdah sees both ends of a request in one process: the values on the way in,
and the argument of every guarded sink. This rule connects them. It writes an
`input_reaches_sink` event when **a value that arrived in this request is in a
sink's argument byte for byte, in a position where it acts as command or
code**. It logs by default and never logs the value.

```toml
[sinks.input_correlation]
mode = "detect"        # detect (default) | block | off
min_value_bytes = 8    # 4..128
headers = true         # request header values
body = true            # the raw body, and JSON body string values
unserialize = true     # the unserialize target
outbound_url = false   # the outbound-call target: opt-in (log only, whatever the mode)
```

**Sources.** The `reason` names one of:

| Source | What is remembered |
|---|---|
| `get`, `post`, `cookie` | each decoded value PHP registers (urlencoded and multipart fields) |
| `json` | each string value of a JSON request body, decoded as `json_decode` decodes it, at any depth. Keys are not values. Read as JSON by `Content-Type` (`application/json`, `text/json`, `+json`) or when the body starts with `{` or `[` |
| `body` | the raw request body as one value, for `system(file_get_contents('php://input'))`. Every body that is not multipart |
| `header` | each request header value (`HTTP_*` in `$_SERVER`). Never scanned by Layer 2 |

`headers = false` drops the last row, `body = false` the two before it.

**When a body is known.** PHP reads a POST body before the script starts, so
its values are known for the whole script. A PUT, PATCH or DELETE body is read
only when the script reads `php://input`; its values are known from that
moment. Howdah does not read a body early: a script cannot pass body bytes to
a sink before it has read them. Measured on PHP 5.4, 5.6, 7.4 and 8.3 with the
built-in server and on 5.6 and 8.3 with php-fpm behind nginx.

| Sink class | Functions | Matches that count |
|---|---|---|
| command | `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open` | whole, start, inside |
| program | `proc_open` with an array command (PHP 7.4+): its first element | whole only |
| code | `eval`; string `assert` and `create_function` (PHP before 8.0) | whole, start, inside |
| path | `include` / `require` | whole only |
| serialized | `unserialize` | whole, and only when the value contains an object (`O:` / `C:`) |
| outbound | `file_get_contents`, `fopen`, `get_headers`, `fsockopen`, `pfsockopen`, `stream_socket_client`, `curl_exec` | whole URL, or exactly the host / `host:port`. **Log only** |

The event's `reason` names the input source, the function and the match kind,
for example `post value reached system verbatim (whole argument)`:

- **whole argument**: the argument *is* the value (`system($_POST['c'])`,
  `eval($_POST['x'])`, `include $_GET['f']`).
- **start of argument**: the argument begins with the value
  (`system($_GET['c'] . ' 2>&1')`): the request chose the program, or the first
  statement.
- **inside argument**: the value is elsewhere in the argument, contains
  characters that are syntax where it sits, and is not inert inside a
  single-quoted literal. In a shell command that means an operator (`; | & < >
  ( ) $`, a backtick, a quote, a backslash or a newline) outside quotes, or
  `$`, a backtick, `"` or `\` inside double quotes. In PHP code it means
  anything other than letters, digits, `_ . + -` and whitespace outside a
  string, `$`, `"` or `\` inside a double-quoted string.

- **whole argument, serialized object** (`unserialize`): the argument is the
  value, and it holds at least one serialized object. A request that supplies
  scalars or arrays to `unserialize()` is not an event. The `unserialize`
  sink's own rule and `allow_classes` are separate and unchanged; this works
  with that sink off (the default). `block` makes the call return `false`.
- **whole URL** / **URL host** (outbound calls, **off by default**: set
  `outbound_url = true`): the target of the call is the
  value, or the value is exactly its host (or `host:port`). A local file path
  never matches. This is **never refused**, even with `mode = "block"`: an
  application that fetches a URL it was given (a webhook sender, an importer,
  an image proxy) does this by design, and will write one event per use, which is
  why the target is opt-in. If you turn it on, give such a script an
  exception. It needs the
  outbound-call hooks, which the default configuration installs.

**`proc_open` with an array command** runs a program with no shell, so the
rule asks a different question there: did the request choose the *program*? It
is an event when a value **is** the first element (`proc_open([$_GET['tool'],
'-v'], ...)`, reported as *whole argument*). A value passed as any later
element is not an event: nothing parses it, and that is the safe way to hand
input to a program. The one exception is a shell run with `-c`: when the first
element is `sh`, `bash`, `dash`, `ash`, `ksh` or `zsh` (in any directory)
and the second is exactly `-c`, the third element is a shell command line and
is judged like `system()`'s argument.

So these are **not** events: a value passed through `escapeshellarg()` (it sits
inside single quotes and has no quote of its own), a value written into eval'd
code with `var_export()`, a plain word, number or file name spliced into a
command or into code, and a template name concatenated into an include path
(include matches are whole-argument only).

**Mode.** `mode` belongs to this rule alone. It does not inherit `sinks.mode`
(setting `[sinks] mode = "block"` does not make this rule block) and it does not
depend on the mode of the sink it watches: with `[sinks.command_exec] mode =
"off"` the correlation at `system()` still works. `block` refuses the call the
way the sink's own block does (the function returns `false`, the include or
eval is skipped; the script continues). A global `mode = "off"` or `[sinks]
enabled = false` silences it. One call can write two events, the sink's own and
this one.

**What it needs.** Nothing from `[inspect]`: values are remembered by the same
input filter, whether or not Layer 2 scanning is enabled, and outside its scan
budgets. The command functions are always hooked. `eval` and `include` are
seen through the include/eval hook, which is installed in the default
configuration and whenever the include firewall, `eval`, `include.allow_paths`
or `[behavior] deny_exec_dirs` is on; if you turn all of those off, no hook is
installed and this rule does not see `eval`/`include`. `assert` and
`create_function` are seen while that legacy sink's mode is not `off`.

**Cost and bounds.** At most 128 values of at least `min_value_bytes` bytes
are remembered per request, by their first 128 bytes, plus the raw body, in a
fixed table of about 20 KiB inside the worker (no allocation). A worker that
has seen a JSON body also keeps one 16 KiB buffer for the string being read.
Both are zeroed when the request ends. Each of `get`, `post`, `cookie`, `json`
and `header` has 16 slots no other source can take. When a request carries
more values than fit, the ones kept are a random sample chosen with a key the
client cannot know, drawn anew for each request: padding a request with junk
lowers the chance that a given value is remembered but cannot push it out for
certain, and junk in one source never displaces another source's 16. A sink
call in a request that carried no such value costs nothing extra; otherwise one
pass over the first 64 KiB of the argument. `min_value_bytes` defaults to 8
because shorter values (`1`, `en`, `date`, `status`) coincide with fixed
commands and code; the price is that one-word probes such as `id` or `whoami`
are not seen. Lower it to 6 if you prefer that trade.

**Exceptions.** `rule = "sinks.input_reaches_sink"` with the sink facets
(`script`, `script_sha256`, `uri`, `client_cidr`), for the admin console or
deploy tool that runs what it is sent.

**Limits.**

- **Transformed input is not seen**: anything decoded, trimmed, escaped or
  otherwise changed between the request and the sink
  (`system(base64_decode($_POST['c']))`). PHP's own URL decoding does not
  count; the rule compares the decoded value the script sees.
- **Not seen as sources:** XML and other structured bodies (only as the raw
  body), uploaded file contents, the URL path, parameter names and JSON keys,
  and headers a script reads without `$_SERVER` (`getallheaders()`,
  `getenv()`): PHP registers header values only when it builds `$_SERVER`.
- **An argument PHP converts to a string is seen as that string** (an int, a
  float, an object with `__toString`). In a `proc_open` array command only the
  program and a plain `sh -c` command line are compared, as described above:
  not other arguments, not `bash -lc`, `env sh -c` or `busybox sh -c`, and not
  elements past the 64th or bytes past 8192.
- Values shorter than `min_value_bytes` are not remembered.
- **Padding still helps an attacker, in proportion.** With more values in one
  source than the table holds, a given value is remembered with a chance of
  about slots / values: no less than roughly 6% for GET or POST (bounded by
  `max_input_vars`), and about 0.5% for a JSON body filled to the 256 KiB that
  is read. A JSON string that starts after the first 256 KiB is not seen.
- Long values, and the raw body, are compared by their first 128 bytes and
  their length.
- Outbound calls: only the functions listed above (`readfile`, `file`, `copy`,
  `curl_multi_exec`, `SoapClient` and socket extensions are not seen), and a
  redirect target is not compared.
- `unserialize`: whole argument only, and `unserialize(base64_decode(...))` is
  transformed input.
- Option injection with no shell metacharacter (`--output=/x`) inside a longer
  command is not an event.
- The quoting model is small (quotes and backslash; PHP comments). Heredocs,
  `$(...)` nesting and shell comments are not modelled.
- `include`: whole argument only; with the default compile hook
  `include_once`/`require_once` see a resolved path, so a relative value does
  not match there, and an include served from a warm opcache is not seen.
- A fixed argument that happens to equal a request value of 8 or more bytes is
  an event. That is why the default is `detect`.

Verified by `lab/integration/input_sink.sh` on PHP 5.6, 7.4 and 8.3, including
the benign request corpora replayed against an application that reaches every
correlated sink (zero events required), and by
`lab/integration/correlation_sources.sh` (the body, JSON and header sources,
the table, `unserialize` and outbound calls, and a benign JSON corpus) on PHP
5.4, 5.6, 7.4 and 8.3 with the built-in server and on 5.6 and 8.3 with php-fpm
behind nginx. Design:
`docs/superpowers/specs/2026-12-05-howdah-input-sink-correlation-design.md` and
`docs/superpowers/specs/2026-12-06-howdah-correlation-sources-design.md`.

### SQL injection at the final query (`sql_injection_at_query`)

Layer 2 looks at a request value and asks whether it resembles SQL. This rule
asks the question where the answer is known: at the call that hands the query
to the database. It writes one `sql_injection_at_query` event when **a value
that arrived in this request is in the query text byte for byte and changes
the query's structure**: it ends the string literal it was put in, or it adds
tokens where the application meant one value. A value that stays inside its
literal, or is one number, one word, or a plain list of them, is not an event,
however much it looks like SQL. Bound parameters are never query text and are
never an event.

```toml
[sinks.sql_query]
mode = "detect"        # detect (default, log only) | block | off
```

`mode` is its own. It is not inherited from `[sinks] mode` and a global
`mode = "block"` does not arm it; only `[sinks.sql_query] mode = "block"`
does. A global `mode = "off"` or `[sinks] enabled = false` silences it. With
`mode = "off"` no database function is hooked. There is no new `php.ini`
directive.

The rule reads the same table of request values as `input_reaches_sink`
(GET, POST and cookie values, JSON body strings, the raw body, request
headers), so `min_value_bytes`, `headers` and `body` under
`[sinks.input_correlation]` apply to both, and the table is filled when either
rule is on. Unlike `input_reaches_sink`, this rule ignores the whitespace
around a value (an application that calls `trim()` first is still seen), and
a value longer than 128 bytes is recognised whole by its first 128 bytes plus
a keyed hash of the rest.

**Calls watched.** Only the extensions that are loaded are hooked; the
`SQL query guard` row of `php --ri howdah` names them.

| Extension | Functions and methods | Query text read as |
|---|---|---|
| mysqli | `mysqli_query`, `mysqli_real_query`, `mysqli_multi_query`, `mysqli_prepare`, `mysqli_stmt_prepare`, `mysqli_execute_query` (8.2+) and the `mysqli::` / `mysqli_stmt::` methods of the same names | MySQL |
| PDO | `PDO::query`, `PDO::exec`, `PDO::prepare`, on `PDO`, on classes that extend it, and on the driver classes of PHP 8.4+ (`Pdo\Mysql`, `Pdo\Sqlite`, ...) | by driver: `mysql` as MySQL; `sqlite`, `pgsql` and the others as standard SQL |
| mysql (PHP 5.x) | `mysql_query`, `mysql_unbuffered_query`, `mysql_db_query` | MySQL |
| SQLite3 | `SQLite3::query`, `SQLite3::exec`, `SQLite3::prepare`, `SQLite3::querySingle` | standard SQL |
| pgsql | `pg_query`, `pg_query_params`, `pg_prepare` | standard SQL |

For the prepare calls the text judged is the statement template. A value that
was concatenated into the template is seen; a value passed to `execute()`,
`bindValue()`, `bind_param()`, `pg_query_params()`'s array or
`mysqli_execute_query()`'s array is not query text and is not looked at.

**What counts.** The query is split into tokens (string literals, quoted
identifiers, comments, numbers, words, punctuation) by a small lexer that
knows the two dialect families, and each place the value sits is judged:

| The value | Event | `reason` ends with |
|---|---|---|
| is the entire statement | yes | `(is the whole query)` |
| starts inside a `'...'` or `"..."` literal and ends it | yes | `(breaks out of a string literal)` |
| starts inside a `` `...` `` identifier and ends it | yes | `(breaks out of a quoted identifier)` |
| starts or ends a comment (`--`, `#`, `/* */`) | yes | `(spans a comment boundary)` |
| outside a literal, starts with a number and is more than a plain list | yes | `(adds tokens in a numeric context)` |
| outside a literal, anything else that is more than a plain list | yes | `(adds tokens outside a literal)` |
| stays inside one string literal, whatever it contains | no | |
| stays inside one comment | no | |
| outside a literal: one number, one word or dotted name (`created_at`, `t.col`) | no | |
| outside a literal: a comma-separated list of those, each optionally followed by `ASC` or `DESC` (`1,2,3`, `name asc, created_at desc`) | no | |

So `intval()`, a column name checked against a whitelist, an `IN (...)` list
of integers, an escaped search term full of SQL words and apostrophes, and a
JSON document stored in a column are all silent. `WHERE id = 1 OR 1=1`,
`' OR '1'='1`, `0 UNION SELECT ...`, `1; DELETE ...` and `1 -- ` are events.

**MySQL or standard SQL.** The two families disagree about the backslash
(MySQL: `\'` is an escaped quote; standard SQL: the backslash is a byte and the
quote ends the literal), about `#` (a MySQL comment) and about `--` (MySQL
needs whitespace after it). The reading follows the extension, as the table
above says. When the PDO driver's name cannot be read, both readings are
tried and the query is an event only when both say so. On a MySQL connection a value
whose own `\'` is all that keeps it inside its literal is also an event: a
server running with `NO_BACKSLASH_ESCAPES` would read that quote as the end of
the literal. A value ending in a backslash that swallows the application's
closing quote is an event for the same family.

**Block.** With `mode = "block"` the database function is not called and the
query never reaches the server. What the caller sees:

| Call | Result of a refused query |
|---|---|
| mysqli, mysql, pgsql functions and methods | returns `false`. No exception, even under `MYSQLI_REPORT_STRICT`; `mysqli_error()` and `mysqli_errno()` are unchanged, because the driver was never entered |
| `SQLite3::query`, `exec`, `prepare`, `querySingle` | returns `false`; `lastErrorCode()` is unchanged |
| `PDO::query`, `exec`, `prepare` with `ERRMODE_EXCEPTION` (the default since PHP 8.0) | throws `PDOException` with the message `Howdah: query refused (sql_injection_at_query)`, code `0`, `errorInfo` unset |
| the same with `ERRMODE_WARNING` | an `E_WARNING` with that message, then `false` |
| the same with `ERRMODE_SILENT` | `false`; `errorCode()` and `errorInfo()` are unchanged |

Howdah does not invent a driver error code or SQLSTATE. Code that checks only
the driver's error state after a `false` will find none; code that calls a
method on the `false` (`->fetch()`) fails as it does for any failed query.

**What is logged.** The source of the value (`get`, `post`, `cookie`, `json`,
`body`, `header`), the function called and the kind of match. Never the query,
the value, a parameter, key or header name, or a table or column name:

```
post value changes the structure of the query passed to PDO::query (breaks out of a string literal)
```

**Cost.** A request with no remembered value pays one branch per query call.
Otherwise each query is first checked for the presence of any remembered
value (a four-byte filter over the first 64 KiB, no allocation); only a query
that holds one is lexed, once, with a fixed work budget. A query past the
budget is let through unjudged.

**Exceptions.** `rule = "sinks.sql_injection_at_query"` with the sink facets
(`script`, `script_sha256`, `uri`, `client_cidr`): for phpMyAdmin, Adminer, a
report builder or any console whose job is to run the SQL it is sent.

**Limits.**

- **Transformed input is not seen.** Only a byte-for-byte copy of the value
  (whitespace around it aside) matches. A value that was URL-decoded again,
  base64-decoded, `stripslashes`-ed, cut, or partly escaped before it was put
  in the query is not recognised, and neither is a payload assembled from two
  values. `addslashes` or `mysqli_real_escape_string` on a value used in a
  **numeric** context changes nothing unless it holds a quote, so `1 OR 1=1`
  is still seen there.
- **Second-order injection is not seen**: a value stored by one request and
  put into a query by another.
- **Short values are not remembered.** `min_value_bytes` is 8 by default, so
  `1 or 1` (6 bytes) is missed and `1 OR 1=1` (8 bytes) is seen. Lowering it
  to 6 widens this rule and `input_reaches_sink` together.
- **One word is never an event**, keyword or not. A value that is exactly
  `password` where the application meant a number (`WHERE id = password`,
  comparing a column with a column) is missed. So is a single function-free
  identifier in `ORDER BY`, which is also what a legitimate sort parameter
  looks like.
- **A plain list is never an event.** `1,2,3` where one number was meant, or
  `name, secret_column` in a column list, is missed for the same reason
  `IN (1,2,3)` and `ORDER BY a, b DESC` are silent.
- **A value that ends exactly on its own quote** (`abc'` with nothing after
  it) is not an event: in the query it is indistinguishable from the same
  value correctly escaped by doubling. It breaks the statement but carries no
  SQL of its own.
- **Values that stay inside a literal are not judged at all**, so injection
  into a `LIKE` pattern (`%`, `_`) or into data later used as SQL is not seen.
- **Coincidence.** A fixed query fragment that happens to equal a request
  value of 8 or more bytes and is more than a plain list (`id = 5 AND x`) is
  an event. That is why the default is `detect`.
- The table is the one `input_reaches_sink` uses: at most 128 values per
  request, a keyed random sample past that. A value over 128 bytes is judged
  twice: its first 128 bytes by the token rules alone (so a long value the
  application cut short is still seen), and the whole value, confirmed by
  hash, by every rule.
- Only the first 64 KiB of a query are read. A value past that is not seen.
- **Dialect detail not modelled:** PostgreSQL dollar-quoted strings
  (`$$...$$`), nested comments, and multi-byte character-set tricks on the
  connection (GBK and similar). `"..."` is always read as a string literal;
  where it is an identifier (standard SQL, MySQL's `ANSI_QUOTES`) a breakout
  is still an event and is named as a string breakout.
- **Calls not watched:** `pg_send_query` and the other asynchronous pgsql
  calls, `pg_execute` (bound parameters only), `odbc_*`, `sqlsrv_*`, `oci_*`,
  `dba_*`, and database client libraries written in PHP on top of sockets.
  ORMs and query builders are covered through the PDO or mysqli call they end
  in.
- Classes that extend `PDO`, `mysqli` or `SQLite3` are covered when they are
  declared while a request runs (the usual case); a subclass that overrides
  `query()` is covered when it calls `parent::query()`. A subclass loaded by
  `opcache.preload` took its copy of the inherited method before the hooks
  were installed and is **not** covered.
- **Not exercised against a live server:** the pgsql hooks and `pdo_pgsql`.
  mysqli, `mysql_query` and `pdo_mysql` were run against MariaDB 10.11, not
  against MySQL itself. See [coverage](coverage.md).

### MySQL escaping on `gb18030` connections (`mysql_escape`)

PHP before 8.2.37, 8.3.38, 8.4.29, 8.5.14 and 8.6.1 escapes strings wrongly on
a `gb18030` MySQL connection (CVE-2026-151070). A broken multibyte character
is passed through unescaped; the server then joins it to the backslash PHP adds
next, and the quote after that ends the string. Correctly escaped input can
become SQL injection. PHP 5.6 to 8.1 have the bug and get no upstream fix
(some distributions backport one).

```toml
[sinks.mysql_escape]
mode = "fix"              # fix (default) | detect | off
```

- **`fix`** escapes the broken byte the way patched PHP does and logs it.
- **`detect`** only logs. PHP's own output is used, so it does **not** protect.
- **Who is affected:** only connections that use `gb18030`, set by the
  application or taken from the server's default. Every other charset, and
  well-formed `gb18030` text, is escaped by PHP's own code, unchanged.
- **Covers** `mysqli_real_escape_string`, `mysql_real_escape_string` (5.6),
  `PDO::quote` and PDO's emulated prepared statements.
- **Patched PHP is left alone.** Howdah tests the engine once per worker and
  installs nothing when the bug is absent. `phpinfo()` shows the state in the
  row "MySQL gb18030 escaping (mysql_escape)".
- **Event:** at most one `mysql_escape` line per request, always with
  `action: "log"`. A visitor with garbled text can cause one, so it is not an
  attack signal on its own. The value is never logged.
- **Exceptions** (`rule = "sinks.mysql_escape"`) silence the line. The escaping
  is still corrected; only `mode` turns that off.
- **Not covered:** a `pdo_mysql` or `mysqli` built against `libmysqlclient`
  instead of mysqlnd, and code that escapes strings itself (`addslashes`).
  PHP 5.4 and 5.5 do not support `gb18030` and are not affected.

Prepared statements with emulation off do not depend on escaping at all and
remain the better fix in application code.

### Legacy-era sinks

Seven more sinks guard functions and behaviours that mostly matter on the PHP
5.x/7.x third of the web; each is a no-op where the function no longer exists.
Each has its own `[sinks.<name>]` table. For six of them `mode` inherits
`sinks.mode` (so they log by default and block only when you set a mode to
`"block"`; a global `howdah.mode = block` arms none of them). **`xml` (the
`xxe` rule) is the exception: its `mode` defaults to `block`, whatever the
global mode and `sinks.mode`**, like `[inspect] cgi_arg`; `[sinks.xml] mode =
"off"`, `[sinks] enabled = false` or `howdah.mode = off` silence it, and
`mode = "detect"` makes it log only. As everywhere in Layer 3, the argument is
never logged. `php --ri howdah` shows a `Layer-3 legacy
sinks` row naming which ones installed on your PHP.

```toml
[sinks.mail]              # mail() header / additional_parameters injection
# mode = "block"          # block refuses the call (returns false); nothing reaches sendmail
[sinks.preg_eval]         # preg_replace/preg_filter with the /e modifier (PHP 5.x only)
[sinks.create_function]   # create_function() (PHP 5.x/7.x)
[sinks.assert]            # assert("string") evaluated as code (PHP 5.x/7.x)
[sinks.callback]          # a string callback naming a command/code-exec function
[sinks.xml]               # XML external entities parsed with a dangerous libxml flag (ENFORCED by default)
# mode = "detect"         # default "block"; detect logs only, off disables. NOT inherited from [sinks] mode
# external_entities = "deny"   # also turn libxml's external entity loader off (off by default)
[sinks.tls]               # curl TLS verification turned off (detect-only this release)
```

| Sink (rule) | PHP 5.x | PHP 7.x | PHP 8.x | What it flags |
|---|---|---|---|---|
| `mail` (`mail_injection`) | detect + block | detect + block | detect + block | `mail()` 5th arg with a sendmail option other than `-f<addr>`, or a 4th-arg header string with a line break not followed by a header |
| `preg_eval` (`preg_eval`) | detect + block | not covered | not covered | `preg_replace`/`preg_filter` pattern with the `/e` modifier (removed in PHP 7.0) |
| `create_function` (`create_function`) | detect + block | detect + block | not covered | any `create_function()` call (removed in PHP 8.0) |
| `assert` (`assert_string`) | detect + block | detect + block | not covered | a string passed to `assert()` (needs `assert.active`/`zend.assertions`; PHP 8.0 stopped evaluating strings) |
| `callback` (`dangerous_callback`) | detect + block | detect + block | detect + block | a string callback naming a command/code-exec function, passed to a callback-taking function |
| `xml` (`xxe`) | **block by default** | **block by default** | **block by default** | an XML string parsed with a dangerous libxml flag (`LIBXML_NOENT`, `DTDLOAD`, `DTDATTR`, `DTDVALID`) while it declares an external entity or an entity bomb: `simplexml_load_string`, `new SimpleXMLElement`, `DOMDocument::loadXML`, `XMLReader::XML`, `Dom\XMLDocument::createFromString` (8.4+) |
| `tls` (`tls_verify`) | detect | detect | detect | `curl_setopt`(`_array`) turning `CURLOPT_SSL_VERIFYPEER` off or `CURLOPT_SSL_VERIFYHOST` to 0 |

- **`mail`.** The 5th argument is split on whitespace; anything that is not
  `-f<address>`/`-f <address>` (or Postfix's alias `-r<address>`) with a sane
  address (one `@`, address characters only) is flagged. That includes the
  benign-looking `-oi`, `-t` and `-O...` options some applications pass: under
  the default detect mode they are **expected noise** in the log until you set
  `[sinks.mail] mode = "off"` or move those options into `sendmail_path`.
  The 4th argument is flagged when a CR or LF is followed by an empty line
  (body injection) or a line that is not `name:` (folded continuations are
  allowed). An array of headers (PHP 7.2+) is left to PHP. `Bcc:`-style extra
  headers that look like headers are **not** flagged. Block refuses the call
  and returns false. `mail` has its own check entry point and does not consult
  `[[exceptions]]` in this release.
- **`callback`.** The dangerous names are `system`, `exec`, `passthru`,
  `shell_exec`, `popen`, `proc_open`, `pcntl_exec`, `assert` and
  `create_function`. Only a **string** callback is matched (a leading `\` and
  case are ignored); a `Class::method` string, a closure or an array callback
  is not matched, and `eval` is a language construct, not a callback. Only the
  callback name reaches the log. Hooked functions: `call_user_func`,
  `call_user_func_array`, `array_map`, `array_filter`, `array_walk`,
  `usort`, `uasort`, `uksort`, `preg_replace_callback`,
  `register_shutdown_function`, `ob_start`.
  **`call_user_func` / `call_user_func_array` on PHP 7.0+:** the compiler
  turns a literal, unqualified call in the **global namespace**
  (`call_user_func('system', ...)` at the top of a file) into its own opcode
  (`ZEND_INIT_USER_CALL`) and never calls the internal function, so the hook
  does not see the classic webshell shape there. A call inside a `namespace`,
  a fully dynamic call (`$f = 'call_user_func'; $f(...)`) or any of the other
  hooked functions is seen. On PHP 5.x every form goes through the function
  and is seen. `lab/integration/legacy_sinks.sh` pins this per version.
- **`xml` (rule `xxe`): flag-aware, and enforced by default.** Howdah reads
  the libxml *options* argument of the call as well as the XML string and acts
  only when **both** are dangerous: a flag that makes libxml act on a DOCTYPE
  (`LIBXML_NOENT` 2, `LIBXML_DTDLOAD` 4, `LIBXML_DTDATTR` 8 or `LIBXML_DTDVALID`
  16) **and** an external entity declared in the document's internal subset
  (`<!ENTITY ... SYSTEM|PUBLIC ...>`, general or parameter: the shape of every
  file-read and out-of-band XXE payload) or a nested-entity expansion bomb
  (internal entities whose references expand past 1 MiB: billion laughs and its
  variants, in any declaration order). A call with none of those flags (the
  default, `$options = 0`) is never looked at, and a document with a bare
  `<!DOCTYPE>`, ordinary internal entities, or an external DTD reference
  (SAML, SVG, XHTML, RSS, plist, ODF and Office XML legitimately carry them)
  never triggers it. Hooked: `simplexml_load_string`, `new SimpleXMLElement`
  (not when `$dataIsURL` is true), `DOMDocument::loadXML`, `XMLReader::XML`
  (called statically or on an instance) and, on PHP 8.4+,
  `Dom\XMLDocument::createFromString`. The scan reads the prolog only (up to
  the root element, within the first 1 MiB), skipping comments and processing
  instructions and quoted literals, and squeezes the NULs out of a UTF-16 or
  UTF-32 document (BOM or NUL-interleaved `<`) before looking. It also reads
  through the usual disguises: a `>` or `[` inside the DOCTYPE's system
  literal, and a parameter entity whose literal declares the external entity
  and is then expanded (`<!ENTITY % p "<!ENTITY x SYSTEM 'f'>"> %p;`, with
  character references decoded).

  **Documents it cannot read are reported, not waved through.** With a
  dangerous flag set, a document is treated as an attack (the flags are removed)
  when its text is in an encoding an ASCII scan cannot see into (UTF-7, an
  EBCDIC code page, or a UTF-16/32 or UCS-2/4 encoding declared on a document
  that does not look wide, which libxml honours mid-stream) or when its prolog
  is still open after 1 MiB (padding with comments or whitespace to push the
  DOCTYPE out of the window). Real documents are neither; the reason says
  `encoding that hides its DOCTYPE` or `prolog is longer than the inspection
  window`.

  **What `block` does.** It removes the dangerous flags from the call's options
  argument and lets the parse go on: the application keeps working and the
  entity is simply not expanded (`&xxe;` stays an unresolved reference). The
  event is logged as `action: block` with a reason ending `dangerous flags
  removed, parse continued`. Only the callee sees the rewritten flags; the
  caller's own variable keeps its value. It refuses the call (`false`, or the
  "String could not be parsed as XML" exception from the `SimpleXMLElement`
  constructor) only where stripping cannot help: **libxml older than 2.9.0**
  (CentOS 6 era), which resolves external entities whatever the flags say, so
  on that engine the flag test is skipped and the document alone decides. `detect`
  logs (`action: log`) and changes nothing; `off` disables the rule. The
  document and any path it names are never logged, only the rule, the guarded
  function and the flag names.

  **Bare external DTD.** A DOCTYPE that only references an external DTD is
  never blocked, in any mode. It is logged (`action: log`, "references an
  external DTD") only when a flag really fetches it (`LIBXML_DTDLOAD` or
  `LIBXML_DTDATTR`), so an XHTML or SVG pipeline that sets those flags sees
  `xxe` log lines and keeps working; without them nothing is logged. An
  external entity with no dangerous flag is silent: libxml 2.9+ neither expands
  nor fetches it.
- **`[sinks.xml] external_entities = "deny"`** is a separate libxml-level
  toggle (off by default). When set, Howdah calls ext/libxml's C setter
  (`php_libxml_disable_entity_loader(1)`, found at run time) at every request
  start, which turns off **all** external entity loading for that request —
  including, as a side effect on every PHP version, loading a document *by
  path* through libxml (`DOMDocument::load`, `simplexml_load_file`,
  `XMLReader::open`): read the file yourself and parse the string instead. On a
  PHP whose libxml does not export that setter, Howdah falls back to the
  userland `libxml_disable_entity_loader(true)` with the deprecation silenced
  (on PHP 8 that fallback still sets `error_get_last()` for the request). PHP
  8 already defaults to not substituting external entities (you need
  `LIBXML_NOENT` to opt in), so the toggle mainly matters on 5.x/7.x. It
  writes no event of its own.
- **`tls` is detect-only in this release.** A `block` mode (inherited or
  explicit) is logged, not enforced: the call always proceeds. Only the option
  name (`verifypeer`/`verifyhost`) is logged, never the URL or the handle.

### Not covered (legacy sinks)

- `preg_eval`, `create_function` and `assert` fire nothing on the PHP versions
  where the function or modifier no longer exists (7.0+ for `/e`, 8.0+ for
  `create_function` and string `assert`), nor when `disable_functions` has
  removed the function (PHP 8 deletes the entry); the `Layer-3 legacy sinks`
  phpinfo row says which installed and lists the rest as `absent or disabled`.
- The `callback` sink matches a **string** callback name only; an array
  `[$obj, 'method']`, a closure, a first-class callable or a variable function
  is not matched, and a callback reached through a function Howdah does not
  hook is not seen. A literal global-namespace `call_user_func` /
  `call_user_func_array` on PHP 7.0+ is compiled to its own opcode and is not
  seen (above).
- The `xml` sink needs the XML as a **string** to scan. Not hooked: the
  by-path readers (`simplexml_load_file`, `DOMDocument::load`,
  `XMLReader::open`, `new SimpleXMLElement($path, ..., true)`), whose content
  Howdah cannot see; `[sinks.xml] external_entities = "deny"` closes that
  door. Also not hooked: `simplexml_import_dom`, `xml_parse()` /
  `xml_parser_create` (ext/xml, no libxml flags, no external fetch without a
  user handler) and `DOMDocument::loadHTML` / `loadHTMLFile` (the HTML parser
  does not resolve entities). `LIBXML_XINCLUDE` (XInclude file reads) is not a flag it acts on,
  and a quadratic blow-up (one large entity referenced many times in the body,
  past the prolog) is left to libxml's own limits. Signature inspection can be
  bypassed by an encoding it does not know; the families above are the ones
  libxml2 decodes in practice. An attacker-hosted external DTD that
  `LIBXML_DTDLOAD` fetches is indistinguishable by shape from an XHTML doctype,
  so it is logged (`action: log`) but not stopped: avoid `DTDLOAD` on
  untrusted input, or set `[sinks.xml] external_entities = "deny"`. A
  flag that is not a plain integer, string or boolean (an array, an object) is
  left to PHP. A bare external DTD is never blocked. It does not prove an
  entity was fetched.
- `tls` cannot block in this release and does not see verification disabled
  through a `CURLOPT_*` constant passed as a variable the shim cannot read, nor
  through a stream context.
- `mail` events cannot be excepted with `[[exceptions]]` in this release.

### Known limitations

- **A sink is judged on the string PHP will use.** When a guarded argument is
  an int, a float, a bool or an object with `__toString`, Howdah has PHP
  convert it first, once, in the call's own argument slot, and judges the
  result; PHP then uses that same string, so `__toString` runs exactly as
  often as it does without Howdah. `proc_open` with an array command is judged
  as described under `command_exec`. What is still not inspected:
  - `NULL`, an array or a resource where PHP expects a string, and any
    non-string passed from a file that declares `strict_types=1`. PHP reads
    `NULL` as an empty string and rejects the rest with an error, so no sink
    runs on such a value.
  - `include $obj` (an object with `__toString`, not a string) of a file
    served from a **warm opcache**. `eval` of such an object is always judged.
  - A `Stringable` URL or option handed to curl, a non-string element inside
    a `preg_replace` pattern *array* on PHP 5.x, and `assert()` or a callback
    given something other than a string (PHP does not evaluate those as code
    or as a function name).
  - Elements of a `proc_open` array command past the 64th, and bytes past
    8192.
  - One side effect to know about: if PHP goes on to reject the call for an
    unrelated reason (wrong number of arguments, a bad later argument),
    `__toString` has still been called once.
- As with `[inspect]`, this is best-effort hardening, not a substitute for
  fixing the application. The `phar`, `ssrf` and legacy-sink limits are listed
  in their sections above.

## `[behavior]` — Layer 4 after-breach behaviour (log-only by default, plus two enforced file guards)

**The four list-driven facets below log by default; they do not block, and they
do nothing until you set their lists.** They watch what PHP does once something
has gone wrong, such as a webshell dropped in an upload directory. Each is
switched on by its own setting:

| Facet | Setting | Flags |
|---|---|---|
| Execution origin | `deny_exec_dirs` | a PHP file under a listed directory that runs as the requested script, or is `require`d/`include`d (rule `upload_exec`) |
| Expected binaries | `allow_exec_binaries` | `exec`/`system`/`popen`/`proc_open`/`shell_exec`/`passthru` to a program not on the list (rule `unexpected_binary`) |
| Expected egress | `allow_egress_hosts` | an outbound connection to a host not on the list (rule `unexpected_egress`) |
| Executable / handler-config writes | `deny_php_writes` | writing a PHP-executable or handler-config file name (`.php`, `.phtml`, `.pht`, `.php3`-`.php8`, `.phar`, `.inc`, `.htaccess`, `.user.ini`, `web.config`) into a denied directory, or from a script that lives in one (rule `php_write`) |

`behavior.mode` defaults to `detect` (log only) and is **independent of the
global `howdah.mode`**: `howdah.mode = block` does **not** arm Layer 4. As with
Layer 3, set the allowlists before you switch to `block`: with an empty list,
nothing is expected, so under `detect` every matching call is logged and under
`block` it is refused. Layer 4 adds **no new php.ini directives**. Events name
the script that made the call, so a finding points at the webshell even when a
legitimate script `require`d it.

**Three file guards sit beside those facets and carry their own mode** (so they
do not follow the log-only `behavior.mode`):

| Guard | Setting (default) | What it does | Rule |
|---|---|---|---|
| Delete guard | `delete_guard = "block"` | refuses `unlink`, `rmdir` and the source of `rename` for a sensitive file, or `unlink`/`rmdir` through a `..` traversal that lands in a system directory | `file_delete` |
| Upload-write guard | `upload_write = "block"` | refuses `move_uploaded_file` into a PHP-executable or handler-config file name (the durable upload bypass) | `php_write` |
| Secret-read guard | `secret_read = "off"` | with `"detect"` observes, with `"block"` refuses, a read of `.env`, `wp-config.php`, key material and `/etc/passwd`-class files | `secret_read` |

Each takes `"off"`, `"detect"` or `"block"`. The delete and upload-write guards
are **enforced by default**, like `xxe` and the include/open wrapper firewall,
under every mode but `off`: a global `off`, `[behavior] enabled = false` and
`[behavior] mode = "off"` silence all of Layer 4, and `observe = true` turns a
guard `block` into a `proposed` line. They need no list. A blocked call is a
clean neutralization like the Layer 3 sinks: the function returns `false`, the
file is untouched, the script continues, the worker survives.

A fourth guard, [`risky_env`](#risky_env), logs risky environment variables and blocks
nothing by default.

*Delete guard (`file_delete`).* Deleting `wp-config.php` makes WordPress fall
back to its installer, a takeover; arbitrary-file-delete bugs in plugins are
usually exploited exactly that way. The sensitive set is deliberately tight:
`wp-config.php`; `.env` and `.env.*` (except the templates `.env.example`,
`.sample`, `.dist`, `.template`); private-key material (`id_rsa`, `id_dsa`,
`id_ecdsa`, `id_ed25519`; a `.pem` named *private*/*privkey*/*secret*; a `.key`
named exactly `private`, `privkey`, `server`, `ssl`, `tls` or `oauth-private`;
a bare `.key` is not enough, because Keynote files end in `.key`). The name is tested on
the lexically normalized path, so `uploads/../wp-config.php` is caught. A `..`
traversal that resolves into `/etc`, `/root`, `/proc`, `/sys`, `/boot`, `/bin`,
`/sbin`, `/usr` or `/lib*` is refused too. For `rename` only the live files
`wp-config.php` and `.env` count as a source (moving them away is a delete;
`.env.production` -> `.env` is an ordinary deploy step). Cache, temp, session, log,
thumbnail and upload deletes, `.htaccess`, `.maintenance`, `wp-config-sample.php`
and `cacert.pem` are never touched. Migration and restore tools (Duplicator's
`installer.php`, restore plugins) legitimately move `wp-config.php`: add an
`[[exceptions]]` entry with `rule = "behavior.file_delete"` and the tool's
`script`.

*Upload-write guard (`php_write`, upload tier).* An uploaded `.htaccess` or
`.user.ini` re-enables PHP for the next `.jpg`, so it outlives any file-extension
filter on the upload itself. `move_uploaded_file` is refused when the destination
name ends in `.php`, `.php3`-`.php8`, `.phtml`, `.pht`, `.phar` or is
`.htaccess`, `.user.ini` or `web.config` (case-insensitive). Nothing legitimate
moves an HTTP upload to such a name; admin file managers that do (elFinder-class
plugins) need an `[[exceptions]]` entry with `rule = "behavior.php_write"`. The
other write sinks are **not** blocked by default, because applications legitimately
write `.php` (Blade/Twig/Smarty caches, WordPress updates) and `.htaccess`
(WordPress permalinks, WooCommerce download protection). They are covered by the
scoped `deny_php_writes` tier below. `.inc` and double extensions
(`shell.php.jpg`, which Apache's `AddHandler` runs) are not part of the upload
tier.

*Secret-read guard (`secret_read`).* Off by default because applications read
their own `.env` and `wp-config.php` constantly. Armed, it covers
`file_get_contents`, `readfile`, `file` and `fopen` in read mode: the delete
guard's sensitive set plus `.htpasswd`, `/etc/passwd`/`shadow`/`gshadow`/`sudoers`,
anything under a `.ssh` directory, `.pgpass`/`.my.cnf`/`.netrc`, and a `..`
traversal into `/etc`, `/root`, `/proc`, `/sys` or `/var/log`. Start with
`"detect"`, read the log, add `[[exceptions]]` for the scripts that own those files
(your framework's config loader), and only then consider `"block"`.

**What is logged.** Only the rule, a path *category* (`wp-config`, `dotenv`,
`private-key`, `htpasswd`, `system-account`, `ssh`, `credentials`, `system
directory`; for writes `php`, `phtml`, `phar`, `htaccess`, `user-ini`,
`web-config`), the guarded function and the calling script as `file:line`, never
the target path, its name or any content. For example:
`unlink deletes a wp-config file at /var/www/html/wp-content/plugins/x/x.php:42`.

```toml
[behavior]
enabled = true              # master on/off for Layer 4; false -> off regardless of mode
mode = "detect"             # "off" | "detect" | "block". INDEPENDENT of the global howdah.mode.
observe = false             # true -> log would-be findings as `proposed`; never blocks

deny_exec_dirs = []         # e.g. ["/var/www/uploads", "/var/www/storage", "/tmp"]
allow_exec_binaries = []    # e.g. ["/usr/bin/gs", "convert"]  (empty = none expected)
allow_egress_hosts = []     # e.g. ["api.stripe.com"]          (empty under detect = log all egress)
deny_php_writes = false     # true -> flag writing a PHP-executable or handler-config name
                            # (.php .phtml .pht .php3-8 .phar .inc .htaccess .user.ini web.config)
                            # via file_put_contents / fopen('w') / copy / rename / move_uploaded_file
                            # into a denied directory or from a script under one (origin-scoped;
                            # NOT any such write)

# The file guards: their own modes, "off" | "detect" | "block".
delete_guard = "block"      # enforced by default: wp-config.php, .env, key files, '..' into /etc...
upload_write = "block"      # enforced by default: move_uploaded_file to .php/.phtml/.phar/.htaccess/...
secret_read  = "off"        # opt-in: "detect" observes reads of .env / wp-config.php / keys

risky_env = "detect"        # new in 1.11: log PHP code that sets LD_PRELOAD, GCONV_PATH, ... See risky_env below

script_identity = true      # add the acting script's SHA-256, mtime and owner uid to each
                            # Layer 4 event line; false -> lines as in 1.7
```

**Script identity.** With `script_identity = true` (the default) a Layer 4
event line also says which file it is about: `script_sha256`, `script_mtime`
and `script_uid` of the script the finding is attributed to (the file run from
a denied directory for `upload_exec`, the calling PHP file for the others).
The fields are optional and additive, so `schema` stays `2` and existing log
consumers are unaffected; [log-schema.md](log-schema.md#optional-fields) has
the exact shape and when a field is absent. The file is stat-ed, and read to
hash it, only when a Layer 4 line is being written, never on a call that
produced no finding. The read is capped at 4 MiB (a larger file gets mtime and
uid, no digest) and the digest is cached per PHP process until the file
changes. It reads only the script PHP is already running, as the PHP user; no
file contents and no path are added to the line. Set it to `false` to write
the lines exactly as before, with no extra `stat` or read. It changes logging
only: no verdict depends on it.

**Observe mode.** `observe = true` logs the binary that was run, the host
contacted, or the directory PHP ran from, as a `proposed` line. Use it to
build `allow_exec_binaries` and `allow_egress_hosts` from real traffic. It
never blocks and never edits your config; review every proposal yourself.

If a command starts with a variable, as in `MYSQL_PWD=x mysqldump`, the
`unexpected_binary` line has only `MYSQL_PWD=`, with or without observe. That is not
a program: do not put it in `allow_exec_binaries`. `howdah-check rules` counts such
lines but does not list them as proposals. If you know the script, add an exception with
`rule = "behavior.unexpected_binary"`. Versions before 1.11 also logged the value, or
the part after its last `/`.

### `risky_env`

New in 1.11. Needs Howdah 1.11 or later; older versions reject a file that has this key.
On by default as `"detect"`, which only logs. It reports PHP code that sets an
environment variable that changes how other programs load code or text. A web shell can
use such variables to get around `disable_functions` or to attack another program. It
stops nothing unless you set it to `"block"`.

**The variables:** `LD_PRELOAD`, `LD_AUDIT`, `GCONV_PATH`, `OUTPUT_CHARSET`,
`GLIBC_TUNABLES`, `LOCPATH` and `BASH_ENV`. The list is fixed. `LD_LIBRARY_PATH` is
**not** reported, although an attacker can use it, because PDF and image tools often
need it. `PATH`, `LANGUAGE` and `LC_*` are not reported either.

**Where Howdah looks:** `putenv()`, the `env` argument of `proc_open()`, and `NAME=` at
the start of a word in a command for `exec`, `system`, `passthru`, `shell_exec`, `popen`
or `proc_open`.

**What you see.** One `risky_env` line for each variable in a request, with the
function and the calling script, such as
`putenv sets OUTPUT_CHARSET at /var/www/x.php:12`. The value is never logged, also not
in the `unexpected_binary` line that the same command can give. If one
command sets two of the variables, the line names only the first.

If you get a line, open the script it names. If you know the script and it needs the
variable, add an exception:

```toml
[[exceptions]]
rule   = "behavior.risky_env"
script = "/var/www/html/tools/report.php"
reason = "2026-12-30 owner: the report tool sets LOCPATH for its own locale files."
```

**A value the server set itself is not reported** when a script passes it on unchanged in
the `env` argument of `proc_open()`. That covers the environment of the PHP process,
FastCGI parameters and Apache's `SetEnv`. `putenv()` and `NAME=` in a command are
reported even with the same value. Someone who can write `.htaccess` can set a variable
there, and a script that passes it on that way gives no line.

**`"block"`** makes `putenv()` return `false` and refuses the command. Treat it as an
extra hurdle, not as a guarantee. Howdah reads only the first 8192 bytes of a command
and the first 1024 entries of `env`. It does not see a script file that sets the
variable itself, `pcntl_exec()`, FFI or native code.

It has its own mode, like the file guards. A global `mode = "off"`,
`[behavior] enabled = false` and `[behavior] mode = "off"` turn it off, and
`observe = true` makes every line a `proposed` one and blocks nothing.

Tested on php-fpm 5.4 to 8.6 and mod_php 5.6, 7.4 and 8.3
(`lab/integration/risky_env.sh`). On PHP 8.3 there was no line from WordPress 7.2
(install, login, plugin update, mail), from a Laravel 13 application that starts a
program with Symfony Process, or from a page that uses gettext.

### Verification

The Layer 4 lab script (27 checks) passed on PHP 5.4, 5.6, 7.4, 8.3, 8.4 and
8.5. Other minors are not independently verified. The checks cover each facet in
`detect` and `block`, that a framework-style view write and a plain read of a
`.php` file are not flagged, that the default and empty configs are inert, and
that observe proposes without blocking.

The file guards have their own lab, `lab/integration/file_guard.sh`, run on PHP
5.4, 5.6, 7.0, 7.4, 8.0, 8.1, 8.3 and 8.5: wp-config.php, `.env`, key-file and
`..`-traversal deletes and renames refused (target survives, script continues,
origin `file:line` logged, name never logged); real multipart uploads to twelve
dangerous names refused with no configuration; the scoped tier across
`file_put_contents`, `fopen`, `copy` and `rename`; secret reads logged but not
blocked under `detect`; and a benign corpus (cache, tmp, session, upload and
thumbnail deletes, `.jpg`/`.txt`/`.json`/`.log`/`.zip`/`.pdf` uploads and writes, reads of
the app's own config) producing zero blocks.

### Known limitations

- **Howdah only sees what PHP itself does.** A process PHP launches and then
  detaches, a reverse shell that forks away, or anything dropped by a non-PHP
  route is invisible to Layer 4. It covers the webshell/dropper phase while PHP
  is the actor.
- **`deny_exec_dirs`: the requested-script case does not depend on opcache; the
  included-file case is first-compile and best-effort.** A direct request to a
  script under a denied directory is checked on every request. A `require` of
  such a file rides the compile hook (PHP 7.0+: operand string only), so a file
  served from a warm opcache may not be re-checked. A `require` with a relative
  path is not checked at include time on any version. The binary, egress and
  write facets fire on every call.
- **Allowlists are best-effort and can be bypassed.** Binary matching is by
  program path or basename; a shell builtin, a path variant or an interpreter
  can evade it. For a `proc_open` array command (PHP 7.4+) the program is the
  first element, taken whole: `['/opt/my tools/convert', ...]` is matched by a
  `convert` entry, and nothing after the first element is looked at or logged.
  Egress matching shares the Layer 3 `ssrf` limits (DNS rebinding, redirects,
  `curl_multi_*`, a non-string URL given to curl).
- **`deny_php_writes` is origin-scoped and can still flag legitimate writes.**
  An application that compiles templates or caches PHP into a denied directory
  will be flagged, and one that rewrites `.htaccess` there (WooCommerce
  protecting a downloads directory) too. Scope `deny_exec_dirs` before you ever
  use `block`. Detection is by file extension and the three handler-config
  names, applied to the destination as written (a relative path outside a denied
  directory is only caught through the calling script), so a write to a harmless
  name that is renamed later is caught only if the rename target is dangerous.
  It was widened from `.php`/`.php5`/`.phtml`/`.phar` to the full set in 1.7;
  an existing `deny_php_writes = true` now also flags `.pht`, `.php3`/`4`/`7`/`8`,
  `.inc`, `.htaccess`, `.user.ini` and `web.config` under `deny_exec_dirs`, and
  also sees `copy()` targets.
- **The file guards classify the path argument as written, lexically.** They
  never touch the filesystem: a symlink named innocently that points at
  `wp-config.php` is not seen, nor is a deletion through an open handle,
  `SplFileObject`, `ZipArchive::extractTo`,
  `fwrite` on an already-open handle, or a `rename` whose destination is the
  sensitive name. `highlight_file`, `show_source`, `parse_ini_file` and
  `SplFileObject` are not hooked by the secret-read guard (`readfile`,
  `file_get_contents`, `file` and `fopen` are). The delete guard does not treat
  `.htaccess` as sensitive (cache plugins delete their own), and the
  `..`-traversal rule only fires when the path lands in a system directory,
  because Howdah does not know your document root and apps legitimately delete
  outside it (`/tmp`, `/var/cache`). Verified on PHP 5.4, 5.6, 7.0, 7.4, 8.0,
  8.1, 8.3 and 8.5; the same function-table swaps as the Layer 3 sinks, so other
  minors are expected to work but are not independently verified.
- **Observe only proposes.** On a box that is already breached, the observed
  set may include attacker behaviour; do not accept it unreviewed.
- Setting `deny_exec_dirs` arms the include/eval hook (its `require`d-file
  check runs there) and makes the default `[sinks] hook = "auto"` choose the
  opcode handler, which turns OPcache JIT off on PHP 8; `hook = "compile"`
  keeps it on at the cost of the warm-opcache caveat. See `hook` under
  `[sinks]`.

## `[log]` — event log destination and hook

Every event is one JSON line (schema 2: the fields are listed below and
specified in [log-schema.md](log-schema.md)). `[log]` decides where the lines
go and can run a program for each one. With no `[log]` table, Howdah behaves
as 1.0 to 1.4.0 did: lines go to the `howdah.log` file, or to stderr when it is
unset.

```toml
[log]
destination = "file"            # "file" (default) | "syslog" | "stderr"
path = "/var/log/howdah/events.log"   # for "file"; the howdah.log ini value wins
syslog_facility = "local0"      # for "syslog"
syslog_ident = "howdah"         # for "syslog": the tag, 1-32 characters
# exec = "/usr/local/sbin/howdah-alert"   # off unless set; see below
# exec_rate_limit = 10          # hook starts per second per PHP process, 1-100
```

| key | default | effect |
|---|---|---|
| `destination` | `"file"` | `file`: append to the log file. `syslog`: send to the local syslog socket. `stderr`: write to the process's stderr. |
| `path` | none | Log file for `destination = "file"` when the `howdah.log` ini setting is empty. |
| `syslog_facility` | `"local0"` | `user`, `mail`, `daemon`, `auth`, `syslog`, `lpr`, `news`, `uucp`, `cron`, `authpriv`, `ftp`, `local0` to `local7`. |
| `syslog_ident` | `"howdah"` | The syslog tag (journald's `SYSLOG_IDENTIFIER`). Printable ASCII with no spaces, `:`, `[` or `]`. |
| `exec` | none | Absolute path of a program to run once per event, with the line on stdin. |
| `exec_rate_limit` | `10` | Most hook starts in any one second, per PHP process. |

No php.ini directive was added: these keys live only in the TOML file. A
config file that does not parse is ignored as a whole (see
`on_invalid_config` above), `[log]` included, so the destination falls back
to `howdah.log` or stderr and no hook runs.

**Precedence.** `destination` decides where lines go. For `file`, the path is
the `howdah.log` ini value if it is set, else `[log] path`, else stderr.
`syslog` and `stderr` ignore both paths, including `howdah.log`.
`php --ri howdah` shows the result:

```
Log destination => /var/log/howdah/events.log (from [log] path)
Log hook ([log] exec) => /usr/local/sbin/howdah-alert (at most 10 per second)
Log schema => 2
```

### The event line (schema 2)

| field | type | content |
|---|---|---|
| `schema` | integer | `2`. Lines from 1.0 to 1.4.0 have no `schema` key. |
| `version` | string | Version of the extension that wrote the line. |
| `ts` | string | UTC Unix epoch milliseconds, as a decimal string. |
| `request_id` | string | Lowercase hex; also printed in the block response. |
| `layer` | integer | `1` request-shape limits, `2` input inspection, `3` sinks, `4` after-breach behaviour. |
| `rule` | string | Rule name (the config spelling). |
| `action` | string | `block` or `log`. |
| `client_ip` | string | `REMOTE_ADDR`; empty when the SAPI has none (CLI, `php -S`). |
| `method` | string | HTTP method. |
| `uri` | string | Request path, query string removed. |
| `reason` | string | Human-readable detail; not part of the contract. |

The eight fields from 1.x keep their names and types; `schema`, `version`
and `layer` are new. The full contract, the rule-to-layer table and the
compatibility rules are in [log-schema.md](log-schema.md);
[howdah-event.schema.json](howdah-event.schema.json) is the JSON Schema.

### File destination

- **One write per line.** The line and its newline go out in one `write()` on
  a descriptor opened with `O_APPEND`, so lines from concurrent workers do not
  interleave on a local filesystem. (NFS does not make `O_APPEND` atomic.)
- **Opened per event.** Howdah opens the file for each line and closes it
  again. Rotation therefore needs no signal or
  reload, and Howdah does not handle `SIGHUP`. Rename-based rotation
  (logrotate's default, with `create`) works: the next event creates a new
  file. `copytruncate` also works.
- **One spare descriptor.** When `oom_exit`, `recycle_on_fatal`,
  `nested_request` or `aborted_include` is active, each worker also keeps the log
  file open, if it existed at startup. That descriptor is only for the line written
  just before a worker is ended, and only when the file cannot be opened at that
  moment. So if the worker may not create a new file after a
  rotation, those lines still go to the renamed file. Use `create` in logrotate,
  as below, to avoid that.

  ```
  # /etc/logrotate.d/howdah
  /var/log/howdah/events.log {
      daily
      rotate 90
      compress
      delaycompress
      missingok
      notifempty
      create 0640 www-data adm
  }
  ```

- **Permissions.** The PHP worker user writes the file. If the file does not
  exist, the worker creates it, owned by that user, with mode 0640 minus the
  process umask (so not world-readable); an existing file keeps its mode. To
  choose the owner, group and mode, create it first:

  ```sh
  sudo install -d -m 0750 -o www-data -g adm /var/log/howdah
  sudo install -m 0640 -o www-data -g adm /dev/null /var/log/howdah/events.log
  ```

  The PHP user can rewrite its own log. If you need tamper evidence, ship the
  lines off the host ([integrations](integrations/README.md)).
- **Failure.** If the file cannot be opened or written, Howdah prints
  `howdah: ERROR: cannot write the event log '<path>': <error> (continuing to
  serve)` and writes the line to stderr as `howdah-event {...}`. Apache sends
  stderr to its error log. **php-fpm discards worker stderr unless the pool
  sets `catch_workers_output = yes`**, so on FPM a log path the workers cannot
  write loses events. The `syslog` destination avoids file permissions
  altogether.

### Lines written while a worker is ended

`oom_exit`, `recycle_on_fatal`, `nested_request` and `aborted_include` write their
line at a moment when Howdah may not allocate memory. That line takes a shorter way
than all others (so does the `recycle_observe` line, although no worker ends there):

- With `destination = "file"` it goes to the log file, and to stderr if that fails.
- **With `"syslog"` it does not go to syslog.** It goes to stderr, as with
  `"stderr"`.
- On stderr it is the bare JSON line, without the `howdah-event ` prefix.
- **`[log] exec` does not run for it.**

Under mod_php, stderr is the error log of the main server, not that of a virtual host.
Under php-fpm the line is lost unless the pool sets `catch_workers_output = yes`.

So with `"syslog"`, a tool that reads only syslog never sees these events. For
fail2ban and CrowdSec that means `nested_request`: log to a file if you want it
counted, or let the tool read the web server's error log as well.

### Syslog destination

- The lines written while a worker is ended do not come here
  ([above](#lines-written-while-a-worker-is-ended)).
- Howdah sends each line to `/dev/log`, the socket journald and rsyslog read,
  framed the way glibc's `syslog()` frames it:
  `<PRI>Oct 24 18:02:54 howdah[1429]: {"action":"block",...}`. The message
  is exactly the JSON line. Severity is `warning` for `block` and `notice` for
  `log`. With journald, `journalctl -t howdah -o cat` prints one JSON line
  per event.
- Howdah does not call `openlog(3)`. openlog state is per process and PHP
  owns it: `error_log = syslog` and PHP's own `openlog()` set it, and PHP
  (8.3, for one) calls `closelog()` at the end of every request, which resets
  the tag.
  Sharing it would label PHP's messages `howdah`, or Howdah's `php-fpm`.
- The socket is a non-blocking datagram socket, opened in each worker on
  first use (never in the parent process); it reconnects once if the daemon
  restarted. The send never blocks: if `/dev/log` is missing (a container or
  chroot without a syslog daemon), the daemon's queue is full, or the send
  fails, Howdah prints a note and writes the line to stderr. In a container,
  mount the host's socket: `-v /dev/log:/dev/log`.
- Datagram only. glibc falls back to a stream socket when `/dev/log` is one
  (some syslog-ng configurations); Howdah does not, because a stream connect
  or send can block the request. Against a stream socket every line goes to
  stderr with a note. journald and rsyslog use a datagram socket.
- rsyslog truncates messages longer than its `$MaxMessageSize` (8 KiB by
  default). Event lines are rarely over 1 KiB; the request path is the field
  that can make one longer.
- Tested by `lab/integration/log_contract.sh` against a stand-in daemon on
  `/dev/log`, on PHP 7.4 and 8.3, under the built-in server, php-fpm and
  Apache mod_php (prefork). A run against a real journald (PHP 7.4 and 8.3,
  the host's socket mounted into the container) was done by hand; the lab
  images have no journald, so it is not part of the script.

### `exec`: a program per event

Off unless `exec` is set. For every event line, except those
[written while a worker is ended](#lines-written-while-a-worker-is-ended), Howdah
starts the program after the line is written and does not wait for it:

- **stdin:** the JSON line and a newline, then end of file.
- **argv:** the program path only. No arguments.
- **environment:** only `HOWDAH_RULE` and `HOWDAH_ACTION` (from the line;
  always `[a-z0-9_]`), and `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`.
  Nothing from the PHP process or the request is inherited.
- **stdout:** `/dev/null` (under CGI, PHP's stdout is the HTTP response).
  **stderr:** inherited, so the program's errors reach the web server or FPM
  error log.
- **Descriptors:** stdin, stdout and stderr, plus a descriptor for the
  program itself (see below). Open sockets, database connections and files of
  the PHP worker are not inherited.
- It runs in its own session (`setsid`), in `/`, as the PHP worker user. With
  [`no_new_privs`](#no_new_privs) on it cannot use `sudo` or a mail program that
  needs extra rights.
- It is not a child of the PHP worker. Howdah forks twice: the middle process
  exits at once and Howdah reaps it, so the hook is re-parented to init (or
  the nearest subreaper, such as php-fpm's master when that runs as PID 1 in
  a container) and is never left as a zombie in a long-lived worker. A
  userland `pcntl` `SIGCHLD` handler in the application can see that short
  middle process exit; if it reaps it first, nothing breaks.

**Checks, on every event.** Before each start Howdah opens the program
without following a symlink and checks the open file: it must be a regular,
executable file, not group- or world-writable, owned by root or by the user
PHP runs as, and its directory must not be group- or world-writable (whoever
can write the directory can swap the file). Then Howdah runs that same open
file through `/proc/self/fd/N`, so the file that passed the checks is the
file that runs, even if the path is replaced in between. If a check fails the
hook is skipped and a note goes to stderr (again only when the reason
changes); a fix takes effect at the next event. Two consequences: `/proc`
must be mounted, and a script sees `$0` as `/proc/self/fd/N`, so use absolute
paths inside it rather than `dirname "$0"`. The program path must name the
real file, not a symlink.

**Limits,** per PHP process (each FPM worker or Apache child counts on its
own): at most `exec_rate_limit` starts in any one-second window (default
10). Over it the hook is skipped for that event (the event is still logged)
and one note goes to stderr. The checks above count toward the same limit, so
they run at most that often. A line that does not fit in the pipe buffer
(64 KiB by default) is not passed to the hook.

An example that forwards blocks to a chat webhook, passing the line as data
and never through a shell:

```sh
#!/bin/sh
# /usr/local/sbin/howdah-alert (root:root, mode 0755)
[ "$HOWDAH_ACTION" = block ] || exit 0
exec curl -fsS -m 5 -H 'Content-Type: application/json' --data-binary @- https://hooks.example.com/howdah
```

**Security caveats.**

- The program runs as the PHP worker user, on events that attackers trigger
  at will. The rate limit bounds how often; keep the program quick.
- The line contains attacker-influenced text (`uri`, and names in `reason`).
  Treat stdin as untrusted input: do not `eval` it or paste fields into a
  shell command.
- Keep the program and its directory owned by root and not writable by the
  PHP user. Howdah refuses a program that is group- or world-writable or in
  such a directory, but it accepts one owned by the PHP user itself (for CLI
  use), and a compromised application could rewrite that one.
- Each start costs the request one `fork` and `exec` of the PHP worker (the
  request waits for the `exec`, not for the program). The cost grows with the
  worker's memory size; it has not been benchmarked.

**SAPIs.** Starting a process from inside PHP is safe on the SAPIs Howdah
supports, all of them single-threaded (NTS): php-fpm, Apache mod_php with the
prefork MPM, CGI and the CLI. Between `fork` and `exec` the children only
call `close_range`/`fcntl`, `fork`, `_exit` and `setsid`. Howdah does not
support threaded (ZTS) builds such as mod_php under the worker or event MPM
or FrankenPHP, so neither does the hook. Tested by
`lab/integration/log_contract.sh` on PHP 7.4 and 8.3, under the built-in
server, php-fpm and Apache mod_php prefork. Not tested: SELinux-enforcing
hosts, where the policy may stop the web server domain from executing the
program until it is labelled for that.

### Shipping events to a SIEM

[integrations/](integrations/README.md) has a Wazuh decoder and rules and a
Promtail pipeline for Loki, tested against the real tools by
`lab/integration/siem_snippets.sh`.

## `[[exceptions]]` — scoped exceptions

An exception turns **one rule off for one scope**: the executing script, a
request parameter, a URI prefix, a client network, or a combination. Every
entry needs a `reason`; it is the decision record. The method, from a log
line to an entry, is in [docs/exceptions.md](exceptions.md); the shipped
starting points for WordPress, Drupal 7, Magento 1 and 2, Joomla and
PrestaShop 1.6 are in [`profiles/`](../profiles/README.md).

```toml
exceptions_log = false   # optional, top-level. true -> log each match as action "excepted"

[[exceptions]]
rule   = "sinks.command_exec"            # required: rule id | layer | layer.rule
script = "/var/www/html/cron.php"        # absolute path or glob (* within a segment, ** across, ? one char)
reason = "DECISION 2026-10-24 jdoe: cron.php shells out to the mailer with per-run temp paths."

[[exceptions]]
rule       = "inspect.sql_injection"
param      = "content"                   # request variable name, exact; or param_prefix = "jform["
uri_prefix = "/wp-admin/"                # request path prefix (query string removed), raw bytes
reason     = "Editors paste SQL into posts. Layer 2 is detect-only here."

[[exceptions]]
rule        = "max_request_headers"
client_cidr = "10.0.0.0/8"               # IPv4/IPv6 CIDR or a bare address; REMOTE_ADDR as the SAPI sees it
reason      = "The internal SSO proxy adds ~40 headers."

[[exceptions]]
rule          = "behavior.php_write"
script_sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"   # sha256sum of the file
reason        = "Vendor template compiler, pinned by content because the docroot differs per tenant."
```

Rules:

- **Facets are ANDed.** Every facet an entry sets must match; unset facets
  match anything. At least one facet is required, and a facet that matches
  every request (`script = "/**"`, `uri_prefix = "/"`, a `/0` CIDR) is
  refused. The first matching entry wins.
- **`uri_prefix` is never satisfied by a path with a `.`/`..` segment, `//`,
  `\` or `%`** (fail toward protection: nginx passes `$request_uri`
  unnormalized, and `/wp-admin/../index.php` executes `/index.php`). An
  `input_encoding` finding about the path itself usually has a `%` in it, so it needs
  `client_cidr` instead.
- **`param`/`param_prefix` may not name or prefix `REQUEST_URI`/`PATH_INFO`**,
  the Layer 2 path pseudo-parameters.
- **`rule`** is a rule id as spelled in the log (`sql_injection`,
  `command_exec`, `php_write`, `max_request_headers`, ...), a layer name
  (`limits`, `inspect`, `sinks`, `behavior`; `inspect.*` is the same as
  `inspect`), or `layer.rule`. `*` on its own is refused.
- **Critical rules take no exception**: `max_parts`, `max_files`,
  `max_part_headers`, `max_part_header_bytes`, `max_field_name_len`,
  `max_filename_len`, `parse_memory_budget`, `max_input_vars`,
  `max_input_nesting_depth`. `rule = "limits"` covers only the Standard
  Layer 1 rules. An entry naming a Critical rule makes the file invalid.
  `multipart_not_allowed` takes none either; list the path in `[body_gate]`.
- **Facets per layer.** Layer 1 Standard rules: `uri_prefix`, `client_cidr`
  only. Layer 2: `param`, `param_prefix`, `uri_prefix`, `client_cidr`; `script`
  is refused because Layer 2 values are inspected while PHP registers request
  variables, before any script runs. Layers 3 and 4: `script`,
  `script_sha256`, `uri_prefix`, `client_cidr`; `param` is refused. `param`
  and `param_prefix` are mutually exclusive.
- **`script`** is compared with the path PHP reports for the executing file
  (`__FILE__`): the file that contains the call (a framework's filesystem
  class, a `require`d file), not the page the request hit; absolute and
  realpath'd by PHP (`require`d files through `zend_resolve_path`, the main
  script through the stream layer's `opened_path`), so symlinks are followed;
  matched byte-for-byte. The exception: Layer 4's `upload_exec` check of the
  main script sees `SCRIPT_FILENAME` as the SAPI passed it. Code inside
  `eval()` reports as `<file>(<line>) : eval()'d code`, which a `**` glob on
  the directory also covers; a literal path or hash does not. Patterns must
  start with `/`; paths over 4096 bytes never match.
- **Effect.** A match sets the rule to `off` for that event, decided after the
  rule found something and before the mode applies. It never arms anything
  and never widens an allowlist: **an exception on `sinks.command_exec` means
  that sink is not checked for that script.**
- **Validation errors name the entry and key** (`exceptions[1].reason:
  required ...`). An invalid entry makes the whole file invalid and takes the
  `on_invalid_config` path: a startup line in the SAPI error log, an INVALID
  row in `php --ri howdah`, fallback mode.
- **Observability.** `php --ri howdah` shows `Exceptions ([[exceptions]]) => N
  configured, M rejected`; the SAPI error log gets one summary line per
  process when N > 0; `exceptions_log = true` writes each match as an event
  with `action: "excepted"` (schema 2 adds that one action value; see
  [log-schema.md](log-schema.md)). Layers 1 and 2 write at most one excepted
  line per request, Layers 3 and 4 one per excepted call.

### Verification

`lab/integration/exceptions.sh` (21 checks) passed on PHP 5.6, 7.4 and 8.3:
a sink exception by exact script, glob, SHA-256, through a symlinked CLI
main script and a symlinked `require` (both report the realpath); that an
exception on one sink leaves `eval` from the same script logged; that
`/wp-admin/../index.php` and its `/./`, `//` and `%2e%2e` spellings never
satisfy `uri_prefix = "/wp-admin/"`; a `param` exception silencing one Layer 2 rule for one parameter
while the same payload in another parameter and another rule in the same
parameter are still logged; `client_cidr` on Layer 1 Standard rules under
php-fpm (header count and input-key rules); `exceptions_log`; the `php --ri`
counts; a Critical-rule entry refused at startup with the loud error, the
INVALID row and the `on_invalid_config` fallback; and a `behavior.php_write`
exception by script.

### Known limitations

- `client_cidr` is `REMOTE_ADDR`: behind a proxy or CDN it is the proxy's
  address, and `X-Forwarded-For` is not read. The client must be known when
  the rule fires: php-fpm and Apache provide it before any variable is parsed;
  the CLI built-in server (`php -S`) does not, so under `php -S` a
  `client_cidr` exception does not match Layer 1 or Layer 2 events.
- `uri_prefix` is a raw byte prefix (not decoded, not case-folded). Prefer
  `script` where the layer offers it.
- `script` follows symlinks because PHP does; pin the target, not the link
  (copy `__FILE__`).
- The hash facet reads the file once per path per process (re-read when
  device, inode, size, mtime or ctime changes; 256-path cache; files over
  4 MiB and unreadable files never match).
- Layer 2 has no `script` facet (above). On a front-controller application
  every path may be `/index.php`.
- An exception is a recorded hole with the same threat model as setting the
  rule to `off`, narrowed to its scope.

## Enforcement timing (honest caveat)

Howdah refuses a request by sending the 403/413 (status, headers and the
"Howdah blocked" body with the request id) and keeping the script from
running. The PHP worker lives on. Only `oom_exit`, `recycle_on_fatal`,
`nested_request` and `aborted_include` end a worker, and then the client gets no
response from Howdah. A refusal decided while PHP is
still starting the request is delivered at the end of Howdah's RINIT, the
first point where a response is legal. Releases up to 1.4.0 unwound out of
request startup instead, which made php-fpm exit the worker with code 70 and
drop the body; the mechanism and the per-SAPI evidence are in
`docs/superpowers/specs/2026-10-24-howdah-refusal-path-design.md` and
`lab/integration/refusal.sh`.

**Refused before the script runs.** php-fpm, Apache mod_php, php-cgi and the
CLI server all build `$_GET`, `$_POST` and `$_COOKIE` during request startup,
before any extension's RINIT, so these refusals happen before the
application's first line:

- the body gate (`[body_gate] mode = "block"`): the only one that acts before PHP
  parses the body;
- the multipart limits: the body is parsed at startup, over-limit parts are
  never allocated, and the refusal follows at RINIT;
- the input-shape limits (`max_input_vars`, `max_input_nesting_depth`,
  `max_input_key_bytes`) on GET, POST and cookie variables; the offending
  variables are also dropped, which bounds the symbol table;
- an armed Layer 2 class (`[inspect] mode = "block"` or a `rule_modes` entry)
  on GET, POST and cookie values, and on the request path (`REQUEST_URI`,
  `PATH_INFO`): with Layer 2 armed, Howdah builds `$_SERVER` at RINIT itself,
  so the `auto_globals_jit` deferral no longer hides the path from the scan.
  Header values are not a Layer 2 input; what the forced `$_SERVER` buys for
  headers is that the Layer 1 count and size limits (next list) move in front
  of the script. The cost is one `$_SERVER` build per request on applications
  that never read it (the same work every framework triggers on its first
  line). The default, log-only install does not pay it;
- the Layer 2 `cgi_arg_injection` rule (on by default): it reads the SAPI's raw
  query string, not `$_SERVER`, so it needs no forced `$_SERVER` build and is
  refused before the script on every install, armed Layer 2 or not;
- the Layer 4 `deny_exec_dirs` check on the requested script.

For cron and other command-line users: a CLI main script refused by
`deny_exec_dirs` prints the "Howdah blocked" notice with the request id on
stdout, does not run, and **exits 0** (PHP treats "nothing compiled" as a
normal end; lab-measured on 5.6, 7.4 and 8.3). A job that checks the exit
status will not see the refusal; the event line in the log is the signal.

**Post-hoc refuse.** The response is set at request shutdown, after the
script ran and may have produced output, so the HTTP status can already be
committed; the log line is the reliable signal:

- the request-header limits (`max_request_headers`,
  `max_request_header_bytes`) when `$_SERVER` is built lazily by the script
  (`auto_globals_jit=On`, the default, and Layer 2 not armed). Headers are
  counted exactly once the variables exist; an application that never reads
  `$_SERVER` leaves the limit unexercised.

**Not a refusal.** An armed Layer 3 sink makes the call return `false` and the
script continues. Only the variables PHP itself registers are counted; they,
and the string values of a JSON body (see `[inspect]`), are scanned. Any other
raw body the application reads through `php://input` (XML APIs) and variables
past PHP's own `max_input_vars` are not. A
superglobal PHP never builds (`variables_order` without `G`, `P` or `C`;
`enable_post_data_reading = Off` for POST) has nothing to inspect before or
after the script. See `docs/coverage.md` for the per-SAPI lab status.
