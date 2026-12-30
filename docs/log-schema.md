# Event log schema

Howdah writes one JSON object per line for every security event: a request
refused, or a request or call recorded in log-only mode. This page is the
contract for that line. The machine-readable form is
[`howdah-event.schema.json`](howdah-event.schema.json) (JSON Schema 2020-12);
`crates/howdah-core/tests/event_schema.rs` checks that it matches what the
code writes, for every rule and action, and that the samples on this page
validate against it.

Where the lines go (a file, syslog or stderr) and the per-event hook are
configured in the `[log]` table: see [config.md](config.md#log--event-log-destination-and-hook).

## Schema version 2

Schema 2 is the eight fields Howdah has written since 1.0, unchanged in name
and type, plus three new ones: `schema`, `version` and `layer`. A consumer
written for the old line keeps working.

| Field | JSON type | Since | Content |
|---|---|---|---|
| `schema` | integer | schema 2 | Version of this line format: `2`, in releases after 1.4.0. A line without `schema` is from Howdah 1.0 to 1.4.0 (schema 1). |
| `version` | string | schema 2 | Version of the extension that wrote the line, for example `"1.4.0"`. |
| `ts` | string | 1.0 | Time of the event, UTC Unix epoch milliseconds as a decimal string (`"1792864974141"`). A string, not a number, since 1.0; kept for compatibility. |
| `request_id` | string | 1.0 | Lowercase hex, at most 64 characters. The block response body prints the same id, so a user's report maps to its line. Every event from one request carries the same id. |
| `layer` | integer | schema 2 | The protection layer of `rule`: `1`, `2`, `3` or `4` (table below). |
| `rule` | string | 1.0 | Rule name, the same spelling as the config keys (`max_parts`, `sql_injection`, `command_exec`, ...). |
| `action` | string | 1.0 | `"block"` (request refused or call denied), `"log"` (recorded, allowed), or `"excepted"` (a finding a `[[exceptions]]` entry turned off; written only when `exceptions_log = true`, see `docs/exceptions.md`). `"allow"` is reserved and not written. |
| `client_ip` | string | 1.0 | `REMOTE_ADDR` as the SAPI reports it: the proxy's address behind a reverse proxy (`X-Forwarded-For` is not read). Empty when the SAPI reports none, as on the command line and under the built-in `php -S` server. |
| `method` | string | 1.0 | HTTP method. Empty when the SAPI reports none. |
| `uri` | string | 1.0 | Request path. The query string is removed before logging, because it can carry secrets. |
| `reason` | string | 1.0 | Human-readable explanation. It may name a variable, function, class, host or port. Its wording is not part of the contract: match on `rule` and `action`, not on `reason`. |

Keys are written in alphabetical order, but consumers must not depend on key
order.

### Optional fields

Every line has the eleven fields above. A line may also carry these, which
are never required: test for the key before you read it.

| Field | JSON type | Since | Content |
|---|---|---|---|
| `script_sha256` | string | after 1.7.1 | SHA-256 of the script file a Layer 4 finding is attributed to: 64 lowercase hex characters. |
| `script_mtime` | integer | after 1.7.1 | That file's modification time, Unix epoch **seconds** (a JSON integer; `ts` is milliseconds in a string). |
| `script_uid` | integer | after 1.7.1 | Numeric user id that owns that file. |
| `script` | string | after 1.8.0 | Path of the executing script, at most 1024 bytes. Layer 3 lines only, and only with `[sinks] observe = true`. |

The three `script_*` fields are written on Layer 4 lines only (`upload_exec`, `unexpected_binary`,
`unexpected_egress`, `php_write`, `file_delete`, `secret_read`, `risky_env`), with
`action` `"log"` or `"block"`, proposals included; an `"excepted"` line does
not have them. The script is the one the finding is attributed to: for
`upload_exec` the file that was about to run from a denied directory, for the
other rules the PHP file that made the call. They answer "which file was this,
and was it changed": compare the digest with your deployment's, or look it up.

Which of the three appear:

- All three, when the file is a regular file Howdah could read.
- `script_mtime` and `script_uid` without `script_sha256`, when the file is
  larger than 4 MiB or the PHP user cannot read it.
- None, when there is no file to describe: no script path (PHP reports
  `[no active file]`), code inside `eval()` (PHP names it
  `<file>(<line>) : eval()'d code`, which is not a path), or a file removed
  before the line was written. Also none with
  `[behavior] script_identity = false` ([config.md](config.md#behavior--layer-4-after-breach-behaviour-log-only-by-default-plus-two-enforced-file-guards)).

The values describe the file on disk at the moment the line is written, read
after the finding. That is normally the code that ran, but it need not be:
opcache may be serving an older compile, and a file can be replaced between
running and being logged. The file is read only when a Layer 4 line is being
written, never for a call that produced no finding; the digest is cached per
PHP process and recomputed when the file's size, mtime, ctime or inode changes.

A line from a lab run (`lab/integration/behavior.sh`, PHP 8.3, the built-in
server, so `client_ip` is empty; the script ran as root in the lab container,
hence `script_uid` 0): a `system('true')` from a script under a denied
directory.

```json
{"action":"log","client_ip":"","layer":4,"method":"GET","reason":"true","request_id":"2289244b952139584","rule":"unexpected_binary","schema":2,"script_mtime":1796495634,"script_sha256":"d21c504e6866f33aa7d13c84645edc9bb260ba7b208465cc738c0bd943832b8a","script_uid":0,"ts":"1796495634500","uri":"/uploads/idshell.php","version":"1.7.1"}
```

`script` is separate from those three. It is written on Layer 3 `log` and
`block` lines when `[sinks] observe = true`
([config.md](config.md#observe-mode-from-detect-to-block)), and never
otherwise. It is the file that holds the call, as PHP reports it (`__FILE__`
there; `<file>(<line>) : eval()'d code` inside `eval`): the string a
`[[exceptions]]` `script` facet is compared with. It is absent when PHP
reports no file, for `mail_injection` and `soap_request`, and when the path is
longer than 1024 bytes. It is a path on the server, and a file an attacker
uploaded has a name the attacker chose: it is JSON-escaped like every string,
so treat it as untrusted text when you display it.

### Compatibility rules

- Adding a field does not change `schema`. Parse leniently: ignore keys you
  do not know. The optional `script_*` fields and `script` were added this
  way: the lines are still `"schema":2`.
- Removing a field, renaming it, or changing its JSON type increments
  `schema`.
- A new rule is not a schema change. A new layer number is added to the
  `layer` enum in the JSON Schema file without changing `schema`. Treat
  unknown `rule` values and `layer` values above 4 as valid.

## Layers and rules

| `layer` | What it is | Rules |
|---|---|---|
| 1 | Request-shape limits: multipart, input shape, request headers, the self-test marker, the body gate, and the guards that end a worker | `max_parts`, `max_files`, `max_part_headers`, `max_part_header_bytes`, `max_field_name_len`, `max_filename_len`, `parse_memory_budget`, `malformed_multipart`, `upload_progress_abuse`, `self_test`, `max_input_vars`, `max_input_nesting_depth`, `max_input_key_bytes`, `max_request_headers`, `max_request_header_bytes`, `out_of_memory`, `startup_fatal`, `fatal_recycle`, `fastcgi_smuggle`, `post_too_large`, `nesting_budget`, `parse_memory_estimate`, `nested_request`, `aborted_include`, `multipart_not_allowed` |
| 2 | Input inspection (the content classes are log-only by default; `cgi_arg_injection` blocks by default) | `sql_injection`, `path_traversal`, `command_injection`, `cgi_arg_injection`, `status_injection`, `input_encoding` (always logged as `log`) |
| 3 | Sink hardening (log-only by default; `xxe` and the include/open wrapper firewall `include_wrapper`/`file_open` block by default) | `command_exec`, `include`, `eval`, `unserialize`, `phar`, `ssrf`, `include_wrapper`, `file_open`, `input_reaches_sink`, `sql_injection_at_query`, `tls_scheme_case`, `phar_signature`, `soap_request`, `mysql_escape` (corrects the escaping by default, always logged as `log`), and the legacy-era sinks `mail_injection`, `preg_eval`, `create_function`, `assert_string`, `dangerous_callback`, `xxe`, `tls_verify` |
| 4 | After-breach behaviour (log-only by default; the list-driven facets are inert until their lists are set; the file guards `file_delete` and the upload tier of `php_write` block by default, `secret_read` is opt-in, `risky_env` logs without any list) | `upload_exec`, `unexpected_binary`, `unexpected_egress`, `php_write`, `file_delete`, `secret_read`, `risky_env` |

The layer is computed from the rule by `rule_layer` in
`crates/howdah-core/src/log.rs`, an exhaustive match: a new rule does not
compile until it has a layer.

`self_test` is the marker `howdah-check web` sends. It is always
`action: "log"`, never a block. An internal error caught at the extension
boundary is also logged as `self_test`, with the reason
`internal panic caught at FFI boundary; failed open`.

`xxe` (Layer 3) is written at the XML parse call, not for the request, and only
when a dangerous libxml flag (`LIBXML_NOENT`, `DTDLOAD`, `DTDATTR`, `DTDVALID`) meets
an external entity or an entity-expansion bomb in the string being parsed. By
default Howdah neutralizes it by removing the dangerous flags and letting the
parse continue: the line is `action: "block"` (the dangerous operation was
denied; the request is not refused) and the `reason` ends `dangerous flags
removed, parse continued`. Where stripping cannot help (libxml older than 2.9.0)
the call is refused and the reason ends `call refused`. With `[sinks.xml] mode =
"detect"` the line is `action: "log"` and nothing is changed. A bare external
DTD that a flag really fetches is always `action: "log"`. The `reason` names the
guarded function and the flag names, never the document or a path in it.

`out_of_memory` and `startup_fatal` are written by the out-of-memory backstop
(`oom_exit`, see `docs/config.md`) the moment before it ends the worker: PHP ran
out of memory, or hit a fatal during request startup, on an unpatched engine.
Both are `action: "block"`. The line is the only record of that request — the
worker is gone before it could respond — so it carries no `client_ip`, `method`
or `uri`; the `reason` names the script and line where the error struck (the
operator's locus, since PHP never gets to write its own message). In the rare
genuine host out-of-memory (an `mmap` failure, not `memory_limit`), the system
allocator the log writer uses may itself fail, so the line can be lost — the
worker still exits (fail-stop).

`fatal_recycle` is the same kind of line for `recycle_on_fatal`: `action: "block"`
when the worker was ended, `"log"` with `recycle_observe = true`. `client_ip`,
`method` and `uri` are always empty. The `reason` names the file and line of the
error, but not when the error came after the script had ended. With `"block"`, PHP's
own error log has no message for that error, because the worker ends first; with
`"log"` it has.

`nested_request` and `aborted_include` (Apache mod_php only, new in 1.10) are
written just before Howdah ends a worker. Both are always `action: "block"`, and the
client gets no complete response. `client_ip`, `method` and `uri` are those of the
request the client sent, not of the inner one; `uri` is cut at 512 bytes. The
`reason` is one of:

- `worker ended: a PHP request started while another was reading its body (CVE-2026-151113)`
- `worker ended: a PHP request started while another was running (CVE-2026-151113)`
- `worker ended: a script included with virtual() was aborted (CVE-2026-150630)`

With `[log] destination = "syslog"` they go to stderr, not to syslog
([below](#lines-that-do-not-go-to-syslog)). An ordinary visitor can cause them on some
sites; see
[config.md](config.md#nested_request) before you ban addresses on these rules.

`multipart_not_allowed` (new in 1.10) comes from the body gate
([`[body_gate]`](config.md#body_gate--which-paths-may-receive-uploads-off-by-default)).
With `mode = "block"` it is `action: "block"` with the reason `multipart body refused:
path is not in [body_gate] multipart_paths`. With `mode = "observe"` it is a
proposal, always `action: "log"`: `proposed: [body_gate] multipart_paths =
['/orders/*/files']`. In both, `uri` is the path the client asked for, as it was sent
(still percent-encoded), without the query string and cut at 512 bytes. Other rules
log the path the SAPI reports, which under php-fpm is the script (`/index.php`). The
one exception is an `input_encoding` line about the request path, which also shows the
client's path. A gate line has the SAPI's path only when the server passes no
`REQUEST_URI`.

The Layer 4 file guards (`file_delete`, `secret_read`, and the upload tier of
`php_write`) write a `reason` that names the guarded function, a path
*category* (`wp-config`, `dotenv`, `private-key`, `htpasswd`, `system-account`,
`ssh`, `credentials`, `system directory`; for writes `php`, `phtml`, `phar`,
`htaccess`, `user-ini`, `web-config`) and the calling script as `file:line`,
for example `unlink deletes a wp-config file at
/var/www/html/wp-content/plugins/x/x.php:42`. They never carry the target path,
its file name or any content.

`risky_env` (Layer 4, new in 1.11) is written when PHP code sets one of a few
environment variables that change how other programs load code or text
([the list](config.md#risky_env)). The `reason` names the function, the variable and
the calling script, for example `putenv sets OUTPUT_CHARSET at /var/www/x.php:12`. It
never has the value. There is at most one line per variable and request, and a command
that sets two variables names only the first. `action` is `"log"` by default and
`"block"` with `[behavior] risky_env = "block"`.

The setting [`no_new_privs`](config.md#no_new_privs) has no rule and writes no event.
When the kernel ignores a setuid bit, it does not tell Howdah.

The `ssrf` rule (Layer 3, off by default) has four `reason` shapes, one per part
of the guard, and none carries a URL, path, query or userinfo:

- `ssrf via <scheme>: host=H port=P ip=I class=C` is the call-time range check
  (`[sinks.ssrf] mode`); `class` is `loopback`, `unspecified`, `rfc1918`, `cgnat`,
  `link_local`, `metadata`, `unique_local` or `benchmarking`.
- `ssrf rebind via <where>: host=H port=P ip=I class=C` is the resolve-at-connect
  knob (`rebind`); `ip` is the address the connection used or was about to be
  pinned to, and `<where>` is `curl-resolve` (the set about to be pinned),
  `curl-connect` (curl's connected address), `tcp-connect` (the peer of a
  `fsockopen` / `pfsockopen` / `stream_socket_client` stream) or `stream-connect`
  (the peer of an `fopen` stream).
- `ssrf redirect via <scheme>: host=H port=P ip=I class=C` is the curl
  internal-redirect guard (`redirect`): the `3xx` target that was not followed.
- `ssrf scheme via <curl|stream>: scheme=S is not http/https` is the egress-scheme
  denial (`scheme`); `S` is a scheme name from a fixed list, `other` for an
  unknown one, or `guessed-ftp` / `guessed-dict` / ... for libcurl's host-prefix
  protocol guess, never the URL.

An oversize host (over 256 bytes) is logged as `ssrf: oversize host (>256 bytes),
not resolvable - treated as suspicious` (`ssrf redirect: ...` for a redirect hop).
A `block` is `action: "block"` and the call returns false (for `rebind` on a
stream or curl response: after the connect, see `docs/config.md`); `detect` is
`action: "log"`.

The `input_reaches_sink` rule (Layer 3, log-only by default) writes
`<source> value reached <function> verbatim (<match>)`. `<source>` is where the
value arrived: `get`, `post`, `cookie`, `json` (a string value of a JSON
request body), `body` (the raw request body as a whole) or `header` (a request
header value). `<match>` is `whole argument`, `start of argument` or `inside
argument` for the command, code and include functions; `whole argument,
serialized object` for `unserialize`; `whole URL` or `URL host` for an outbound
call (`file_get_contents`, `fopen`, `get_headers`, `fsockopen`, `pfsockopen`,
`stream_socket_client`, `curl_exec`), which is always `action: "log"`. The
line never carries the value, a variable, key or header name, the sink
argument, a URL or a host.

The `sql_injection_at_query` rule (Layer 3, log-only by default) writes
`<source> value changes the structure of the query passed to <function>
(<match>)`. `<source>` is one of the six above. `<function>` is the database
call as PHP names it (`mysqli_query`, `mysqli::prepare`, `PDO::query`,
`SQLite3::exec`, `pg_query`, ...); a class that extends `PDO` is reported as
`PDO`. `<match>` is one of `is the whole query`, `breaks out of a string
literal`, `breaks out of a quoted identifier`, `spans a comment boundary`,
`adds tokens in a numeric context` or `adds tokens outside a literal`.
`action` is `log`, or `block` when `[sinks.sql_query] mode = "block"`
refused the call. The line never carries the query, the value, a variable,
key or header name, or a table or column name.

A Layer 2 line names where the pattern was found: `<class> pattern in get
variable '<name>'` (likewise `post`, `cookie`), `in path`, or `in json body
value` for a string value of a JSON request body, which names no key.

An `input_encoding` line (new in 1.10) is always `action: "log"`. Its `reason` is
`GET variable '<name>' is not valid <charset>`, `POST variable '<name>' holds a NUL
byte`, or the same about `request path`. The value is never in the line. For a finding
about the path, `uri` is the client's path as it was sent, still percent-encoded and
cut at 512 bytes.

Layer 4 in observe mode (`[behavior] observe = true`) writes its proposals
as ordinary `action: "log"` lines whose `reason` starts with `proposed: `.
That prefix is kept stable so proposals can be told apart. Layer 3 in observe
mode (`[sinks] observe = true`) does the same for its log-first rules:
`proposed: <the usual reason>; <what would cover it>`, where the last part is
an allowlist entry (`[sinks.command_exec] allow = ['/usr/bin/convert *']`,
`[sinks.include] allow_paths = ['/var/www/html/lib']`, `[sinks.unserialize]
allow_classes = ['Cart']`, `[sinks.ssrf] allow_hosts = ['internal.example']`)
or `[[exceptions]] rule = 'sinks.<rule>' with script = this line's script`.
A proposal is never `action: "block"`.

With `exceptions_log = true`, a finding that a `[[exceptions]]` entry turned
off is written as `action: "excepted"` with the rule it would have had and a
`reason` of the form `exception #<index> (<selector>): <the entry's reason>`.
Nothing is enforced for such a line. Layers 1 and 2 write at most one
excepted line per request; Layers 3 and 4 one per excepted call.

## What is never in a line

Request bodies, cookies, `Authorization` headers, query strings, the value a
Layer 2 rule matched, and the argument a Layer 3 sink was called with
(command line, path, payload, URL). `crates/howdah-core/src/log.rs`
(`privacy_cookie_body_auth_never_logged`) checks this. `schema`, `version` and
`layer` come from the build and the rule id, never from the request. The
optional `script_*` fields are a digest, a timestamp and a user id of a script
file: never any of its contents, and not its path.

One opt-in setting widens this. With `[sinks] observe = true` a Layer 3 line
carries the path of the executing script (`script`), and a `proposed: ` line
names the one part of the argument an allowlist entry has to name: the program
a command starts with (never an argument), or the directory of an include or
phar target (never the file name). Both are withheld unless they are plain
names; the rules are in
[config.md](config.md#observe-mode-from-detect-to-block). The `unserialize`
class names and the `ssrf` host were already in the detect line.

The `uri` path is logged. If your application puts personal data in paths
(`/patient/12345`), the log contains it.

## Samples

These three lines are from a lab run (`lab/integration/log_contract.sh`,
PHP 7.4, php-fpm, `REMOTE_ADDR` set to a documentation address): a field
flood refused by `max_parts`, a Layer 2 SQL-injection shape in `?q=`, and a
Layer 3 `system()` call that is not on the allowlist.

```json
{"action":"block","client_ip":"203.0.113.7","layer":1,"method":"POST","reason":"multipart part count exceeds limit","request_id":"11eccf6d90ad2987d","rule":"max_parts","schema":2,"ts":"1792864974141","uri":"/index.php","version":"1.5.0"}
{"action":"log","client_ip":"203.0.113.7","layer":2,"method":"GET","reason":"sql_injection pattern in get variable 'q'","request_id":"1a2d239820e2f06bc","rule":"sql_injection","schema":2,"ts":"1792864974146","uri":"/index.php","version":"1.5.0"}
{"action":"log","client_ip":"203.0.113.7","layer":3,"method":"GET","reason":"non-allowlisted command via system","request_id":"1fa7c36ea3c170856","rule":"command_exec","schema":2,"ts":"1792864974151","uri":"/index.php","version":"1.5.0"}
```

With `destination = "syslog"` the same line is the syslog message. The frame
on the socket (same run, default facility `local0`; `<132>` is local0 +
warning, `<133>` local0 + notice):

```
<132>Oct 24 18:02:54 howdah[1429]: {"action":"block","client_ip":"203.0.113.7","layer":1,...}
```

and journald stores it as (`journalctl -t howdah -o json`; a run against a
real journald, done by hand with an earlier build because the lab images
have no journald):

```
SYSLOG_IDENTIFIER=howdah
SYSLOG_FACILITY=16
PRIORITY=5
MESSAGE={"action":"log","client_ip":"","layer":3,"method":"GET","reason":"non-allowlisted command via system",...}
```

### Lines that do not go to syslog

The lines written while a worker is ended (`out_of_memory`, `startup_fatal`,
`fatal_recycle`, `nested_request`, `aborted_include`) never go to syslog. With
`destination = "syslog"` or `"stderr"` they go to stderr, which under mod_php is the
error log of the main server. There they are the bare JSON line, without the
`howdah-event ` prefix that other lines have on stderr. `[log] exec` does not run for
them, whatever the destination. A reader that sees only syslog misses these events
([config.md](config.md#lines-written-while-a-worker-is-ended)).

## Summarising the log: `howdah-check rules`

"How often did this rule fire, from where, and when did it last?" is a
question about the log, so the answer is computed from the log:

```sh
howdah-check rules /var/log/howdah/events.log /var/log/howdah/events.log.1
howdah-check rules --since 30d --rule command_exec /var/log/howdah/events.log*
```

```
howdah-check rules (read-only): 2 file(s), 12 event(s), 2026-11-30T00:53:20Z to 2026-12-04T16:00:30Z
since: (all)  now: 2026-12-05T19:46:40Z
skipped: 1 line(s) that are not Howdah events

sql_injection (layer 2)
  log: 2  block: 1  proposed: 0  excepted: 0
  first seen: 2026-11-30T00:53:50Z  last seen: 2026-11-30T00:54:10Z
  quiet for 5 days
  top request paths:
         2  /search.php
         1  /post.php

command_exec (layer 3)
  log: 3  block: 1  proposed: 2  excepted: 0
  first seen: 2026-11-30T00:53:20Z  last seen: 2026-12-04T16:00:09Z
  quiet for 1 day
  top scripts:
         4  /var/www/html/cron.php
         1  /var/www/html/tools.php
         1  /var/www/html/x.php
  top proposals:
         2  non-allowlisted command via exec; [sinks.command_exec] allow = ['/usr/bin/convert *'] would cover it
```

- It reads the files you name, in order. `-` is standard input; a `.gz` file
  is read through `gzip -dc`; a syslog prefix before the `{` is ignored.
  Lines that are not Howdah events are counted as skipped. It changes nothing
  and makes no network call.
- `proposed` counts the `log` lines whose `reason` starts `proposed: `,
  apart from `log`. `unexpected_binary` proposals that start with a variable
  assignment (`MYSQL_PWD=`) are counted but not listed, because no allow entry fits them.
- `quiet for N days` is the time since the rule's last event in these files.
  **A rule with no events is not listed.** The tool reads a log, not your
  config: absence means no events in these files, not that the rule is armed
  and quiet. Give it every rotated file that covers the period you care about.
- Scripts come from the optional `script` field, so they are listed for
  Layer 3 rules while `[sinks] observe = true`. Layer 2 runs before any
  script and Layer 4 lines carry no `script` field. For Layer 1 and 2 rules
  the request paths are listed instead.
- `--since` takes `7d`, `36h`, `2026-11-30` or `@<epoch seconds>`;
  `--top N` sets how many scripts, paths and proposals are listed (default
  5); `--json` writes one JSON object with the same numbers.
- `uri` and `script` are text a client or an uploaded file chose. The report
  never decodes a value: an escape character in a path is shown as the six
  characters `\u001b`, as it is in the log, and any other byte outside
  printable ASCII is shown as `\xNN`. At most 2000 distinct scripts, paths
  and proposals are kept per rule; the rest are counted.
- POSIX `sh` and `awk`; tested on dash, busybox (Alpine) and CentOS 7.

There is no counter inside the extension. Each PHP worker is its own process
with no shared memory, so a counter there would describe one worker and reset
whenever it is recycled.

## Reading schema 1 lines

Lines from 1.0 to 1.4.0 have the eight original fields only. To treat old and
new lines alike, read a missing `schema` as `1` and derive `layer` from `rule`
with the table above. `version` has no equivalent; the package version in use
at the time is the best substitute.

## Not covered

- Lines are not signed or hash-chained. Anyone who can write the file (the
  PHP user, for the file destination) can alter it. Ship lines off the host
  if you need tamper evidence ([integrations](integrations/README.md)).
- Only security events are logged, not every request.
- Layers 1 and 2 write at most one line per request (the most severe hit).
  These come on top of that one: `input_encoding` (at most one per
  request), a body gate proposal, and the lines written when a worker is ended.
  Each Layer 3 or Layer 4 event is its own line.
