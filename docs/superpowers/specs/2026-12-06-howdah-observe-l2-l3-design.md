# Observe-and-propose for Layer 3, and per-rule fire counts

Date: 2026-12-06. Status: implemented on `feat/observe-l2-l3`.

## 1. Problem

Most of Howdah ships log-only. A rule that only logs stops nothing, and an
operator does not arm a rule whose effect on the application cannot be
predicted. Layer 4 has a path from "detect" to "block" (`[behavior] observe`);
Layers 2 and 3 do not. The October gap analysis listed this as gap #3
("observe/learning mode for L2/L3").

Two things are missing:

- **What entry would cover this call?** A Layer 3 detect line says
  `non-allowlisted command via exec`. It does not say which program, so the
  operator cannot write the `allow` entry from the log. It does not say which
  script, so the operator cannot write the `[[exceptions]]` entry either
  (`docs/exceptions.md` §2 tells them to guess a path and widen a glob).
- **Has this rule been quiet long enough to arm?** Answering that today means
  grepping the event log by hand.

## 2. What Layer 4 observe does today

`[behavior] observe = true` (default `false`), read in
`howdah_ctx::behavior_check` (`crates/howdah-core/src/ffi.rs`) and
`behavior::facet_active`:

1. It never blocks: a Layer 4 verdict of `block` becomes `log`, including the
   file guards that block by default.
2. The line's `reason` is `proposed: ` followed by the finding text. `action`
   stays `"log"`; there is no `proposed` action. `docs/log-schema.md` promises
   the prefix is stable.
3. The exec and egress facets become active with an empty allowlist, so there
   is something to build the list from.
4. It writes nothing but log lines. It never edits the config.

What a Layer 4 proposal contains, and why that was accepted:

| Facet | In the line | Not in the line |
|---|---|---|
| `unexpected_binary` | the program's **basename** (first whitespace token of the command line, last path segment) | arguments, the rest of the command |
| `unexpected_egress` | the **host** | path, query, userinfo |
| `upload_exec` | the **configured** `deny_exec_dirs` entry | the script path |
| file guards | a path **category**, the function name, the calling script as `file:line` | the target path, its name, any content |

The pattern: a proposal names the *identity* of the thing that would go on a
list (a program, a host, a class of file) and the *code location* that did it,
never the *data* handed to it. A script path is a code location; Howdah logs
it for the file guards and for `out_of_memory`.

## 3. Layer 3: `[sinks] observe`

One new key, `[sinks] observe` (bool, default `false`). Same word, same
`proposed: ` prefix, same `action: "log"` as Layer 4.

### 3.1 What it changes

With `observe = true`:

1. **The log-first sinks never block.** A `block` verdict becomes `log`. This
   covers every Layer 3 rule that ships in `detect` or `off`: `command_exec`,
   `include` (the allowlist), `eval`, `unserialize`, `phar`, `ssrf` (range,
   and the opt-in `rebind`/`scheme`/`redirect` knobs), `mail_injection`,
   `preg_eval`, `create_function`, `assert_string`, `dangerous_callback`,
   `tls_verify`, `input_reaches_sink`, `sql_injection_at_query`.
2. **Their lines are proposals**: `reason` is `proposed: <the usual reason>;
   <what would cover it>` (§3.3).
3. **The `include` allowlist check runs with an empty `allow_paths`**, so
   there is something to build the list from (like Layer 4's facets). Those
   lines exist only because of observe, so they are deduplicated (§3.5).
4. **Every Layer 3 `log` and `block` line gains an optional `script`
   field**: the executing script as PHP reports it, which is the string a
   `script` exception facet is matched against (§3.4). `excepted` lines are
   written by the exception path and do not carry it (as built), nor do
   `mail_injection` and `soap_request` lines, whose checks run without the
   script.

It does **not** touch the five guards that block by default: `xxe`,
`soap_request`, the include/open firewall (`include_wrapper`, `file_open`),
`phar_signature` and `tls_scheme_case`. They keep their own modes and their
own reasons; they only gain the `script` field. This is a deliberate
difference from Layer 4, whose observe also turns its default-block file
guards into proposals. Reason: an operator turns observe on to learn a
`command_exec` allowlist. That must not switch off the XXE strip or the
`php://filter` include firewall for as long as the learning takes. Layer 3's
enforced guards have near-zero legitimate use, need no list, and have their
own `detect` setting for the rare site that wants to watch first.

A sink that is `off` stays off. Observe does not arm `unserialize`, `phar`
or `ssrf`; set their `mode` to `detect` to observe them.

With `observe = false` (the default) nothing changes: no line, verdict, field
or per-call cost differs from before.

### 3.2 Why observe downgrades `block` at all

Because that is what the word already means in this product. An operator who
knows `[behavior] observe` and writes `[sinks] mode = "block"` with
`observe = true` expects a dry run. Blocking there would be an outage caused
by a switch named "observe". The cost is that observe is a phase and not a
permanent setting: while it is on, an already-armed log-first sink does not
block. `php --ri howdah` says so in a `Layer 3 observe` row, and the docs say
to turn it off before arming.

### 3.3 What each proposal contains

House rule: sink arguments, values and file contents are never logged. A
proposal names the list entry that would cover the call. That is necessarily
derived from the argument, so each sink gets an explicit rule for what may
appear and a filter that withholds it otherwise. Every proposed entry is
checked against the real matcher before it is written (a proposal that would
not cover the call is not made), and every proposed string is restricted to
bytes that cannot break out of a TOML literal string (`'...'`), because
operators paste these.

**`command_exec`** proposes `[sinks.command_exec] allow = ['<program> *']`
(or `['<program>']` when the command is the program alone).

- Contains: the program token only: the bytes before the first space of a
  string command, or `argv[0]` of a `proc_open` array.
- Only if the token is a plain program name: 1 to 128 bytes of
  `[A-Za-z0-9_.+/-]`, and the command starts with it (no leading blank). The
  set excludes `=` (so `PASSWORD=x cmd`, where the first token is an
  environment value, is withheld), quotes, `$`, backticks and every shell
  metacharacter.
- Never: any byte after the token. Not the arguments, not their count.
- Withheld when the token fails the filter, or is followed by a tab or
  newline (no simple pattern covers it): the line then proposes a
  script-scoped exception instead. The same when the only thing Howdah holds
  is a truncated single-element argv: no entry would cover the full value.
- Why this is acceptable: it is Layer 4's `unexpected_binary` proposal with
  the directory kept. Layer 4 matches by basename so the basename is enough
  there; Layer 3 patterns are anchored on the whole command, so `convert *`
  does not cover `/usr/bin/convert a b` and the proposal must be the token as
  written. A program's directory is no more sensitive than a script's.
- Residual: when the request chooses the program (`system($_GET['c'])`) the
  token is attacker-chosen text. It is at most 128 bytes of a filename
  alphabet. Layer 4 has the same exposure with no filter.
- The proposed pattern ends in ` *`, which allows anything after the
  program, including `; other-command`. The docs say to tighten it.

**`include`** proposes `[sinks.include] allow_paths = ['<directory>']`.

- Contains: the directory of the lexically normalized include target, as the
  hook saw it (already resolved by PHP).
- Only if the target is an absolute local path and the directory is 1 to 255
  bytes with no control byte, quote, backslash or non-ASCII byte.
- Never: the file name. File names are where per-request data lives
  (`sess_<id>`, `tpl_<user>.php`, an upload's name).
- Withheld for relative targets and stream wrappers (an allowlist cannot
  cover those): the line proposes a script-scoped exception.
- Why this is acceptable: the included file is about to become an executing
  script, and Howdah already logs executing-script paths. The directory of
  one is a code location.
- Residual: under local file inclusion the target is attacker-chosen, so the
  directory is too (`/etc`, `/proc/self`). That is useful to see and
  dangerous to paste; the docs say a proposal is evidence, not a
  recommendation.

**`phar`** proposes `[sinks.phar] allow_paths = ['<directory>']`: the
directory that holds the archive (the URL is cut at its first `.phar`
segment, as the matcher does). Same filter and reasoning as `include`. The
path inside the archive is never used.

**`unserialize`** proposes `[sinks.unserialize] allow_classes = ['A', 'B']`.

- Contains: the names of the classes in the payload that are not on the
  list, at most 8, each at most 128 bytes of `[A-Za-z0-9_\]`.
- Never: property names, values, lengths, the payload.
- A name with other bytes is counted, not shown (`and 1 not shown`). More
  than 8: `and N more`. A payload with too many classes to enumerate (the
  existing fail-closed case) proposes nothing.
- Why this is acceptable: the detect line already names the first such
  class. This names the rest.

**`ssrf`** proposes `[sinks.ssrf] allow_hosts = ['<host>']` on the three
range-style lines (range, rebind, redirect), when the host passes
`valid_allow_entry`. The host is already in the detect line. The
scheme-denial and oversize-host lines have no list entry; they propose a
script-scoped exception.

**Every other covered rule** (`eval`, `preg_eval`, `create_function`,
`assert_string`, `dangerous_callback`, `tls_verify`, `input_reaches_sink`,
`sql_injection_at_query`) has no list. The proposal is the exception that
would cover it: `[[exceptions]] rule = 'sinks.<rule>' with script = this
line's script`. The script itself is in the `script` field, not repeated in
`reason`. When no script is known the text says `with a uri_prefix or
client_cidr`.

`mail_injection` gets the `proposed: ` prefix and no suggestion: it has no
list, and the mail check does not consult `[[exceptions]]` today (noted as a
finding, not changed here).

### 3.4 The `script` field

`script` is a new **optional** event field (schema stays `2`, as with
`script_sha256` in 180baf7). It is the value of
`zend_get_executed_filename()` at the call: the file that contains the sink
call, or `<file>(<line>) : eval()'d code` inside `eval`. It is exactly the
string `[[exceptions]] script` is matched against, so an operator can copy it.

- Written only on Layer 3 lines and only with `[sinks] observe = true`.
- Omitted when PHP reports no file, when the entry point passes none
  (`mail`, `soap`), or when the path is longer than 1024 bytes.
- Privacy: a path of code on the server. Howdah already writes such paths in
  Layer 4 file-guard reasons and in `out_of_memory`. An attacker who can
  upload a file chooses its name; the JSON encoder escapes it, and
  `howdah-check` escapes it again for the terminal.
- Cost: with observe on, the glue asks the engine for the executing file on
  every guarded call, as it already does when `[[exceptions]]` is configured
  (`origin::ACTIVE`). With observe off, nothing.

This changes one sentence of `docs/log-schema.md` ("not its path"): with
observe on, a Layer 3 line carries the script path.

### 3.5 Bounds

- Observe adds no line to a call that would have been logged anyway: one
  finding, one line, as in detect.
- The one new source of lines is `include` with an empty `allow_paths`. A
  request includes hundreds of files. Those proposals are deduplicated per
  worker by directory in a fixed table of 256 hashes (2 KiB, no heap growth,
  keyed with the process's random hasher). Each directory is proposed once
  per worker. When the table is full, one line says so and nothing further
  is proposed for new directories in that worker.
- Each proposal string is capped (128, 255, 8 x 128 bytes; `script` 1024).
- With a non-empty `allow_paths`, include lines are ordinary findings and
  are not deduplicated (counts stay true).

### 3.6 The include hook

`include` with `allow_paths` needs the opcode hook so that a warm-opcache
include is seen (`[sinks] hook = "auto"` then turns the JIT off). Observing
`include` with an empty list makes the same choice, because a proposal set
built under the compile hook would miss cached includes and the operator
would arm an incomplete list. `php --ri howdah` shows the hook as before.

## 4. Layer 2 and the rules without lists

**Layer 3 list-less rules**: built, see §3.3. An exception scoped by rule and
script is sound there: those rules already honour `script` exceptions, and
the script is known at the call.

**Layer 2 (`[inspect]`)**: no `[inspect] observe` key. Not built, for three
reasons.

1. There is no script. Layer 2 runs while PHP registers request variables;
   `[[exceptions]]` refuses a `script` facet on an `inspect` rule for that
   reason. The facets that apply are `param`, `param_prefix`, `uri_prefix`
   and `client_cidr`.
2. Everything such an exception needs is already in the detect line: the
   rule, the variable name (in `reason`) and the `uri`. An observe mode would
   add no information, and "never block" is what `detect` already is.
3. Building the stanza text in the extension would put an attacker-chosen
   parameter name inside config-shaped text that operators paste. The
   existing reason quotes it as data; a proposal would present it as config.

The path to `block` for Layer 2 is therefore: read the detect lines per rule
(§5 makes that one command), write `param` or `uri_prefix` exceptions, arm.

**Layer 4**: unchanged.

## 5. Per-rule fire counts: `howdah-check rules`

### 5.1 Where the counts live

Checked first: the repo has no shared memory segment (the only `mmap`
mentions are comments), and there is one context per worker process. A
counter inside the extension would be per worker: `phpinfo()` would show
whichever worker answered, reset on every recycle, and php-fpm's
`pm.max_requests` would erase it. A shared segment is new attack surface in
a hardening extension. A php.ini directive is ruled out.

The event log is already the durable, cross-worker record, and every event
is in it. So the counts are computed from the log, by the tool operators
already have: a `rules` subcommand of `tools/howdah-check`. No change to the
extension is needed for counts by rule and action.

One field was missing for "from which scripts": Layer 2/3 lines did not name
the script. §3.4 adds it for Layer 3 under observe. Layer 2 cannot have it.
Layer 4 lines name the script only inside `reason`; `rules` does not parse
reasons, so Layer 4 shows no scripts (left as a follow-up: adding `script`
to Layer 4 lines would be cheap, but changes an existing mode's output).

### 5.2 The command

```
howdah-check rules [--since WHEN] [--rule NAME] [--top N] [--json] LOGFILE...
```

- Reads schema-2 (and schema-1) event lines from each file in order; `-` is
  stdin; a `.gz` file is read through `gzip -dc`. A syslog prefix before the
  `{` is skipped. Lines that are not Howdah events are counted and skipped,
  and so is a line that does not end in `}` (a torn write, or the last line
  of a file still being written).
- Per rule: counts by `log`, `block`, `proposed` (a `log` line whose reason
  starts `proposed: `) and `excepted`; first and last seen; `quiet for N
  days`; the top N scripts (from `script`); for Layer 1 and 2 rules the top N
  request paths; the top N distinct proposals.
- `--since` takes what `scan --since` takes (`7d`, `36h`, `2026-11-30`,
  `@epoch`).
- Exit 0, or 2 on a usage error or an unreadable file. Read-only.
- A rule with no events is not listed. The tool reads a log, not the config:
  absence means "no events in these files", not "armed and quiet". The report
  says so.

POSIX sh and awk only (busybox, CentOS 7): no jq, no `strftime`. Fields are
found by their quoted key; a quote inside a value is always written `\"`, so
a value cannot forge a key (the same argument the fail2ban filter makes).

### 5.3 Hostile input

`uri` and `script` are attacker-influenced, and a log file can hold anything.
Values are never decoded: the report prints the JSON-escaped form as it is in
the log (an escape character is the six characters `\u001b`). Any raw byte
outside printable ASCII is printed as `\xNN` in the text report. Distinct
scripts, paths and proposals are capped at 2000 per rule; the rest are
counted under `(other)`.

## 6. Config, schema, consumers

- `[sinks] observe = false`. TOML only. Unknown keys are still rejected
  (`deny_unknown_fields`); `[inspect] observe` is one of them.
- `docs/config.md`, `site/config-editor/schema.js` and its test.
- `docs/log-schema.md`, `docs/howdah-event.schema.json`,
  `crates/howdah-core/tests/event_schema.rs`, the site log-contract test:
  the optional `script` field.
- fail2ban and CrowdSec ban on `"action":"block"` only. A proposal is
  `"action":"log"`. The new strings in a line (`reason`, `script`) are JSON
  strings, so a path named `"action":"block"` is written `\"action\":\"block\"`
  and cannot match. Tested in the core (`log.rs`) and end to end by
  `lab/integration/observe.sh` (a script file with that name); the consumers
  lab (`lab/integration/log_consumers.sh`) runs an armed `command_exec` under
  observe and checks that fail2ban and CrowdSec ban nobody for it.
- No new `RuleId`. The catalog count does not change.
- One new C-ABI export, `howdah_sinks_observe`, used by the Rust glue only.
  No C shim changes.

## 7. Not built

- `[inspect] observe` (§4).
- Proposals for the default-block guards (§3.1).
- Arming `off` sinks under observe.
- Writing or merging config. Observe proposes; the operator decides. On a box
  that is already compromised the observed behaviour includes the
  attacker's.
- A proposed pattern tighter than `<program> *`: that needs the arguments.
- In-extension counters, a shared segment, a status endpoint (§5.1).
- `script` on Layer 4 lines, and exceptions for `mail_injection`.
