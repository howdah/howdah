# Howdah input-to-sink correlation (design)

**Status:** approved by the owner as "log-first, with a benign-corpus false-positive gate"; implemented on branch `feat/input-sink-correlation`.
**Date:** 2026-12-05
**Parents:** `2026-10-23-howdah-layer2-input-inspection-design.md` (where request values pass through), `2026-10-23-howdah-layer3-sink-hardening-design.md` (the sinks).
**Rule:** `input_reaches_sink` (Standard, Layer 3). Catalog 51 → 52.
**Extended by:** `2026-12-06-howdah-correlation-sources-design.md` (JSON, raw-body and header sources; a 128-slot sampled table in place of "first 64"; `unserialize` and outbound-call targets). Where the two differ on sources, the table or limits, the later note is current.

---

## 1. Intent

Layer 2 is handed every decoded GET/POST/cookie value. Layer 3 sees the argument
of every guarded command, code and include sink. Both run in the same process
and nothing links them. This rule links them: **a value that arrived in this
request is in a sink's argument, byte for byte, in a position where it acts as
command or code.**

It is not taint tracking. Howdah does not follow a value through the program;
it remembers a bounded set of values and compares them with the argument when a
sink is called. That is cheap, has no effect on the engine, and is honest about
what it misses (§7).

## 2. Which sinks

| sink class | functions / constructs | matches that count |
|---|---|---|
| command | `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open` | whole, start, inside |
| code | `eval`; string `assert` and `create_function` body (PHP < 8) | whole, start, inside |
| path | `include` / `require` (+ `_once`) | whole only |

Left out on purpose:

- **`unserialize`**: `unserialize($_COOKIE[...])` is everywhere in legacy
  applications, benign and not. It would be noise; the `unserialize` sink's class
  allowlist is the right tool.
- **callbacks** (`call_user_func`, `array_map`, ...): the hottest hooked
  functions, their dangerous names are shorter than any sane threshold
  (`system` is 6 bytes), and `dangerous_callback` already reports them.
- **`preg_replace` `/e`**, `mail`, XML, SSRF, file opens, phar: either a
  different question (URL/host, not "is this code") or already covered by a rule
  that looks at the argument itself.

## 3. What counts as a match

Substring matching alone would be wrong in both directions for a log-first rule:
a search term passed through `escapeshellarg`, or a template name concatenated
into an include path, are in the argument verbatim and are fine. So the rule has
three match kinds, and the kind is in the event:

1. **whole argument**: the argument is the value. `system($_POST['c'])`,
   `eval($_POST['x'])`, `include $_GET['f']`. All three sink classes.
2. **start of argument**: the argument begins with the value: the request chose
   the program to run or the first statement evaluated.
   `system($_GET['c'] . ' 2>&1')`. Command and code sinks.
3. **inside argument**: the value is somewhere else in the argument, **and** it
   carries characters that are syntax in that context, **and** it is not sitting
   inert inside a single-quoted literal. Command and code sinks.

"Syntax in that context" is decided by a small quoting-state machine that is
advanced over the argument only when an occurrence has been found:

| where the value sits | counts when the value contains |
|---|---|
| shell, unquoted | one of `; \| & < > ( ) $ `` ` `` ' " \` or a newline |
| shell, inside `"..."` | one of `$ `` ` `` " \` |
| shell, inside `'...'` | a `'` (otherwise it is literal data: the `escapeshellarg` shape) |
| PHP, unquoted | any ASCII byte other than letters, digits, `_ . + -` and whitespace |
| PHP, inside `"..."` | one of `$ " \` |
| PHP, inside `'...'` | a `'` or a `\` (otherwise inert: the `var_export` / `addslashes` shape) |

Consequences, all deliberate:

- A plain word or number spliced into a command or into code (`status`,
  `photo-1.jpeg`, `1234.5678`, a session id) is not an event. It cannot change
  what runs.
- Include matches are whole-argument only, so `include "tpl/$name.php"` is never
  an event, whatever `$name` is. Traversal through such a path is
  `path_traversal` (Layer 2), `include.allow_paths` and the wrapper firewall.
- An unquoted value with only spaces in it (`grep -r hello world /data`) is not
  an event. Option injection without shell metacharacters is therefore missed
  (§7).

## 4. Bounds

All fixed, none configurable except the minimum length.

| bound | value | why |
|---|---|---|
| values remembered per request | **64** | Typical requests carry a handful of values of 8+ bytes (a few cookies, a few fields); 64 covers large forms. First come, first kept: PHP parses GET, then POST, then cookies. |
| bytes kept per value | **128** (prefix) | 128 identical bytes is ample evidence; longer values are remembered by their first 128 bytes plus their true length (so "whole argument" still means same length). |
| memory | **64 × 128 = 8 KiB** of values + 1 KiB of index + a 512-byte filter, **inline in the per-worker context** | No allocation, ever, on either path. |
| minimum value length | **8 bytes** (`min_value_bytes`, 4..128) | See below. |
| argument bytes searched | first **64 KiB** | Bounds the sink-side pass. |
| value bytes classified | first **4096**; a longer value is never treated as inert-in-quotes | Bounds the per-value cost at arrival. |
| verification work per sink call | **256 KiB** of comparisons, then stop with no match | An attacker who controls both the values and the argument cannot make the search quadratic. Fail open. |

**Why 8.** Short values match everything: `1`, `en`, `asc`, `date`, `status`
appear in fixed commands and code all the time. At 8 bytes a coincidence needs a
whole-argument or start-of-argument collision with a fixed string, or syntax
characters, which fixed text rarely shares with a request. The cost is that
one-word probes (`id`, `whoami`, `uptime`) are not seen; the first command that
does anything (`cat /etc/passwd`, `uname -a`, any pipeline) is. Operators who
prefer the other trade can set `min_value_bytes = 6` (or as low as 4).

**Time.** Arrival: one copy of at most 128 bytes and one pass over at most 4096
bytes per qualifying value, nothing for shorter values. Sink call: nothing when
no value was remembered; otherwise one pass over the argument doing a 4-byte
load, a multiply and a bit test per byte (a 4096-bit filter over each value's
first four bytes), and a byte comparison only where the filter hits. No
allocation unless an event is written.

## 5. Storage: the values, not fingerprints

The values themselves (their first 128 bytes) are kept for the lifetime of the
request.

- Fingerprints cannot answer "inside the argument" without a rolling hash per
  distinct value length, which costs more than the comparison it replaces, and
  they cannot support the quoting rules of §3 at all (those need to know which
  characters the value contains; that part could be precomputed) nor verify a
  filter hit (that part cannot).
- The values are already in the worker's memory for exactly this long, in
  `$_GET`/`$_POST`/`$_COOKIE`. Keeping a bounded copy for the same lifetime adds
  no new exposure, provided it does not outlive the request.

So: the table is **zeroed** (not just reset) when the request ends
(`howdah_request_forget_inputs`, called from the glue's request teardown, which
also runs on the bailout path) and again at the next request's begin. It lives
in the context, is never serialized, and **nothing in it is ever logged**.

## 6. The event, mode and configuration

```json
{"rule":"input_reaches_sink","layer":3,"action":"log",
 "reason":"post value reached system verbatim (whole argument)", ...}
```

The reason names the input source (`get`/`post`/`cookie`), the guarded function
as the existing sink events name it, and the match kind. Never the value, never
the argument, and not the parameter name either. The other fields are the
standard ones.

The correlation runs beside the sink's own check and writes its own line, so one
call can produce two events (for example `command_exec` and
`input_reaches_sink`). `howdah_take_sink_log_line` hands out both.

```toml
[sinks.input_correlation]
mode = "detect"        # detect (default) | block | off
min_value_bytes = 8    # 4..128
```

- `mode` is the rule's own. It does **not** inherit `sinks.mode` (so an operator
  who set `[sinks] mode = "block"` for the allowlisted sinks does not arm a new
  rule by upgrading) and it does not depend on the mode of the sink it rides on:
  `[sinks.command_exec] mode = "off"` leaves correlation at `system()` working.
  Global `mode = "off"` and `[sinks] enabled = false` silence it, like every
  other sink rule.
- `block` refuses the call the way the sink's own block does (the function
  returns `false`, the include/eval is skipped) and the script continues.
- `[[exceptions]]` with `rule = "sinks.input_reaches_sink"` and the usual sink
  facets (`script`, `script_sha256`, `uri`, `client_cidr`).
- No php.ini directive.

**What has to be armed.** Remembering values rides the SAPI input filter Howdah
installs unconditionally at startup; it does not need `[inspect]` to be enabled
and is not subject to the Layer 2 scan budgets. On the sink side:

- command sinks: the function hooks are always installed. Nothing to arm.
- `eval` / `include`: these ride the include/eval hook, which is installed when
  anything needs it: the include firewall (on by default), `eval` (on by
  default), `include.allow_paths`, or Layer 4 `deny_exec_dirs`. With all of those
  off, no hook is installed and correlation does not see `eval`/`include`. The
  rule does not force the hook on by itself: that would change which
  configurations keep the hook away entirely (`jit.sh` J1).
- `assert` / `create_function`: hooked when that legacy sink's mode is not off
  (the default inherits `sinks.mode = "detect"`).

The cost of arming is the per-request cost in §4; there is no extra hook.

## 7. Limits

- **Transformed input is not seen.** Anything decoded, trimmed, case-changed,
  escaped, or otherwise altered between the request and the sink no longer
  matches. `system(base64_decode($_POST['c']))` is the standard example. PHP's
  own URL decoding is not a transformation: the filter sees the decoded value,
  which is what the script sees.
- **Only GET, POST (urlencoded and multipart fields) and cookie values.** Not
  `php://input`, not JSON bodies, not request headers, not uploaded file
  contents, not `REQUEST_URI`/`PATH_INFO`, and not parameter *names*.
- **Only string arguments.** An array command (`proc_open([...])`) or any
  non-string argument is not inspected (this is the sink hooks' existing limit).
- **Values under `min_value_bytes`** are not remembered. With more than 64
  qualifying values only the first 64 are; a request can pad itself past that.
- **Long values** are compared by their first 128 bytes, and their characters
  are judged over the first 4096.
- **Option injection** with no shell metacharacter (`--output=/x`) inside a
  longer command is not an event; neither is a bare word. Start-of-argument and
  whole-argument matches do not need metacharacters.
- **The quoting model is small.** Shell: single quotes, double quotes,
  backslash. PHP: the same plus `//`, `#` and `/* */` comments. Heredocs,
  `$(...)` nesting and shell comments are not modelled, so an occurrence can be
  misjudged in either direction in such text.
- **Include**: whole argument only, and the argument is what the hook sees. With
  the compile hook (the default mechanism) `include_once`/`require_once` hand
  over a resolved path, so a relative value does not match there; and an include
  served from a warm opcache is not seen at all (the existing caveat).
- **Coincidence.** A fixed argument that equals a request value of 8+ bytes
  (`include 'footer.php'` while a file-manager request carries
  `file=footer.php`) is an event. It is the reason the default is `detect`.
- Another extension's input filter that rewrites values after Howdah's (for
  example `filter.default`) makes the script see a different value.

## 8. False-positive gate and tests

- Unit: `crates/howdah-core/src/correlate.rs` (match kinds, quoting, bounds,
  wipe, adversarial input) and the `correlation_*` tests in `ffi.rs` (modes,
  independence, exceptions, per-request lifetime, privacy of the line).
- Lab: `lab/integration/input_sink.sh`: positives on every sink; the benign
  shapes (`escapeshellarg`, a plain word, a template name, `var_export`, fixed
  commands beside unrelated values); the benign request corpora in
  `lab/integration/corpus` replayed against an application that reaches every
  correlated sink on every request, requiring zero events; block, off,
  `min_value_bytes`, a scoped exception; and three of the limits above, pinned.
- The existing sink labs' benign cases (`sinks.sh`, `legacy_sinks.sh`) still
  require an empty log.
