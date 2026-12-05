# Input-to-sink correlation: more sources, a table that cannot be padded out, two more targets

Status: built on `feat/correlation-sources`, after 1.8.0. Extends
`2026-12-05-howdah-input-sink-correlation-design.md`; everything in that note
still holds unless this one says otherwise. This note describes only what is
built.

## What changed, in one table

| Part | 1.8.0 | Now |
|---|---|---|
| Sources | GET, POST fields, cookies | plus JSON body string values (`json`), the raw body as one value (`body`), request header values (`header`) |
| Table | first 64 values win | 128 slots, 16 reserved per source, keyed random sample when crowded |
| Layer 2 | GET, POST, cookie, path | plus JSON body string values |
| Targets | command, code, include | plus `unserialize` (object payloads) and outbound calls (whole URL or host; log only) |

Invariants kept: fixed size, no allocation on the remember path or the sink
path, zeroed at request end, nothing of a value, a header, a body or a sink
argument is ever logged, and the rule keeps its own mode
(`[sinks.input_correlation] mode`, default `detect`), independent of
`sinks.mode`. Nothing new blocks by default. No new php.ini directive and no
new rule id: the catalog stays at 52.

## Part 1: sources

### The request body

PHP only parses urlencoded and multipart bodies into `$_POST`. Anything else
(JSON APIs above all) the script reads from `php://input`, and 1.8 never saw
it. Howdah already wraps the SAPI's `read_post` callback
(`crates/howdah-sys/read_post_hook.c`), through which every byte of a request
body passes whoever reads it. The glue (`post_scan::decide`) now hands those
bytes to the core for every body that is not multipart:

- `howdah_body_begin(ctx, content_type, len)` once per request; the core says
  whether it wants the bytes at all (correlation with `body = true`, or Layer 2
  enabled).
- `howdah_body_feed(ctx, buf, len)` per chunk read.

Multipart bodies are not fed: their fields already arrive through the input
filter as POST values, and file contents are not request values.

**The raw body is remembered as one value**, source `body`: its first 128
bytes, its running length and its character classes, in a slot of its own
outside the table (so it cannot be evicted and evicts nothing). This is what
`system(file_get_contents('php://input'))` and `eval(file_get_contents('php://input'))`
need, and it is done for every non-multipart body, urlencoded included, because
a script can read `php://input` whatever the Content-Type says. It costs one
128-byte copy per request.

**JSON string values are remembered one by one**, source `json`, and scanned by
Layer 2 (Part 3). The body is lexed as JSON when the Content-Type is
`application/json`, `text/json` or any `+json` type, **or** when its first
non-whitespace byte is `{` or `[`. The second rule exists because applications
call `json_decode` on the body without checking the Content-Type, so the
client chooses the header; trusting it would be a one-header evasion. No other
structured format (XML, msgpack, YAML) is taken apart.

### The JSON extractor (`crates/howdah-core/src/jsonscan.rs`)

Hand-written, no new dependency, streaming (it is fed the chunks as the SAPI
reads them and never holds the body).

- It is a lexer, not a parser. A string is an object key exactly when the next
  non-whitespace byte is `:`; everything else is a value. That needs no stack.
- **There is no depth limit.** The brief asked for nesting "to a fixed depth";
  a stack-free lexer does not need one, and a depth limit would be an evasion
  (nest the value one level deeper than the limit). Depth costs nothing here.
- Escapes are decoded the way `json_decode` hands the string to the script:
  `\" \\ \/ \b \f \n \r \t` and `\uXXXX` with surrogate pairs. A lone surrogate
  becomes U+FFFD, an unknown escape yields the escaped byte, a malformed `\u`
  is dropped.
- Bounds: the first **256 KiB** of a body are lexed (`JSON_MAX_SCAN_BYTES`);
  the first **16 KiB** of a decoded value are kept (`JSON_VALUE_BYTES`, the
  Layer 2 default `max_value_bytes`), its true length is counted. One pass,
  constant work per byte. The 16 KiB buffer is allocated once per worker, the
  first time a body is lexed, and zeroed after every request that used it.
- Malformed input cannot fail it or make it panic (no indexing that is not
  bounds-checked by construction, no arithmetic that can overflow). Being
  lenient only ever means reporting a string a strict parser would refuse.
- Fuzzed: `fuzz/fuzz_targets/json_strings.rs` (arbitrary bytes in arbitrary
  chunks: no panic, at most one report per closing quote, result independent
  of chunking; generated well-formed documents: every string value reported in
  order and decoded correctly, no key reported, or the cap flag is set).

### When the body is known, and what that means

Measured by `lab/integration/correlation_sources.sh` (tests 8 to 12): a fixed
`system()` call whose argument equals a string in the body, with the script
reading the body before the call, after it, or never.

| | POST | PUT (and other methods) |
|---|---|---|
| PHP 5.4.16, built-in server | read by PHP before the script | read when the script reads `php://input` |
| PHP 5.6.40, built-in server | same | same |
| PHP 7.4.33, built-in server | same | same |
| PHP 8.3.37, built-in server | same | same |
| PHP 5.6.40, php-fpm behind nginx | same | same |
| PHP 8.3.37, php-fpm behind nginx | same | same |

So for a POST the body's values are known for the whole script, whether or not
it reads the body. For a PUT, PATCH or DELETE they become known at the moment
the script reads `php://input`, chunk by chunk.

Howdah does **not** force an early read. Reading a body the script did not ask
for changes behaviour (a script that streams a large upload from `php://input`
would have it consumed or buffered under it), and it is not needed: a script
cannot pass body bytes to a sink before it has read them, and every read goes
through the hook. A sink call that happens before the read cannot involve the
body. Two consequences worth stating:

- A value is known once the chunk that completes it has been read. A script
  that reads half a body and acts on it is covered for that half.
- A JSON string that ends exactly at the end of a truncated document (no
  closing bracket after it) is not reported: nothing tells the hook the body
  has ended. A document `json_decode` accepts always has that bracket.

Nothing is buffered beyond the fixed structures above.

Not measured: Apache mod_php, php-cgi, LiteSpeed, and PHP 5.5, 7.0 to 7.3,
8.0 to 8.2, 8.4 to 8.6. `enable_post_data_reading = Off` (POST then behaves
like PUT) was not run either.

### A body PHP drains after the request

When a script never reads a PUT body, PHP reads and discards it in
`sapi_deactivate`, which runs after every module's post-deactivate, through
the same hook. The glue had already wiped the request by then, so those bytes
opened a new core request and (with this change) were remembered into the
next request on the same worker. The lab caught it: with the guard removed,
test 11 fails on PHP 5.6 and 8.3. The fix is in `post_scan.rs`: a latch set at
post-deactivate, and a read that arrives while it is set and while PHP says
"modules activated, not starting up" (`howdah_request_phase()`, one new C
getter in `read_post_hook.c`) is the drain of the finished request and is
ignored. A new request's early body read happens during startup and clears
the latch. If the two were ever confused the failure is to scan too much, not
too little. The stale "request begun" flag this drain used to leave behind is
a 1.8.0 behaviour too; its effect there was not investigated.

### Request headers

Header values are remembered (source `header`) as PHP registers them: the
`HTTP_*` entries of `$_SERVER`, through the existing input filter. Correlation
only: Layer 2 does not scan them, and no switch to make it do so was added
(Layer 2 signatures on `User-Agent`, `Referer` and `Accept` strings would be a
false-positive source with nobody asking for it).

No skip list. Every request header is client-controlled, `User-Agent`
especially (`system($_SERVER['HTTP_USER_AGENT'])` is a classic backdoor), and
a skip list is a list of places to hide. Volume is the table policy's job:
headers have their own reserve and cannot crowd out other sources.

Limit: PHP builds `$_SERVER` lazily (`auto_globals_jit`). A script that
mentions `$_SERVER` gets it built before it runs, and the headers are seen. A
script that reads headers only through `getallheaders()`,
`apache_request_headers()` or `getenv()` never causes the build, and those
values are not seen (test 19 records this). Howdah does not force the build
for this rule: it costs every request and is what `[inspect] mode = "block"`
already does for its own reasons.

`headers = false` and `body = false` under `[sinks.input_correlation]` turn
the two source groups off (`body` covers both `json` and `body`; it does not
turn off the Layer 2 scan of JSON values).

## Part 2: the table

1.8 remembered the first 64 qualifying values. Sixty-four junk parameters in
front of the real one was a certain miss.

Now: **128 slots**, plus the body slot. Each of the five pooled sources (get,
post, cookie, json, header) has **16 reserved**; the remaining 48 are shared.
While there is room, remembering is one copy, as before. When the table is
full:

1. A source holding fewer than its 16 always gets a slot, taken from a source
   holding more than 16.
2. Otherwise the newcomer competes on a priority with the entries of sources
   above their reserve and with its own source's entries, and replaces the
   lowest if it is higher.

The priority is a keyed hash (SipHash via `std`'s `RandomState`, seeded from
the OS when the extension loads; php-fpm workers forked from one master share
the key, which no client can read either way) of the value's stored prefix,
its length and a per-request counter kept by each worker. The survivors of a
crowded source are therefore a uniform
random sample of it, of at least 16, that the client cannot predict or steer:
not by order (first or last), not by length, not by content. The per-request
counter makes every request a fresh draw; without it a given value would be
always kept or always dropped on a given worker.

Why this and not something simpler:

- *Keep the first N / the last N*: pad before, or after. Certain miss.
- *Keep the longest* (or any content-derived rank): pad with longer junk.
  Certain miss.
- *Per-source quotas only*: stops cross-source padding, does nothing inside a
  source.
- *Random sample with a secret*: the best a fixed-size table can do against
  same-source padding. The miss is never certain.

**Cost.** Priorities are computed only once the table overflows (one pass of
128 hashes). After that each further value costs one hash of at most 128
bytes, and a cached floor (the lowest evictable priority) rejects most of them
without looking at the table; a pass over 128 entries happens only when the
newcomer could win. The no-match sink path is unchanged in shape: a request
that remembered nothing costs one test; otherwise one pass over the argument
with a 4-byte gram Bloom filter. An evicted value leaves its filter bit set,
which can only cost a comparison that fails.

**Memory per worker:** about 20 KiB inline (129 x 128 bytes of value prefixes,
129 x 24 bytes of entries, a 512-byte filter), up from about 10 KiB, plus the
16 KiB JSON buffer in workers that have ever seen a JSON body.

**What evasion remains.** Padding the *same source* as the payload still
lowers the chance of detection, to roughly slots-available / values-sent per
request:

- POST or GET: bounded by `max_input_vars` (PHP's 1000, Howdah's 2000): no
  worse than about 6 to 12%. Measured: 900 junk fields in front of the value,
  seen in 4 of 60 requests.
- Headers: bounded by the server's header limits, a few hundred at most.
- JSON: the 256 KiB lexing cap allows some 20,000 short strings: about 0.5%.
  A payload placed after the first 256 KiB of a JSON body is not seen at all.

An attacker who must send the request many times is seen with that rate each
time; one who needs it once has good odds. Padding one source never affects
another: 900 junk POST fields do not push out a cookie (test 20, 5 of 5).
Transformed input stays out of reach, as before.

## Part 3: Layer 2 on JSON values

Each JSON string value is passed to the Layer 2 classifiers as a new source,
`Source::Json`, under the same `[inspect]` switches, modes and
`[inspect.limits]` budgets as every other value (a JSON string counts as one
value; the first `max_value_bytes` of it are scanned). The event reason is
`<class> pattern in json body value`. No key name is logged, unlike GET/POST/
cookie events which name the variable: a JSON key is attacker-chosen text of
any length and the path to a nested value is not something the lexer tracks.

`[inspect] mode = "block"`: for a POST, PHP has read the body before the
script, so the refusal is delivered before the script runs like any other
Layer 2 block (test 49). For a PUT the script is already running when it reads
the body; the block is latched and the refusal is best-effort at request end,
as it is for any Layer 2 hit found late. The body itself is never truncated.

Header values are not scanned (`Source::Header` is correlation-only in the
core, not merely by configuration).

A JSON document sent with a form Content-Type is also parsed by PHP as an odd
POST variable, so Layer 2 can write two events for it (one `post`, one
`json`).

**False-positive gate.** Zero Layer 2 events and zero `input_reaches_sink`
events are required from:

- the existing benign request corpora (`lab/integration/corpus`,
  `lab/bench/corpus`) through `input_sink.sh` and the bench;
- four new benign JSON bodies in `lab/integration/corpus/json` (an order with
  nested objects and addresses, a CMS article with long markdown, backticks
  and SQL-looking prose, a webhook event with URLs and base64, search filters
  and settings), each sent as `application/json`, as `text/plain` and by PUT
  to an endpoint that reaches every correlated sink with the request's first
  string as quoted data (`correlation_sources.sh` test 34), and at core level
  in `crates/howdah-core/tests/json_corpus.rs`.

Writing that corpus needed two edits to my own first draft, which is the
honest measure of the risk: prose such as "`cat` is the category column" in a
JSON string trips `command_injection` exactly as it would in a POST field.
JSON bodies carry more free text than form fields do; expect Layer 2 to log
more on JSON-heavy applications. It logs only.

## Part 4: two more targets

Both reuse the rule `input_reaches_sink` with a distinct `reason`, not new
rule ids. One rule means one mode, one exception name
(`sinks.input_reaches_sink`), one line in every consumer's rule list, and no
change to the catalog, the config editor's rule table, the coverage counts or
the fail2ban/CrowdSec filters. The reason already carries source, function and
match kind, which is all a new id would add.

### unserialize

`<source> value reached unserialize verbatim (whole argument, serialized object)`
when a remembered value is the **whole** argument of `unserialize()` **and**
the argument contains an object token (`O:` or `C:`; the existing
`sinks::unserialize_classes` scanner decides, and a scan that hit its cap
counts as yes). Scalars and arrays from the request are not an event: that is
ordinary, if unwise, application behaviour and cannot instantiate anything.
A value wrapped in a longer payload is not the whole argument and is not an
event; transformed input (`unserialize(base64_decode($_COOKIE['x']))`, the
common shape) is not seen, as everywhere in this rule.

The `unserialize` sink's own rule and allowlist are unchanged and independent:
with `[sinks.unserialize]` at its default (off) the correlation still works,
because the hook is always installed; with both on, a call can write both
events. Under `mode = "block"` the call returns `false`. Switch:
`unserialize = false`.

### Outbound calls

`<source> value reached <function> verbatim (whole URL)` or `(URL host)` when
a remembered value is the whole target of an outbound call, or exactly its
host or `host:port`. Seen at the calls the SSRF guard already hooks
(`file_get_contents`, `fopen`, `get_headers`, `fsockopen`, `pfsockopen`,
`stream_socket_client`, `curl_exec`): five call sites in `ssrf_hook.c` call a
new glue function before the guard's own checks. A local path never matches
(the target must be `scheme://...`, or a bare host for the socket functions
and curl).

**Detect only, always.** This target never refuses a call, even with
`mode = "block"`. Fetching a URL the request supplied is what webhooks,
importers, oEmbed and image proxies do all day; it is a fact worth having next
to an `ssrf` event or when reading back through an incident, and it is not by
itself evidence of anything. Operators with such a feature will see one event
per use and should except the script
(`[[exceptions]] rule = "sinks.input_reaches_sink"`) or set
`outbound_url = false`. **It is off by default** (owner decision, 2026-12-05,
reversing this note's first draft): a signal that fires on normal behaviour
teaches operators to ignore the rule.

It rides the SSRF trampolines and does not install them. They are installed in
the default configuration (the file-open wrapper firewall needs them); a
configuration that turns off everything that needs them loses this target too.
A host that matches is reported whatever the SSRF guard thinks of it; nothing
is resolved.

Cost when the request remembered nothing: one call and one test per outbound
call. Otherwise at most 2048 bytes of the target are read and up to five
exact-match probes made, each a filter test first.

## Configuration

```toml
[sinks.input_correlation]
mode = "detect"        # detect (default) | block | off
min_value_bytes = 8    # 4..128
headers = true         # remember request header values
body = true            # remember the raw body and JSON body string values
unserialize = true     # the unserialize target
outbound_url = false   # the outbound-call target: opt-in (log only, whatever the mode)
```

Unknown keys are still rejected. Layer 2 on JSON follows `[inspect]` (its
`enabled`, `mode`, class toggles and limits) and has one switch of its own,
`[inspect] json = true`, added because of what the scan costs (below).

## Cost, measured

Core micro-benchmark (release build, one core, 20,000 requests, the bench's
4096-byte JSON body: 81 string values, 2.9 KB of string bytes, then
`system` and `include` checks):

| | per request |
|---|---|
| bodies not wanted (Layer 2 off, correlation off) | 0.4 us |
| lexer alone | 8 us |
| correlation only (lex, remember 81 values, two sink checks, wipe) | 19 us |
| Layer 2 only (lex, scan 81 values) | 76 us |
| defaults (both) | 85 us |

So the lexer is about 2 ns per byte, remembering about 0.13 us per value, and
the Layer 2 classifiers about 0.8 us per value (23 ns per byte), the same rate
they charge a form field. End to end (`lab/bench`, PHP 8.3 php-fpm behind
nginx, p50): the 4 KB JSON request went from +13 us over no extension (1.8.0,
which ignored the body) to +100 us, with correlation on or off; the 1 KB form
requests did not move beyond noise. The JSON cost is Layer 2's, which is why
`[inspect] json` exists.

## Limits (in addition to 1.8's)

- Same-source padding lowers the detection rate (Part 2). A JSON payload past
  the first 256 KiB of the body is not seen.
- A raw body is compared by its first 128 bytes and its length, like any long
  value.
- Headers read without `$_SERVER` are not seen.
- JSON only; XML and other body formats are covered only as the raw body.
- A body read from `php://input` in a multipart request
  (`enable_post_data_reading = Off`) is not remembered.
- Outbound calls made by other means (`readfile`, `file`, `copy`,
  `curl_multi_exec`, the sockets extension, `SoapClient`, database drivers)
  are not seen; redirects are not followed by this rule.
- `unserialize`: whole argument only; `allowed_classes` is not consulted.
- Timing and coverage were measured only on the versions and SAPIs in the
  table above.

## Verification

- `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`.
- `lab/integration/correlation_sources.sh`: 50 asserted checks and one
  recorded limit (test 19) on PHP 5.4, 5.6, 7.4 and 8.3 with the built-in
  server, and on 5.6 and 8.3 with php-fpm behind nginx.
- `lab/integration/input_sink.sh` (test 17 flipped from "limit" to a hit).
- Fuzz target `json_strings`.
- `lab/bench` opt-in workloads `post_form_1k_sink`, `post_json_4k_sink` with
  configs `l123` and `l123_nocorr`.
