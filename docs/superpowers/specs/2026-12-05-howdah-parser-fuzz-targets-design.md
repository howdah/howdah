# Parser fuzz targets (short design)

Approved by the owner on 2026-12-05.

## Intent

Howdah's Layer-2 and Layer-3 guards parse attacker-influenced bytes by hand:
URLs, include targets, SOAP bodies, phar archives, serialized payloads and
query strings. Only the multipart code was fuzzed (three targets). The 1.7
security review found two HIGH bypasses in the SSRF URL parser by reading; a
fuzzer that knows the guard's invariant finds that class mechanically.

## What is built

One `cargo fuzz` target per parser in `fuzz/fuzz_targets/`, each asserting
"never panics" on raw bytes plus the invariant its guard rests on:

| Target | Code under test | Invariant beyond no-panic |
|---|---|---|
| `ssrf_url` | `sinks::ssrf`, `sinks::scheme` | A URL whose authority host is an internal literal is never parsed as no host or another host, whatever the userinfo holds; a NUL in the authority sets `suspicious`. The curl resolve pin only carries hostname characters. Scheme normalizing changes only the scheme's case. |
| `wrapper` | `sinks::wrapper` | A known wrapper prefix classifies the same in any letter case; `/proc/self/environ` is recognised through `.`, `x/..`, repeated slashes and a `file://host` prefix. |
| `soap_request` | `sinks::soap` | A DOCTYPE that is the first markup is refused behind any legal prolog filler. The reason is a fixed string. |
| `phar_sig` | `sinks::phar_sig` | Reads are linear in file size; a keyless native trailer is always `Keyless`. |
| `unserialize_scan` | `sinks::unserialize_classes` | Bounds hold; every class of a well-formed payload is reported in order, or `capped` is set. |
| `cgi_arg` | `inspect::cgi_arg_injection` | A literal `=` is never flagged; `-d <directive>=value` is flagged in every dash and separator encoding. |

Seeds are short benign inputs taken from the unit tests
(`fuzz/corpus/<target>/seed*`).

## CI

`fuzz-smoke-parsers` in `ci.yml`: 60 seconds per target on every pull request,
non-blocking (`continue-on-error`), crashing input uploaded as an artifact.
The existing blocking `fuzz-smoke` job is unchanged.

## Approaches considered

- **Invariant targets (chosen).** Each target encodes what the guard promises,
  so a bypass shows up as a failed assertion.
- **No-panic only.** Cheaper to write but blind to the bypass class the review
  found; rejected.
- **Differential against PHP / libcurl.** The strongest check for the URL
  parser, but it needs PHP in the loop and belongs in the lab; left for later.

## Not included

No change to shipped code. A target that finds a bug gets its own fix and
regression test.
