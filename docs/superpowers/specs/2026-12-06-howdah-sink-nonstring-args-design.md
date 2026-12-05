# Howdah sink guards and non-string arguments (design)

**Status:** implemented on branch `fix/sink-nonstring-args`; not merged.
**Date:** 2026-12-06
**Parents:** `2026-10-23-howdah-layer3-sink-hardening-design.md` (the sinks), `2026-10-24-howdah-layer4-after-breach-design.md` (the `allow_exec_binaries` facet), `2026-12-05-howdah-input-sink-correlation-design.md` (`input_reaches_sink`).
**Rules:** none added. No new php.ini directive, no new config key. Catalog stays at 52.

---

## 1. The gap

A sink trampoline runs before the PHP function parses its parameters. Every
trampoline read its argument only when it was already `IS_STRING` and chained
the call unguarded otherwise. Two consequences, both documented as known
limitations since 1.2:

1. `proc_open(['prog', 'arg'], ...)` (PHP 7.4+, no shell, `argv[0]` is run) was
   never inspected.
2. Any guarded call whose argument PHP would *coerce* to a string (an int, a
   float, a bool, an object with `__toString`) ran unguarded. A sink armed with
   `block` could be walked past with `system(new Wrapper($cmd))`.

Writing the lab for this turned up a third case in the same line of code: the
PHP 7.0+ include/eval opcode handler compared the operand's type without
reading through a reference, so `global $p; include $p;` and `include $ref;`
were not inspected either (the compile-pointer mechanism was not affected).

## 2. Approach: let PHP coerce, once, and read the result

The guard must see the string PHP will use, and `__toString` must not run a
second time (it can have side effects and can answer differently).

PHP's own parameter parsing converts in place: it overwrites the argument slot
of the call frame with the string and hands the function a pointer into it.
So the trampoline does the same thing first, with the same routine
(`howdah_arg.h`):

- PHP 7.0+: `zend_parse_arg_str_weak()` on the slot, after the same
  `strict_types` test PHP makes.
- PHP 5.x: `zend_parse_parameters_ex(ZEND_PARSE_PARAMS_QUIET, n, "z…s")`, the
  `s` specifier on argument *n*.

The guard reads the string now in the slot. The function's own parser then
finds a string and converts nothing. One `__toString` call, one set of bytes,
only the callee's frame written (the caller's variable is untouched, as with
PHP's own parsing).

Left alone, on purpose (the call is chained exactly as before):

| argument | why |
|---|---|
| absent, `NULL` | PHP reads it as `""` or as "not given"; nothing can run from it |
| array, resource | PHP rejects it for a string parameter (the one exception, `proc_open`, is §3) |
| any non-string from a `strict_types` caller | PHP throws `TypeError` instead of converting |
| object without `__toString` | PHP reports it; the function does not run |

If the conversion ran user code and failed (a `__toString` that threw, or
returned a non-string), PHP would not run the function. The trampoline returns
without calling the original, so `__toString` is not called again.

Where the function has several string parameters, they are coerced in PHP's
order (1, then 2, …), so `__toString` calls on different arguments keep their
order.

## 3. `proc_open` array form

PHP converts each element on a temporary (`zval_get_string` /
`zval_try_get_string`), so there is no parsed result to read afterwards. The
trampoline:

1. separates the callee's copy of the array (the caller's array is never
   written) and converts the non-string elements in it, once, with the routine
   PHP uses; PHP then finds strings. Replaced values are released only after
   the call returns, so no destructor runs earlier than it would have;
2. packs what it looks at for the core: one flag byte, then each element
   followed by a NUL;
3. asks the core with a new sink id, `HOWDAH_SINK_COMMAND_ARGV` (same decide
   callback, same `command_exec` rule), then the Layer 4 binary facet.

**Bounds:** the first 64 elements and 8192 packed bytes. An element is read up
to its first NUL (PHP refuses a command element containing one). Past either
bound the command is marked *truncated*; an element that does not fit is kept
up to the bound.

**How the array meets the string-based checks:**

| check | what it is given |
|---|---|
| `[sinks.command_exec] allow` | the array written as a command line: elements joined by one space, an element that is empty or has a byte outside `[A-Za-z0-9_@%+=:,./-]` in single quotes. `allow = ["convert *"]` covers `['convert', 'a b.png']`; `"true"` covers `['true']` only. Patterns are anchored at the start, so `argv[0]` is judged first, and the quoting means a program *named* `git status` cannot pass for `git` plus an argument. A truncated command can only match a `prefix*` pattern. |
| Layer 4 `allow_exec_binaries` | `argv[0]`, whole (not split on whitespace: no shell will split it). New core entry `howdah_behavior_check_binary_argv0_at`. |
| `input_reaches_sink` | an event when a request value **is** `argv[0]`; or, when `argv[0]` is `sh`/`bash`/`dash`/`ash`/`ksh`/`zsh` and `argv[1]` is exactly `-c`, when a value sits in `argv[2]` the way it would in `system()`'s argument. A value that is any other element is **not** an event: with no shell it is data, and that is the safe way to call a program. |

**Edge cases:** an empty array is chained (PHP refuses it). A nested array
element becomes `"Array"` with PHP's warning, as in PHP. A symbol table passed
as the array is chained uninspected. Malformed packing can only fail open in
the core (`parse_argv` returns `None`), never panic.

## 4. include / eval

- **Compile-pointer mechanism** (PHP 5.x; `hook = "compile"`; `auto` when only
  `eval` is armed): unchanged. The engine has converted the operand before the
  hook sees it.
- **Opcode handler** (PHP 7.0+): the VM converts a non-string operand on a
  temporary inside its handler, and a CV operand is the script's own variable,
  so there is no slot to coerce into. The handler now (a) reads through a
  reference, and (b) for a real non-string marks the opcode *pending* and
  dispatches; the compile hooks, now installed beside the opcode handler and
  inert otherwise, judge the string the VM produced. The mark is matched on
  frame and opline, so an include run from inside `__toString` neither uses
  nor clears it.

## 5. Call sites

| file | site | before | now |
|---|---|---|---|
| `sink_hook.c` | `system` `exec` `shell_exec` `passthru` `popen` `unserialize` (arg 1) | string only | coerce once, then judge |
| `sink_hook.c` | `proc_open` string form | string only | coerce once (on 7.4 with `convert_to_string` semantics, which is what 7.4 does) |
| `sink_hook.c` | `proc_open` array form | not inspected | §3 |
| `sink_hook.c` | include/eval opcode handler | string only, no deref | §4 |
| `sink_hook.c` | `howdah_compile_string` (5.x/7.x) type test | | unchanged: the engine converted already |
| `file_hook.c` | `readfile` `file` `unlink` `rmdir` (arg 1) | string only | coerce once |
| `ssrf_hook.c` | `get_headers` `fsockopen` `pfsockopen` `stream_socket_client` `file_get_contents` (arg 1) | string only | coerce once |
| `ssrf_hook.c` | `fopen` path (arg 1) and mode (arg 2) | string only; a non-string mode read as "read" | coerce both |
| `ssrf_hook.c` | `file_put_contents` (1), `copy` (2), `move_uploaded_file` (2), `rename` (1 and 2) | string only | coerce once, argument 1 first |
| `legacy_hook.c` | `create_function` (args 1, 2) | string only | coerce once |
| `legacy_hook.c` | `mail` (args 4, 5) | string only | coerce 1–5 in order (headers left alone on 7.2–7.4, which reject a non-string non-array) |
| `legacy_hook.c` | XML document (arg 1 of the five XML entry points) | string only | coerce once, only after the flags say the call is dangerous |
| `legacy_hook.c` | `preg_replace` / `preg_filter` pattern (5.x) | string or array of strings | a scalar or object pattern is converted in place, as PHP 5 does |
| `phar_hook.c` | `Phar` / `PharData` constructors, `Phar::loadPhar` (arg 1) | string only | coerce once |
| `soap_hook.c` | `SoapServer::handle` (arg 1) | string only | coerce once (`NULL` still means "read the body") |

## 6. Not changed, and why

- **`assert`**: PHP evaluates only a real string as code; an object is a
  truth test. A non-string is not this sink.
- **Callback sinks** (`call_user_func`, `array_map`, …): a callback that is not
  a string is a closure or an array, never a function *name*.
- **curl** (`curl_init`, `curl_setopt`, `curl_setopt_array`; the `tls` sink's
  option id): the value is `mixed` and ext/curl converts it per option on a
  temporary, and inside an options array there is no callee-owned slot. A
  `Stringable` URL handed to curl is still not tracked. Stays a documented
  SSRF limit.
- **Non-string elements of a `preg_replace` pattern array** (5.x): PHP converts
  them inside its own copy.
- **`howdah.ini`, rule catalog, wasm, config editor**: nothing to change.

## 7. Residual gaps

1. `include $obj` where the file is served from a **warm opcache**, opcode
   mechanism: no compile happens, so the pending operand is not judged. Same
   shape as the existing `hook = "compile"` limit, but only for a non-string
   operand. `eval` is never cached and is always judged. Measured on 8.3 with
   opcache on: two includes of the same file through an object log one event,
   through a string two.
2. Array commands: elements past the 64th and bytes past 8192 are not seen
   (the command is then only allowable by a `prefix*` pattern, and the
   correlation rule does not see the tail).
3. `input_reaches_sink` on the array form does not see a request value passed
   as an ordinary argument (by design), nor a shell reached other than by a
   plain `-c` in `argv[1]` (`bash -lc`, `env sh -c`, `busybox sh -c`).
4. A call PHP goes on to reject for another reason (wrong argument count, a
   bad later argument) has had `__toString` called once where PHP alone would
   have called it zero times. The sink does not run either way.
5. curl and the 5.x pattern-array elements, as in §6.

## 8. Tests

- Core: `parse_argv`, `argv_command_line`, `argv_allowed`, `argv_shell_command`,
  `binary_hit_argv0`, and FFI tests for the argv sink id (policy, malformed
  packing, correlation, Layer 4).
- Lab: `lab/integration/sink_args.sh` (new). Every site in §5 in block mode
  with a `Stringable`; the array form against both allowlists and at its
  bounds; and a **parity** run: one script handing every sink its non-string
  shapes, run without the extension and with everything armed in detect on
  both include/eval mechanisms, outputs compared byte for byte (return values,
  PHP's warnings, and the `__toString` count after each sink).
  `input_sink_container.sh` gains the correlation cases.
