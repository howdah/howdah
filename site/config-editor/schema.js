// The config editor's schema table: every knob the page offers, with its
// type, default and the note shown next to it. The form, the TOML emitter
// (editor.js) and the reference text are all generated from this one table,
// so adding a config section is a table entry, not new UI code.
//
// Defaults here must equal the core's (test/schema.test.mjs checks them
// against the wasm validator and docs/config.md). Notes are taken from
// docs/config.md; nothing here may claim more than that file does.
//
// Exposed as window.HowdahConfigSchema and as CommonJS exports.
(function (root) {
  'use strict';

  var MODES = ['detect', 'block', 'off'];
  var MODE_OR_INHERIT = ['inherit', 'block', 'detect', 'off'];

  // php.ini directives. Read once per PHP process at startup; once
  // howdah.config names a readable file, that file's `mode` wins.
  // `suggested: true` marks a value that is a suggestion, not the extension's
  // registered default (both path directives default to empty).
  var INI = [
    { key: 'howdah.mode', type: 'enum', values: MODES, default: 'detect',
      note: 'block refuses offending requests, detect logs only, off disables everything. The shipped default is detect. Critical limits block even in detect. Once howdah.config names a readable file, the file’s mode is used and this value is ignored.' },
    { key: 'howdah.log', type: 'path', default: '/var/log/howdah/events.log', suggested: true,
      note: 'Where JSON event lines are written. The directory must exist and be writable by the PHP worker (a subdirectory of /var/log, not /var/log itself). It wins over [log] path in the TOML file. Empty, with no [log] table, means stderr, which php-fpm discards unless catch_workers_output = yes. Syslog and a per-event hook are set in a [log] table, which this page does not edit yet.' },
    { key: 'howdah.config', type: 'path', default: '/etc/howdah/howdah.toml', suggested: true,
      note: 'Path of the TOML file below. If the file is missing or cannot be read, Howdah uses howdah.mode and the built-in limits. If the file is present but malformed, Howdah falls back to its safe defaults (block mode, default limits) and keeps serving, and phpinfo still names the file: validate before deploying.' }
  ];

  var LIMITS = [
    { key: 'max_parts', group: 'multipart', type: 'int', min: 1, default: 2000,
      note: 'Parts in one multipart body. 2× stock PHP max_input_vars (1000); a memory-exhausting flood needs tens of thousands of parts.' },
    { key: 'max_files', group: 'multipart', type: 'int', min: 1, default: 200,
      note: 'File parts in one body. No legitimate form uploads hundreds of files at once.' },
    { key: 'max_part_headers', group: 'multipart', type: 'int', min: 1, default: 16,
      note: 'Header lines in any one part. Browsers send 1–3; best-effort lower bound (only Content-Disposition reaches the callback).' },
    { key: 'max_part_header_bytes', group: 'multipart', type: 'int', min: 1, default: 8192,
      note: 'Bytes (name + value) of any one part header; 8 KiB tolerates long UTF-8 filenames. Best-effort lower bound.' },
    { key: 'max_field_name_bytes', group: 'multipart', type: 'int', min: 1, default: 1024,
      note: 'Bytes of a form-field name. Field names are identifiers or array keys; 1 KiB is very generous.' },
    { key: 'max_filename_bytes', group: 'multipart', type: 'int', min: 1, default: 512,
      note: 'Bytes of an uploaded filename. Filesystems cap names near 255 bytes; 512 allows percent-encoded forms.' },
    { key: 'max_parse_memory_bytes', group: 'multipart', type: 'int', min: 1, default: 268435456,
      note: 'Total body bytes Howdah will process for one request (256 MiB). Keep it above your PHP post_max_size.' },
    { key: 'max_input_vars', group: 'input', type: 'int', min: 1, default: 2000,
      note: 'GET + POST + cookie variables in one request. 2× stock PHP max_input_vars: a real 1500-field form passes; a variable flood is dropped and logged.' },
    { key: 'max_input_nesting_depth', group: 'input', type: 'int', min: 1, default: 64,
      note: 'Array nesting of one name (a[b][c] = 2). Real forms nest a handful of levels.' },
    { key: 'max_input_key_bytes', group: 'input', type: 'int', min: 1, default: 1024,
      note: 'Bytes of any single variable name or array key. Standard severity: logs in detect, blocks in block.' },
    { key: 'max_request_headers', group: 'headers', type: 'int', min: 1, default: 200,
      note: 'Request headers in one request. Browsers send 10–30 and proxies add a few. Counting needs $_SERVER to be read (auto_globals_jit).' },
    { key: 'max_request_header_bytes', group: 'headers', type: 'int', min: 1, default: 16384,
      note: 'Bytes (name + value) of any one request header; 16 KiB tolerates large cookies and auth tokens.' },
    { key: 'max_nesting_levels', group: 'input', type: 'int', min: 1, default: 10000,
      note: 'Summed array-nesting levels across all variable/field/file names in one request (gap C). File names are weighted (PHP builds several metadata arrays per file). Bounds total array-building cost, which a flood of nested names drives up regardless of any one depth.' },
    { key: 'memory_ceiling_bytes', group: 'input', type: 'int', min: 0, default: 0,
      note: 'Override (bytes) for the parse-memory estimate ceiling (§4.5). 0 = automatic: the request’s live memory_limit / 4, or a fixed fallback when memory_limit = -1. Set a byte value to pin the ceiling.' }
  ];

  // Which layer each rule name belongs to (grouping in the [rules] section).
  var RULE_LAYER = {
    max_parts: 'multipart', max_files: 'multipart', max_part_headers: 'multipart',
    max_part_header_bytes: 'multipart', max_field_name_len: 'multipart', max_filename_len: 'multipart',
    parse_memory_budget: 'multipart', malformed_multipart: 'multipart', upload_progress_abuse: 'multipart',
    self_test: 'multipart',
    max_input_vars: 'input', max_input_nesting_depth: 'input', max_input_key_bytes: 'input',
    max_request_headers: 'headers', max_request_header_bytes: 'headers',
    // §4.1-4.5 request limits (Layer 1): gap A reuses max_part_headers above;
    // gap B is a body (multipart) rule, gap C and the §4.5 estimate are input.
    post_too_large: 'multipart', nesting_budget: 'input', parse_memory_estimate: 'input',
    sql_injection: 'inspect', path_traversal: 'inspect', command_injection: 'inspect', cgi_arg_injection: 'inspect',
    command_exec: 'sinks', include: 'sinks', eval: 'sinks', unserialize: 'sinks',
    phar: 'sinks', ssrf: 'sinks',
    // T4 include/open wrapper-scheme firewall (governed by [sinks.include]
    // wrapper/poison, not by a per-rule [rules] mode).
    include_wrapper: 'sinks', file_open: 'sinks',
    upload_exec: 'behavior', unexpected_binary: 'behavior', unexpected_egress: 'behavior', php_write: 'behavior',
    // T5 file guards (governed by [behavior] delete_guard / secret_read / upload_write).
    file_delete: 'behavior', secret_read: 'behavior',
    // Governed by [behavior] risky_env.
    risky_env: 'behavior',
    // 1.5 legacy-era sinks: modes come from [sinks.<sink>] mode, as for the others.
    mail_injection: 'sinks', preg_eval: 'sinks', create_function: 'sinks', assert_string: 'sinks',
    dangerous_callback: 'sinks', xxe: 'sinks', tls_verify: 'sinks',
    // The out-of-memory backstop's rules (Layer 1): grouped under "Other", and
    // marked noop below — they are governed by the top-level oom_exit key, not
    // by a per-rule [rules] mode.
    out_of_memory: 'other', startup_fatal: 'other',
    // The §4.7 recycle facet's rule (Layer 1): governed by recycle_on_fatal.
    fatal_recycle: 'other',
    // The 1.10 lifecycle guards (Layer 1): governed by the top-level keys of the
    // same names.
    nested_request: 'other', aborted_include: 'other',
    // The body gate's rule (Layer 1): governed by [body_gate] mode.
    multipart_not_allowed: 'multipart',
    // 1.7.1: fastcgi_smuggle is a real [rules] key (Layer 1); the others are
    // governed by their own knobs ([sinks.*] / [inspect]) and are no-ops here.
    fastcgi_smuggle: 'multipart',
    tls_scheme_case: 'sinks', soap_request: 'sinks', phar_signature: 'sinks',
    mysql_escape: 'sinks',
    status_injection: 'inspect',
    // 1.10: governed by [inspect] encoding, log only.
    input_encoding: 'inspect',
    // Input-to-sink correlation: governed by [sinks.input_correlation] mode.
    input_reaches_sink: 'sinks',
    // SQL injection at the final query: governed by [sinks.sql_query] mode.
    sql_injection_at_query: 'sinks'
  };

  // Rules shown in the [rules] section for completeness but not controllable
  // there: a top-level key turns each of them on and off.
  var TOP_KEY_RULES = { out_of_memory: 1, startup_fatal: 1, fatal_recycle: 1, nested_request: 1, aborted_include: 1 };
  var OOM_NOOP_NOTE = 'Accepted by the core but has no effect here: the out-of-memory backstop is turned on and off by the top-level oom_exit key, not by a per-rule mode.';

  var RULE_NOTES = {
    critical: 'Critical: blocks even when the global mode is detect. Set to off to disable it entirely.',
    standard: 'Standard: logs in detect, blocks only in block mode.'
  };
  // The core accepts every rule name under [rules], but the extension reads
  // Layer 2 overrides only from [inspect.rule_modes] and sink modes only from
  // [sinks.<sink>] mode; a [rules] entry for those names has no effect.
  var RECYCLE_NOOP_NOTE = 'Accepted by the core but has no effect here: the recycle-after-fatal facet is turned on and off by the top-level recycle_on_fatal key, not by a per-rule mode.';
  function guardNoopNote(key) {
    return 'Accepted by the core but has no effect here: this guard is turned on and off by the top-level ' + key + ' key, not by a per-rule mode.';
  }
  var CGI_ARG_NOOP_NOTE = 'Accepted by the core but has no effect: the extension does not read [rules] for this name. Set [inspect] cgi_arg (block by default, detect to log only, off to disable) instead.';
  var ENCODING_NOOP_NOTE = 'Accepted by the core but has no effect: the extension does not read [rules] for this name. The check only logs; [inspect] encoding (detect or off) turns it on and off.';
  var RISKY_ENV_NOOP_NOTE = 'Accepted by the core but has no effect: the extension does not read [rules] for this name. Set [behavior] risky_env (detect by default, block or off) instead.';
  var NOOP_NOTE = 'Accepted by the core but has no effect: the extension does not read [rules] for this name. Use the Layer 2 per-class override ([inspect.rule_modes]), the sink’s own mode ([sinks.<sink>] mode), or the Layer 4 [behavior] mode instead.';

  // Catalog rules the core rejects under [rules]: the body gate is set with
  // [body_gate] mode.
  var NOT_UNDER_RULES = { multipart_not_allowed: 1 };

  // The [rules] keys are built from the core's catalog at runtime so the form
  // can never offer a rule the core rejects, or miss one it accepts.
  function rulesKeys(catalog) {
    return (catalog || []).filter(function (r) { return !NOT_UNDER_RULES[r.name]; }).map(function (r) {
      var layer = RULE_LAYER[r.name] || 'other';
      var topKey = !!TOP_KEY_RULES[r.name];
      var noop = layer === 'inspect' || layer === 'sinks' || layer === 'behavior' || topKey;
      return {
        // fastcgi_smuggle ships as an explicit [rules] default of detect (the core
        // fills it in), so the editor's default is detect, not inherit.
        key: r.name, type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: r.name === 'fastcgi_smuggle' ? 'detect' : 'inherit',
        severity: r.severity, layer: layer, noop: noop,
        note: r.name === 'fatal_recycle' ? RECYCLE_NOOP_NOTE : r.name === 'nested_request' || r.name === 'aborted_include' ? guardNoopNote(r.name) : topKey ? OOM_NOOP_NOTE : (r.name === 'cgi_arg_injection' ? CGI_ARG_NOOP_NOTE : r.name === 'input_encoding' ? ENCODING_NOOP_NOTE : r.name === 'risky_env' ? RISKY_ENV_NOOP_NOTE : (noop ? NOOP_NOTE : (RULE_NOTES[r.severity] || '')))
      };
    });
  }

  var BODY_GATE = [
    { key: 'mode', type: 'enum', values: ['off', 'observe', 'block'], default: 'off',
      note: 'Which request paths may send a multipart body (multipart/form-data: uploads, and any form that JavaScript sends as FormData). PHP parses such a body before your application can check a login. off (default) changes nothing. observe refuses nothing and logs a "proposed: " line for each new path that sent one and was answered with a status below 400. block refuses a multipart body on every path that is not listed, with a 403, before PHP parses it. Its own mode: a global detect does not weaken block; a global off turns the gate off. Run observe first. It cannot propose every path: none with unusual characters, over 255 bytes or answered with an error. Compare with the access log before block. Needs Howdah 1.10 or later; older versions reject the file.' },
    { key: 'multipart_paths', type: 'list', default: [],
      note: 'Paths that may send multipart bodies, one per line, as the client asks for them (no query string). A listed path accepts multipart from anyone, before the application checks a login; an empty list under block refuses all multipart. Case and a trailing slash count. * matches within one segment, also a script name such as admin.php, and ** matches across segments, so prefer literal paths. A path with %, a backslash, #, // or a . or .. segment is always refused under block and cannot be listed. Needs Howdah 1.10 or later; older versions reject the file.' }
  ];

  var INSPECT = [
    { key: 'enabled', type: 'bool', default: true, note: 'Master on/off for Layer 2 (input inspection).' },
    { key: 'mode', type: 'enum', values: MODES, default: 'detect',
      note: 'Independent of the global mode: a global block does not arm Layer 2. detect logs only (the default). block refuses the request before the script runs (see Enforcement timing in the configuration docs).' },
    { key: 'sqli', type: 'bool', default: true, note: 'Look for SQL-injection shapes.' },
    { key: 'traversal', type: 'bool', default: true, note: 'Look for path-traversal shapes.' },
    { key: 'cmdi', type: 'bool', default: true, note: 'Look for command-injection shapes.' },
    { key: 'json', type: 'bool', default: true, note: 'Also scan the string values of JSON request bodies (read as JSON by Content-Type, or when the body starts with { or [). The scan is most of what a JSON body costs (about 20 microseconds per KB); JSON carries more free text than forms, so expect more log lines. false leaves JSON bodies to the input-to-sink correlation alone.' },
    { key: 'status_injection', type: 'enum', values: MODES, default: 'detect',
      note: 'FPM status-page HTML injection (CVE-2026-129292). Logs a request whose authenticated user, HTTP method or script path carries HTML/URL-metacharacters that php-fpm would write into its status scoreboard. Detect by default. Detect-only in effect: php-fpm writes the scoreboard before any extension runs, so block refuses the request but cannot un-plant the entry. The matched value is not logged.' },
    { key: 'encoding', type: 'enum', values: ['detect', 'off'], default: 'detect',
      note: 'Log a GET or POST value, or the request path, that is not valid text in the site’s charset or that holds a NUL byte (input_encoding). It only logs: nothing is refused or repaired, and there is no block. At most one line per request; the value is never logged. If a site in ISO-8859-1 or Windows-1252 gets a line for every accented word, correct PHP’s default_charset or set charset below. off disables it. Needs Howdah 1.10 or later; older versions reject the file.' },
    { key: 'charset', type: 'enum', values: ['auto', 'utf-8', 'gb18030', 'gbk', 'single-byte'], default: 'auto',
      note: 'The charset that encoding checks against. auto (default) follows PHP’s default_charset. single-byte is for a site in ISO-8859-1, Windows-1252 or the like: only NUL bytes are reported. Needs Howdah 1.10 or later; older versions reject the file.' },
    { key: 'cgi_arg', type: 'enum', values: MODES, default: 'block',
      note: 'php-cgi argument injection (CVE-2012-1823, CVE-2024-4577): a query string with no literal = that parses as php-cgi options, such as ?-d+allow_url_include%3d1+-d+auto_prepend_file%3dphp://input or the soft-hyphen form ?%ADd+... Unlike the three classes above this one is enforced by default: block refuses the request before the script runs, whatever the global mode and inspect.mode. detect logs only; off disables it. The query string is never logged.' },
    { key: 'limits.max_value_bytes', type: 'int', min: 1, default: 16384, note: 'Scan at most this many bytes of one value.' },
    { key: 'limits.max_total_bytes', type: 'int', min: 1, default: 2097152, note: 'Per-request aggregate scan budget; values past it are not scanned.' },
    { key: 'limits.max_values', type: 'int', min: 1, default: 2000, note: 'Per-request value count budget; values past it are not scanned.' },
    { key: 'rule_modes.sql_injection', type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: 'inherit', note: 'Per-class override of inspect.mode.' },
    { key: 'rule_modes.path_traversal', type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: 'inherit', note: 'Per-class override of inspect.mode.' },
    { key: 'rule_modes.command_injection', type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: 'inherit', note: 'Per-class override of inspect.mode.' }
  ];

  var SINKS = [
    { key: 'enabled', type: 'bool', default: true, note: 'Master on/off for Layer 3 (sink hardening).' },
    { key: 'mode', type: 'enum', values: MODES, default: 'detect',
      note: 'Independent of the global mode: a global block does not arm any sink. detect logs only (the default). Set a sink’s allowlist before arming block.' },
    { key: 'observe', type: 'bool', default: false,
      note: 'Observe and propose: the path from detect to block. While on, the log-first sinks (command_exec, the include allowlist, eval, unserialize, phar, ssrf, the legacy sinks, input_reaches_sink, sql_injection_at_query) never block, and each line is a "proposed: " log line naming the allow entry that would cover the call (the program a command starts with, the include directory, the class names, the host; never an argument or a file name) or the script-scoped exception. Every Layer 3 line also gains the executing script. The guards that block by default (xxe, soap, the include/open firewall, phar.signature, scheme_case) keep blocking; a sink that is off stays off. A phase, not a permanent setting: turn it off before arming. Proposals are evidence of what ran, not recommendations: review each one. Off by default.' },
    { key: 'hook', type: 'enum', values: ['auto', 'opcode', 'compile'], default: 'auto',
      note: 'How include/require/eval are guarded on PHP 7.0+. auto (default): compile when the include firewall (on by default) and/or eval need the hook, so a default install keeps OPcache JIT on; opcode only when include has allow_paths or [behavior] deny_exec_dirs is set (where a warm-opcache include matters). opcode: a user opcode handler, full coverage (warm-opcache includes too) but PHP turns the JIT off while it is installed. compile: the compile-pointer swap PHP 5.x uses; JIT stays on, eval is fully covered, an include served from a warm opcache is not re-inspected (attack includes of a wrapper/poison target are dynamic cache-misses, so compile still sees them). Nothing is installed only when the include firewall, eval and include allow_paths are all off and deny_exec_dirs is unset.' },
    { key: 'command_exec.mode', type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: 'inherit',
      note: 'system, exec, shell_exec, passthru, popen, proc_open. Unset inherits sinks.mode. Only a string first argument is inspected (proc_open with an array command is not).' },
    { key: 'command_exec.allow', type: 'list', default: [],
      note: 'Commands that are fine, one per line. Anchored literal strings with an optional single trailing *. "/usr/bin/convert *" also allows anything appended after the space, so prefer exact commands. A bare * allows everything.' },
    { key: 'unserialize.mode', type: 'enum', values: MODES, default: 'off',
      note: 'Off by default (object unserialize is high-volume). detect logs classes not in allow_classes; block refuses them. Fill allow_classes from the detect log first.' },
    { key: 'unserialize.allow_classes', type: 'list', default: [], note: 'Class names that may be unserialized, one per line.' },
    { key: 'include.mode', type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: 'inherit',
      note: 'The include/require ALLOWLIST check. Active on PHP 5.x and 7.0+; on 5.x an include served from a warm opcache is not re-inspected. Inert until allow_paths is set. The wrapper/poison firewall below is separate and on by default.' },
    { key: 'include.allow_paths', type: 'list', default: [],
      note: 'Directories include/require may load from, one per line. Lexical prefixes: a symlink under an allowed directory is not resolved.' },
    { key: 'include.wrapper', type: 'enum', values: MODES, default: 'block',
      note: 'The include/open wrapper-scheme firewall (T4): refuses a non-file stream wrapper. For include/require every non-file, non-phar wrapper (php://filter chains, php://input, data:, expect://, remote http(s)/ftp(s), zip://…); for fopen/file_get_contents/readfile only the near-zero-benign-use wrappers (php://filter, data:, expect://) — php://input/temp/memory and remote fetches stay allowed (SSRF guards remote). ENFORCED by default (block), independent of the global mode and sinks.mode, like xxe. detect logs; off disables. Only a scheme label is logged, never the target.' },
    { key: 'include.poison', type: 'enum', values: MODES, default: 'block',
      note: 'The poisonable-local-target firewall (T4): refuses include/open of /proc/self/environ and other /proc/*, a file under the runtime session.save_path, or PHP’s configured error_log — the classic LFI->RCE log/session/proc poisoning sinks. ENFORCED by default (block), independent of the global mode and sinks.mode. detect logs; off disables. Only a category label is logged, never the target.' },
    { key: 'eval.mode', type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: 'inherit',
      note: 'eval. Active on PHP 5.x and 7.0+ (fully covered on both). There is no allowlist: in detect every eval() logs; in block every eval() is skipped.' },
    // Input-to-sink correlation (input_reaches_sink): its own mode, outside sinks.mode.
    { key: 'input_correlation.mode', type: 'enum', values: MODES, default: 'detect',
      note: 'Input-to-sink correlation (input_reaches_sink): a GET/POST/cookie value that reaches system/exec/shell_exec/passthru/popen/proc_open, eval (and string assert / create_function before PHP 8) or include verbatim, where it acts as command or code. detect (default) logs; block refuses the call; off disables. Its own mode: not inherited from sinks.mode. Values passed through escapeshellarg or var_export, plain words and template names in include paths are not events. Values come from GET, POST, cookies, JSON body strings, the raw body and request headers; transformed input is not seen. The value is never logged.' },
    { key: 'input_correlation.min_value_bytes', type: 'int', min: 4, max: 128, default: 8,
      note: 'Request values shorter than this are not remembered for input_reaches_sink. 8 by default: shorter values coincide with fixed commands and code. Lower it (to 6, say) to also see one-word commands such as whoami.' },
    { key: 'input_correlation.headers', type: 'bool', default: true,
      note: 'Remember request header values (HTTP_* in $_SERVER) for input_reaches_sink. Correlation only: Layer 2 never scans headers. Headers a script reads without $_SERVER (getallheaders) are not seen.' },
    { key: 'input_correlation.body', type: 'bool', default: true,
      note: 'Remember the raw request body as one value, and each string value of a JSON body, for input_reaches_sink. A POST body is known before the script runs; a PUT or PATCH body once the script reads php://input. Does not affect the Layer 2 scan of JSON values, which follows [inspect].' },
    { key: 'input_correlation.unserialize', type: 'bool', default: true,
      note: 'Also write input_reaches_sink when a request value that holds a serialized object is the whole argument of unserialize(). Scalars and arrays are not events. Works with the unserialize sink off; block makes the call return false.' },
    { key: 'input_correlation.outbound_url', type: 'bool', default: false,
      note: 'Also write input_reaches_sink when a request value is the whole URL, or exactly the host, of an outbound call (file_get_contents, fopen, get_headers, fsockopen, pfsockopen, stream_socket_client, curl_exec). Log only, even with mode = block. An application that fetches URLs it is given will log on every use: except that script or turn this off.' },
    // SQL injection at the final query (sql_injection_at_query): its own mode, outside sinks.mode.
    { key: 'sql_query.mode', type: 'enum', values: MODES, default: 'detect',
      note: 'SQL injection judged at the final query (sql_injection_at_query): a request value that is in the text of a mysqli, PDO, mysql, SQLite3 or pgsql query byte for byte and changes its structure (ends its string literal, or adds tokens where one value was meant). Bound parameters, escaped values, numbers, single words and plain lists are never events. Its own mode: [sinks] mode and a global block do not arm it. block refuses the call (false, or a PDOException under ERRMODE_EXCEPTION). The event never carries the query or the value. Shares the request-value table of input_correlation (min_value_bytes, headers, body).' },
    // 1.3: both opt-in (off); only an explicit mode here arms them.
    { key: 'phar.mode', type: 'enum', values: MODES, default: 'off',
      note: 'phar:// stream access (1.3). Off by default; a global or [sinks] block does not arm it. detect logs phar access outside allow_paths; block refuses it.' },
    { key: 'phar.allow_paths', type: 'list', default: [],
      note: 'Realpath prefixes under which .phar archives may be opened, one per line; matched component-wise up to and including the .phar segment. Empty means every phar access is a hit in detect.' },
    // 1.7.1: three independent knobs, each outside sinks.mode (a global off still silences them).
    { key: 'scheme_case.mode', type: 'enum', values: ['fix', 'detect', 'off'], default: 'fix',
      note: 'Mixed-case HTTPS/FTPS URL schemes (CVE-2026-128064: PHP treated a mixed-case scheme as plaintext). fix (default) normalizes the scheme so PHP uses TLS; detect only reports; off disables. Redirect hops are not re-checked; PHP 8.6 is already fixed upstream.' },
    { key: 'mysql_escape.mode', type: 'enum', values: ['fix', 'detect', 'off'], default: 'fix',
      note: 'gb18030 escaping on unpatched PHP (CVE-2026-151070: mysqlnd leaves a broken multibyte character unescaped, so a value can end its SQL string). fix (default) escapes it the way patched PHP does; detect only logs and does not protect; off disables. Only gb18030 MySQL connections are affected; patched PHP is left alone.' },
    { key: 'soap.mode', type: 'enum', values: MODES, default: 'block',
      note: 'SOAP server requests (CVE-2026-129506 DTD use-after-free, CVE-2026-15353 malformed arraySize). block (default) refuses a SOAP request carrying a DTD or a malformed arraySize before the parser sees it; detect logs only. UTF-16 bodies are not scanned.' },
    { key: 'phar.signature', type: 'enum', values: MODES, default: 'block',
      note: 'Phar signature downgrade (CVE-2026-128090). block (default) requires an OpenSSL signature when a sibling .pubkey is pinned; detect logs only. Independent of phar.mode. A plain include of a .phar is not hooked; a whole-archive-compressed phar is log-only; PHP 8.6 is already fixed upstream.' },
    { key: 'ssrf.mode', type: 'enum', values: MODES, default: 'off',
      note: 'Outbound requests to internal addresses that are not in allow_hosts (1.3). Turning it on adds a DNS lookup per outside host with no timeout, so a DNS server that hangs holds up the page. Off by default; a global or [sinks] block does not arm it.' },
    { key: 'ssrf.allow_hosts', type: 'list', default: [],
      note: 'One per line: a hostname (exact, case-insensitive; no wildcards), a literal IP, or a CIDR such as 10.0.0.0/8 or fd00::/8 (full address required, so 10/8 is rejected). The core rejects wildcards and out-of-range prefixes.' },
    // T6 SSRF hardening: three independent opt-in knobs beside the range guard
    // (default off, like the facet). Each is off|detect|block, independent of
    // ssrf.mode, [sinks] mode and the global mode (a global off still silences them).
    { key: 'ssrf.rebind', type: 'enum', values: MODES, default: 'off',
      note: 'Resolve-at-connect (anti-DNS-rebinding). The range check resolves the host when the call is made and PHP/libcurl resolve it again at connect, so a name can pass as public and connect as internal. block pins the validated IPv4 address into curl with CURLOPT_RESOLVE (PHP 5.5+, libcurl 7.21.3+), then judges the address curl really connected to (CURLINFO_PRIMARY_IP) and the connected peer of fsockopen / pfsockopen / stream_socket_client / fopen(url), discarding the response / closing the stream if it is internal. detect only logs. PHP 5.4 has no CURLOPT_RESOLVE: curl is verified after the fact only. file_get_contents and get_headers have no peer to inspect. A proxy disables it. Off by default; independent of ssrf.mode.' },
    { key: 'ssrf.scheme', type: 'enum', values: MODES, default: 'off',
      note: 'Egress-scheme denial. curl may speak only http and https: gopher://, dict://, file://, ldap://, tftp://, ftp:// and the rest are refused (also libcurl’s ftp./dict./ldap. host-prefix protocol guess), and in block curl gets CURLOPT_PROTOCOLS=HTTP|HTTPS so libcurl itself refuses what a URL-parsing difference lets through, redirect hops included. The stream functions (file_get_contents, fopen, get_headers) refuse the remote wrappers (ftp, ftps, ssh2.*, ...); local wrappers (file, php, data, glob, zip) and phar are left alone. Only the scheme category is logged. Off by default; independent of ssrf.mode.' },
    { key: 'ssrf.redirect', type: 'enum', values: MODES, default: 'off',
      note: 'curl internal-redirect guard. When CURLOPT_FOLLOWLOCATION is on, a 3xx whose Location is an internal target (metadata 169.254.169.254, loopback, RFC1918, ...) or a non-http(s) scheme is not followed: the transfer aborts before libcurl acts on the header. Skipped when the script set its own CURLOPT_HEADERFUNCTION, and curl_multi_* is not covered. Stream-wrapper (file_get_contents / fopen) redirects are not re-checked. Off by default; independent of ssrf.mode.' },
    // 1.5 legacy-era sinks. Each mode inherits sinks.mode (detect = log only).
    { key: 'mail.mode', type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: 'inherit',
      note: 'mail(): a 5th argument carrying any sendmail option other than -f<address> / -r<address> (so -oi, -t and -O… are expected detect noise), or a 4th-argument header string with a line break not followed by a header (body injection). block refuses the call (returns false). Rule name: mail_injection. All PHP versions.' },
    { key: 'preg_eval.mode', type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: 'inherit',
      note: 'preg_replace / preg_filter with the /e modifier (the replacement is evaluated as code). PHP 5.x only; 7.0 removed the modifier, so nothing is installed on 7.0+. block returns null.' },
    { key: 'create_function.mode', type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: 'inherit',
      note: 'create_function() (PHP 5.x and 7.x; removed in 8.0, where nothing is installed). Every call is a hit, like eval. block returns false.' },
    { key: 'assert.mode', type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: 'inherit',
      note: 'assert() with a string argument, which PHP 5.x/7.x evaluate as code (needs assert.active / zend.assertions on). 8.0 stopped evaluating strings, so nothing is installed there. Rule name: assert_string. block returns false.' },
    { key: 'callback.mode', type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: 'inherit',
      note: 'A string callback naming system, exec, passthru, shell_exec, popen, proc_open, pcntl_exec, assert or create_function, passed to call_user_func(_array), array_map, array_filter, array_walk, usort/uasort/uksort, preg_replace_callback, register_shutdown_function or ob_start. Only the callback name is logged. Rule name: dangerous_callback. block returns false. Honest gap: on PHP 7.0+ a literal call_user_func(...) in the global namespace is compiled to its own opcode and is not seen (namespaced or dynamic calls are); PHP 5.x sees every form.' },
    { key: 'xml.mode', type: 'enum', values: MODES, default: 'block',
      note: 'XXE (rule name xxe). Unlike the sinks above this one is ENFORCED by default, whatever the global mode and sinks.mode (only its own mode, sinks.enabled and a global off change that). It acts only when a dangerous libxml flag (LIBXML_NOENT, DTDLOAD, DTDATTR or DTDVALID) is passed together with an XML string that declares an external entity (an ENTITY with SYSTEM or PUBLIC) or a nested-entity expansion bomb, to simplexml_load_string, new SimpleXMLElement, DOMDocument::loadXML, XMLReader::XML or, on PHP 8.4+, Dom\\XMLDocument::createFromString. block removes the dangerous flags and lets the parse continue (logged as block); it refuses the call only on libxml before 2.9, which ignores the flags. A bare DOCTYPE or an external DTD reference (SAML, SVG, XHTML, Office XML) is never blocked; with DTDLOAD or DTDATTR a bare external DTD is logged. detect logs only; off disables it. Not simplexml_load_file, DOMDocument::load, XMLReader::open or ext/xml; xml.external_entities covers loading by path. The document is never logged.' },
    { key: 'xml.external_entities', type: 'enum', values: ['allow', 'deny'], default: 'allow',
      note: 'deny turns libxml’s external entity loader off for every request (ext/libxml’s php_libxml_disable_entity_loader, resolved at run time). Side effect on every PHP version: loading a document BY PATH through libxml (DOMDocument::load, simplexml_load_file, XMLReader::open) also fails; load the file yourself and parse the string. PHP 8 already needs LIBXML_NOENT to substitute external entities. No event is written for this toggle.' },
    { key: 'tls.mode', type: 'mode-or-inherit', values: MODE_OR_INHERIT, default: 'inherit',
      note: 'curl_setopt / curl_setopt_array turning CURLOPT_SSL_VERIFYPEER off or setting CURLOPT_SSL_VERIFYHOST to 0. Detect-only: block is logged as log and the call always proceeds. Only the option name is logged, never the URL. Rule name: tls_verify.' }
  ];

  // Layer 4: only the guard that needs no list or review of your site. The other
  // [behavior] keys are written by hand; editor.js refuses a file that sets them.
  var BEHAVIOR = [
    { key: 'risky_env', type: 'enum', values: MODES, default: 'detect',
      note: 'Log PHP code that sets an environment variable that changes how other programs load code or text: LD_PRELOAD, LD_AUDIT, GCONV_PATH, OUTPUT_CHARSET, GLIBC_TUNABLES, LOCPATH or BASH_ENV, with putenv(), the env argument of proc_open(), or NAME= in a command. detect (default) only logs. block makes putenv() return false and refuses the command, but it can be bypassed. off disables it. The value is never logged. LD_LIBRARY_PATH is not reported. Needs Howdah 1.11 or later; older versions reject the file.' }
  ];

  // Top-level keys of the TOML file (before any [table]), besides `mode`.
  var TOP = [
    { key: 'on_invalid_config', type: 'enum', values: ['block', 'off'], default: 'block',
      note: 'Mode used if this file fails to parse. Scanned from the raw file, so it must stay on a top-level line.' },
    { key: 'exceptions_log', type: 'bool', default: false,
      note: 'Write every matched [[exceptions]] entry to the event log as action "excepted" (Layers 3 and 4: one line per excepted call; Layers 1 and 2: at most one per request). Off by default so adding an exception never adds log volume by itself; turn it on while tuning or when an auditor wants to see exceptions in use.' },
    { key: 'oom_exit', type: 'bool', default: true,
      note: 'End the PHP worker if it runs out of memory (or hits a fatal during request startup) before any code runs on the half-built request state — the PHP2Shell backstop (CVE-2026-109618/109619). On by default. Web SAPIs only (php-fpm, Apache mod_php, cgi-fcgi, LiteSpeed), never the command line, and automatically off on PHP versions that carry upstream’s fix (detected at runtime). The dropped request becomes a 502 and the worker is replaced; the event is logged with rule out_of_memory or startup_fatal. Set to false to keep PHP’s default behaviour, which on an unpatched engine reopens the PHP2Shell window.' },
    { key: 'nested_request', type: 'bool', default: true,
      note: 'Apache mod_php only. End the worker when a PHP request starts inside another one, before the second one runs (CVE-2026-151113). On by default. The client’s connection closes without a response, one event is logged and Apache starts a new worker. One setup needs false: with php_flag xbithack on, an executable .html page that calls virtual() on a PHP file starts such a request. Needs Howdah 1.10 or later; older versions reject the file.' },
    { key: 'aborted_include', type: 'bool', default: true,
      note: 'Apache mod_php with PHP 8.0 or later only. End the worker when a script included with virtual() was aborted (an unhandled E_USER_ERROR, out of memory, a timeout, the client went away), instead of going back to the outer script (CVE-2026-150630). On by default. The client’s connection closes without a complete response, and one event is logged. PHP that an SSI filter includes is not covered. Needs Howdah 1.10 or later; older versions reject the file.' },
    { key: 'no_new_privs', type: 'bool', default: false,
      note: 'Programs that PHP starts can no longer gain rights through a setuid or setgid bit. Off by default. Once it is on, sudo and su stop working, and so do most local mail programs, so switch mail to SMTP first. Web SAPIs only, not the command line. On Apache mod_php it covers the whole server, and turning it off takes a full stop and start. Needs Howdah 1.11 or later; older versions reject the file.' },
    { key: 'drain_unread_body', type: 'bool', default: true,
      note: 'Drain the unread request body at teardown, removing the leftover-body desync precondition behind CVE-2026-129289 (FPM request smuggling). On by default. A no-op on PHP 5.4 (no SG(post_read)). The fastcgi_smuggle signature (a [rules] entry, detect by default) is separate.' },
    { key: 'recycle_on_fatal', type: 'bool', default: false,
      note: 'Recycle the PHP worker AFTER a poisoning-class bailout fatal during the script — an uncaught Error, a parse/compile error, a failed require, or max_execution_time — so a worker never serves a second request on the corrupt state CVE-2026-109619 leaves behind (§4.7). The companion to oom_exit: that backstop covers out-of-memory and request-startup fatals, this covers the script-phase fatals it does not. Off by default — an operator opt-in for unpatched, long-lived-worker deployments. Web SAPIs only, on patched engines too. The cost: the visitor whose request hit the fatal gets a dropped connection (502 behind nginx) instead of PHP’s error page, and PHP’s error log gets no message for that error; Howdah’s line has only the file and line. Set recycle_observe first to see how often that would happen: it keeps PHP’s page and message. The event is logged with rule fatal_recycle.' },
    { key: 'recycle_observe', type: 'bool', default: false,
      note: 'Observe only: when recycle_on_fatal is on, log a would-recycle event instead of ending the worker, so you can size your uncaught-fatal rate before enforcing. Off by default (enforce). No effect unless recycle_on_fatal is set.' }
  ];

  // [[exceptions]]: the keys of one entry, in the order the emitter writes
  // them. `rule` and `reason` are required and at least one facet must be set;
  // the core enforces that (and which facets a layer accepts), this table only
  // names the columns.
  var EXCEPTION_FIELDS = [
    { key: 'rule', required: true, placeholder: 'sinks.command_exec',
      note: 'A rule id as spelled in the log (sql_injection, command_exec, php_write), a layer (limits, inspect, sinks, behavior) or layer.rule. Critical Layer 1 rules are refused.' },
    { key: 'script', placeholder: '/var/www/html/cron.php',
      note: 'The executing file as PHP reports it (__FILE__; symlinks resolved): absolute path or glob (* within a segment, ** across). Layers 3 and 4 only.' },
    { key: 'script_sha256', placeholder: '64 hex characters',
      note: 'SHA-256 of the executing file (sha256sum), files up to 4 MiB. Layers 3 and 4 only.' },
    { key: 'param', placeholder: 'content',
      note: 'Request variable name, exact, as submitted (jform[articletext]). Layer 2 only.' },
    { key: 'param_prefix', placeholder: 'jform[',
      note: 'Request variable name prefix. Layer 2 only; not together with param.' },
    { key: 'uri_prefix', placeholder: '/wp-admin/',
      note: 'Request path prefix (query string removed), raw bytes, must start with / and be more than "/". A request path with a . or .. segment, //, \\ or % never matches.' },
    { key: 'client_cidr', placeholder: '10.0.0.0/8',
      note: 'REMOTE_ADDR as the SAPI reports it: an IPv4/IPv6 CIDR or a bare address.' },
    { key: 'reason', required: true, placeholder: 'DECISION 2026-10-24 owner: why this is legitimate',
      note: 'Required. The audit record: date, owner, why.' }
  ];

  // Shipped application profiles (profiles/*.toml in the repository, served
  // at /profiles/<id>.toml). Starting points, loaded through the same path as
  // "Load existing", never applied on their own.
  var PROFILES = [
    { id: 'wordpress', title: 'WordPress' },
    { id: 'drupal7', title: 'Drupal 7' },
    { id: 'magento1', title: 'Magento 1 / OpenMage' },
    { id: 'magento2', title: 'Magento 2' },
    { id: 'joomla', title: 'Joomla 3 / 4' },
    { id: 'prestashop16', title: 'PrestaShop 1.6' }
  ];

  var SCHEMA = {
    ini: INI,
    top: TOP,
    exceptionFields: EXCEPTION_FIELDS,
    profiles: PROFILES,
    sections: [
      { id: 'limits', title: 'Limits', keys: LIMITS,
        groups: { multipart: 'Multipart body', input: 'Input shape', headers: 'Request headers' } },
      { id: 'rules', title: 'Per-rule mode', keys: [], rulesKeys: rulesKeys,
        groups: { multipart: 'Multipart', input: 'Input shape', headers: 'Request headers', inspect: 'Layer 2 names (no effect here)', sinks: 'Layer 3 names (no effect here)', behavior: 'Layer 4 names (no effect here)', other: 'Worker-ending rules (set by the top-level keys above)' } },
      { id: 'body_gate', title: 'Body gate: paths that may send multipart bodies', keys: BODY_GATE },
      { id: 'inspect', title: 'Layer 2: input inspection', keys: INSPECT },
      { id: 'sinks', title: 'Layer 3: sink hardening', keys: SINKS, php7Only: ['include'] },
      { id: 'behavior', title: 'Layer 4: after-breach behaviour', keys: BEHAVIOR }
    ],
    presets: {
      defaults: { 'howdah.mode': 'detect' },
      enforcing: { 'howdah.mode': 'block' }
    }
  };

  // Bind the [rules] keys to the core's catalog (idempotent).
  function withCatalog(catalog) {
    SCHEMA.sections[1].keys = rulesKeys(catalog);
    return SCHEMA;
  }

  // Flat state: { 'howdah.mode': 'detect', 'limits.max_parts': 2000,
  // 'rules.max_parts': 'inherit', 'sinks.command_exec.allow': [], ... }
  function defaultState(catalog) {
    withCatalog(catalog);
    var state = {};
    INI.forEach(function (i) { state[i.key] = i.default; });
    TOP.forEach(function (t) { state[t.key] = t.default; });
    SCHEMA.sections.forEach(function (s) {
      s.keys.forEach(function (k) {
        state[s.id + '.' + k.key] = Array.isArray(k.default) ? k.default.slice() : k.default;
      });
    });
    // [[exceptions]]: an array of plain {rule, script, ..., reason} objects,
    // not a flat key; the emitter writes them after every table.
    state.exceptions = [];
    return state;
  }

  var api = {
    SCHEMA: SCHEMA, defaultState: defaultState, withCatalog: withCatalog, RULE_LAYER: RULE_LAYER, MODES: MODES,
    EXCEPTION_FIELDS: EXCEPTION_FIELDS, PROFILES: PROFILES
  };
  root.HowdahConfigSchema = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
