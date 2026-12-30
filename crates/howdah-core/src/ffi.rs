//! Panic-safe C ABI over the core. The PHP extension calls only this.
//!
//! Safety contract:
//! * Every `extern "C"` entry point runs its body inside `catch_unwind`; a
//!   panic never unwinds into the caller. On a caught panic `feed` and
//!   `request_end` return 0 (Allow, fail-open: Howdah must never take PHP down)
//!   and a "panic caught" log line is stashed for `howdah_take_log_line`.
//! * Ownership: `howdah_init` returns a heap `howdah_ctx*` owned by the caller;
//!   release it exactly once with `howdah_free`. `howdah_take_log_line` returns
//!   a heap C string owned by the caller; release it exactly once with
//!   `howdah_free_str` (never `free()`). All input pointers are borrowed for the
//!   duration of the call only (data is copied). NULL pointers are tolerated
//!   everywhere (NULL ctx = no-op / Allow / NULL; NULL data with len 0 = empty).
//! * BUILD REQUIREMENT: this crate and the consuming cdylib/extension MUST be
//!   built with `panic = "unwind"` (set in the workspace profiles). Under
//!   `panic = "abort"` every `catch_unwind` is a no-op and a panic aborts PHP.
//! * Every non-null pointer + `len` pair must satisfy `len <= isize::MAX` and
//!   be valid for reads of `len` bytes (`slice::from_raw_parts` contract).
//! * A ctx must not be used from two threads at once (PHP workers each own one).
#![allow(non_camel_case_types)]

use std::borrow::Cow;
use std::ffi::{c_char, c_void, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::charset::{first_problem, Charset, Problem};
use crate::config::{CharsetSetting, Config, GateMode, Mode};
use crate::exceptions::glob::Glob;
use crate::exceptions::{EventFacts, Exceptions, Match};
use crate::input::InputState;
use crate::inspect::{class_rule, scan, InspectClass, Source};
use crate::limits::{LimitHit, RuleId, Severity};
use crate::log::{log_line, log_line_with_script, new_request_id, EventRecord, ScriptIdentity};
use crate::multipart::{Event, MultipartState};
use crate::rules::{decide, Action};
use crate::sinks::ssrf::{
    classify_ip, decode_literal_ip, denied_scheme, host_allowed, parse_host, resolve_pin_entry, HostForm, IpRepr,
    SchemeCtx,
};
use crate::sinks::{command_allowed, include_allowed, legacy, phar_allowed, unserialize_classes, SinkId};

/// Action codes returned over the ABI. Pinned: Allow=0, Log=1, Block=2.
pub const HOWDAH_ALLOW: i32 = 0;
pub const HOWDAH_LOG: i32 = 1;
pub const HOWDAH_BLOCK: i32 = 2;

/// Part kinds for `howdah_part`: a plain form field, or a file upload.
pub const HOWDAH_PART_FIELD: i32 = 0;
pub const HOWDAH_PART_FILE: i32 = 1;

/// Whether the read_post scanner must STOP the body (truncate, return EOF) when
/// this rule blocks. True for the unbounded-growth guards, where letting PHP
/// keep reading would buffer an unbounded body: gap B (`post_too_large`), the
/// raw-byte budget (`parse_memory_budget`), the §4.5 estimate
/// (`parse_memory_estimate`), and the per-part header flood (`max_part_headers`/
/// `max_part_header_bytes`, gap A — the scanner is the only enforcer and the
/// headers grow per part). False for the bounded COUNT limits `max_parts` /
/// `max_files` (and name-length rules): the parsed-event counter blocks those
/// and `deliver_startup_refusal` drains the bounded body for a clean 403, so
/// truncating them only resets the FastCGI client.
fn rule_stops_the_read(rule: RuleId) -> bool {
    matches!(
        rule,
        RuleId::PostTooLarge
            | RuleId::ParseMemoryBudget
            | RuleId::ParseMemoryEstimate
            | RuleId::MaxPartHeaders
            | RuleId::MaxPartHeaderBytes
    )
}

/// Input sources for `howdah_inspect_value`.
pub const HOWDAH_SRC_GET: i32 = 0;
pub const HOWDAH_SRC_POST: i32 = 1;
pub const HOWDAH_SRC_COOKIE: i32 = 2;
pub const HOWDAH_SRC_PATH: i32 = 3;
/// The raw query string as the SAPI reports it (`request_info.query_string`),
/// for the php-cgi argument-injection rule only. Not budgeted: the scan is one
/// bounded pass and a flood of ordinary variables must not be able to exhaust a
/// budget ahead of it.
pub const HOWDAH_SRC_QUERY: i32 = 4;
/// A request header value (`HTTP_*`). Remembered for input-to-sink correlation
/// only (`[sinks.input_correlation] headers`); never scanned by Layer 2.
pub const HOWDAH_SRC_HEADER: i32 = 5;

// Layer-3 sink ids (howdah_sink_check).
pub const HOWDAH_SINK_COMMAND_EXEC: i32 = 0;
pub const HOWDAH_SINK_INCLUDE: i32 = 1;
pub const HOWDAH_SINK_EVAL: i32 = 2;
pub const HOWDAH_SINK_UNSERIALIZE: i32 = 3;
pub const HOWDAH_SINK_PHAR: i32 = 4;
pub const HOWDAH_SINK_SSRF: i32 = 5;
// Legacy-era sinks (1.5). Mirrored in howdah_sink.h.
pub const HOWDAH_SINK_MAIL: i32 = 6;
pub const HOWDAH_SINK_PREG_EVAL: i32 = 7;
pub const HOWDAH_SINK_CREATE_FUNCTION: i32 = 8;
pub const HOWDAH_SINK_ASSERT: i32 = 9;
pub const HOWDAH_SINK_CALLBACK: i32 = 10;
pub const HOWDAH_SINK_XML: i32 = 11;
pub const HOWDAH_SINK_TLS: i32 = 12;
/// Mixed-case `HTTPS://`/`FTPS://` scheme normalization (CVE-2026-128064).
pub const HOWDAH_SINK_SCHEME_CASE: i32 = 13;
/// Phar signature downgrade with a pinned `.pubkey` (CVE-2026-128090). `arg` is
/// the glue-computed verdict token `downgrade` / `indeterminate`.
pub const HOWDAH_SINK_PHAR_SIG: i32 = 14;
/// A `proc_open` array command (PHP 7.4+; no shell, `argv[0]` is run). Judged
/// as `command_exec`. `arg` is not a command line but the packed array: one
/// flag byte (bit 0: truncated) then each element followed by a NUL (see
/// `sinks::parse_argv`). Mirrored in howdah_sink.h.
pub const HOWDAH_SINK_COMMAND_ARGV: i32 = 15;
/// gb18030 escaping corrected or reported (CVE-2026-151070). `arg` is empty: the
/// value never leaves the shim.
pub const HOWDAH_SINK_MYSQL_ESCAPE: i32 = 16;

// SSRF event kinds (`howdah_sink_check_ssrf_kind_at`). RANGE is the original
// check-time reserved-range verdict; REBIND judges the address a connection
// uses (resolve-at-connect); REDIRECT judges a curl 3xx hop's target.
pub const HOWDAH_SSRF_KIND_RANGE: i32 = 0;
pub const HOWDAH_SSRF_KIND_REBIND: i32 = 1;
pub const HOWDAH_SSRF_KIND_REDIRECT: i32 = 2;

// SSRF armed-mask bits (`howdah_ssrf_armed_mask`): which parts of the SSRF
// hardening the C shim must run. PIN / PROTOCOLS say the rebind / scheme knob is
// `block`, i.e. the shim may also change the curl handle's options; in `detect`
// the shim only observes.
pub const HOWDAH_SSRF_ARM_RANGE: i32 = 1;
pub const HOWDAH_SSRF_ARM_REBIND: i32 = 2;
pub const HOWDAH_SSRF_ARM_SCHEME: i32 = 4;
pub const HOWDAH_SSRF_ARM_REDIRECT: i32 = 8;
pub const HOWDAH_SSRF_ARM_PIN: i32 = 16;
pub const HOWDAH_SSRF_ARM_PROTOCOLS: i32 = 32;

// Where a URL was seen, for the egress-scheme denial (`howdah_sink_ssrf_scheme_at`).
pub const HOWDAH_SSRF_VIA_STREAM: i32 = 0;
pub const HOWDAH_SSRF_VIA_CURL: i32 = 1;

// File-op classes for `howdah_sink_check_open_at` (the T4 file-open firewall;
// the reusable foundation T5 extends with delete/rename ops). Mirrored in
// howdah_sink.h.
/// A read-open: fopen (read mode), file_get_contents, readfile.
pub const HOWDAH_FILE_OP_READ: i32 = 0;
/// A write-open: fopen (write/append/create mode).
pub const HOWDAH_FILE_OP_WRITE: i32 = 1;
/// A delete: unlink / rmdir (T5 delete guard).
pub const HOWDAH_FILE_OP_DELETE: i32 = 2;
/// The SOURCE operand of rename (T5 delete guard: moving wp-config.php away).
pub const HOWDAH_FILE_OP_MOVE_SRC: i32 = 3;

// `is_write_mode` codes for `howdah_behavior_check_php_write(_at)`.
/// A read-mode open: never a php_write finding.
pub const HOWDAH_WRITE_READ: i32 = 0;
/// file_put_contents / write-mode fopen / rename / copy target.
pub const HOWDAH_WRITE_PLAIN: i32 = 1;
/// move_uploaded_file target (the always-on upload tier).
pub const HOWDAH_WRITE_UPLOAD: i32 = 2;

/// Action code from `howdah_sink_check_xml`: the dangerous call is neutralized
/// by removing the dangerous libxml flags from its options argument (the glue
/// then runs the original call with the rewritten flags) instead of refusing
/// it. Logged as `block`. Never returned by any other entry point.
pub const HOWDAH_STRIP: i32 = 3;
/// `howdah_sink_check_xml` `caps` bit: the glue can rewrite the options
/// argument, so a block may strip the flags instead of refusing the call.
pub const HOWDAH_XML_CAN_STRIP: i32 = 1;
/// `howdah_sink_check_xml` `caps` bit: the libxml in use is older than 2.9.0,
/// which resolves external entities whatever the flags say.
pub const HOWDAH_XML_ENGINE_IGNORES_FLAGS: i32 = 2;
/// The dangerous `LIBXML_*` option bits (`NOENT|DTDLOAD|DTDATTR|DTDVALID`) the
/// glue clears on a `HOWDAH_STRIP`. Mirrored in `howdah_sink.h`.
pub const HOWDAH_XML_DANGEROUS_FLAGS: i64 = 30;

// Layer-4 behavior facets (howdah_behavior_armed).
pub const HOWDAH_BEHAVIOR_EXEC_DIR: i32 = 0;
pub const HOWDAH_BEHAVIOR_BINARY: i32 = 1;
pub const HOWDAH_BEHAVIOR_EGRESS: i32 = 2;
pub const HOWDAH_BEHAVIOR_PHP_WRITE: i32 = 3;
/// The enforced-by-default upload-write guard (`move_uploaded_file` only).
pub const HOWDAH_BEHAVIOR_UPLOAD_WRITE: i32 = 4;
/// The enforced-by-default delete guard (`unlink`/`rmdir`/`rename` source).
pub const HOWDAH_BEHAVIOR_DELETE: i32 = 5;
/// The opt-in secret-read guard (read-open sinks).
pub const HOWDAH_BEHAVIOR_SECRET_READ: i32 = 6;
/// The risky-environment guard (`putenv`, `proc_open`, command text).
pub const HOWDAH_BEHAVIOR_RISKY_ENV: i32 = 7;

// What `data` of howdah_behavior_check_env_at holds.
/// `putenv`'s argument (`NAME=value`).
pub const HOWDAH_ENV_PUTENV: i32 = 0;
/// One variable name from `proc_open`'s `env` array.
pub const HOWDAH_ENV_PROC: i32 = 1;
/// The command text of a command-running call.
pub const HOWDAH_ENV_COMMAND: i32 = 2;

fn code(a: Action) -> i32 {
    match a {
        Action::Allow | Action::Excepted => HOWDAH_ALLOW,
        Action::Log => HOWDAH_LOG,
        Action::Block => HOWDAH_BLOCK,
    }
}

fn rank(a: Action) -> u8 {
    match a {
        Action::Allow | Action::Excepted => 0,
        Action::Log => 1,
        Action::Block => 2,
    }
}

/// A 32-byte SHA-256 handed over the ABI (`sha256`/`sha256_len`): only an
/// exact 32-byte buffer is accepted; anything else means "no hash".
///
/// # Safety
/// `p` must be NULL or valid for `len` readable bytes.
unsafe fn copy_sha(p: *const u8, len: usize) -> Option<[u8; 32]> {
    if p.is_null() || len != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(std::slice::from_raw_parts(p, 32));
    Some(out)
}

/// Borrow `len` bytes at `p` as a str-ish script path (lossy), or `None` for
/// NULL / empty.
///
/// # Safety
/// `p` must be NULL or valid for `len` readable bytes.
unsafe fn copy_script(p: *const c_char, len: usize) -> Option<String> {
    if p.is_null() || len == 0 {
        None
    } else {
        Some(copy_str(p, len))
    }
}

/// What the core does with this request's body bytes (`howdah_body_begin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    /// Not fed: no body, a multipart body, or nothing armed wants it.
    Unwanted,
    /// Fed, not yet known whether it is JSON (only whitespace so far).
    Undecided,
    /// Remembered as one value only.
    Raw,
    /// Remembered as one value, and lexed for JSON string values.
    Json,
}

/// Request metadata for logging. Pointers are borrowed for the call only;
/// any may be NULL (len ignored then).
#[repr(C)]
pub struct RequestMeta {
    pub client_ip: *const c_char,
    pub client_ip_len: usize,
    pub method: *const c_char,
    pub method_len: usize,
    pub uri: *const c_char,
    pub uri_len: usize,
}

#[derive(Default)]
struct Meta {
    client_ip: String,
    method: String,
    uri: String,
}

/// Opaque context: config plus per-request state.
pub struct howdah_ctx {
    config: Config,
    state: Option<MultipartState>,
    /// The §4.2 byte-stream scanner, fed the RAW body by the read_post wrapper
    /// and framed on the request's real boundary. Independent of `state` (the
    /// parsed-event counter): it only ever ADDS blocks, so a desync here can
    /// never switch the structural limits off (design §4.2, fail closed).
    /// `None` until `howdah_scan_post_begin` sees a multipart boundary.
    post_scan: Option<MultipartState>,
    /// PHP's effective `post_max_size` for this request (bytes; `<= 0` =
    /// unlimited → gap B off). Set by `howdah_scan_post_begin`.
    post_max_size: i64,
    /// PHP's effective `memory_limit` for this request (bytes; `-1` = no limit →
    /// §4.5 uses a fixed fallback ceiling). Set by `howdah_scan_post_begin`.
    memory_limit: i64,
    /// True once the read_post byte-scanner hit an UNBOUNDED-growth limit (see
    /// [`rule_stops_the_read`]) — continuing to read would buffer an unbounded
    /// body, so it must be truncated (the wrapper returns EOF). It alone drives
    /// that EOF. A BOUNDED count limit (`max_parts`/`max_files`), even one the
    /// scanner detects itself, must NOT truncate: the parsed-event counter
    /// blocks it and `deliver_startup_refusal` drains the bounded body for a
    /// clean 403; truncating there leaves the FastCGI body unread and resets the
    /// client. Reset by `scan_post_begin`.
    post_scan_blocked: bool,
    /// CVE-2026-129289: FastCGI-framing detector for bodies the multipart scanner
    /// does not frame (urlencoded, JSON, raw): every byte is eligible there.
    fcgi_scan: crate::fcgi_smuggle::FcgiScan,
    /// The `fastcgi_smuggle` hit was already folded this request.
    fcgi_reported: bool,
    request_id: String,
    meta: Meta,
    worst: Action,
    log: Option<String>,
    /// True while the only stashed line is the self_test marker (a real hit replaces it).
    selftest_only: bool,
    /// Per-request input-shape counters (vars, headers); reset in `request_begin`.
    input: InputState,
    /// Layer-2 per-request aggregate scan budget; reset in `request_begin`.
    inspect_values: usize,
    inspect_bytes: usize,
    /// Whether `input_encoding` runs, resolved once.
    encoding_on: bool,
    /// What it checks against: `[inspect] charset`, or PHP's `default_charset`.
    charset: Charset,
    /// This request's `input_encoding` line, and what it is about. Its own slot, so
    /// it never hides another finding on the same value.
    encoding_log: Option<(EncodingFinding, String)>,
    /// Layer-3 per-hit sink line; dedicated slot, never shares `log`/`worst`.
    sink_log: Option<String>,
    /// A second per-call line: the `input_reaches_sink` event for the same
    /// call (`howdah_take_sink_log_line` hands it out after `sink_log`).
    sink_log_extra: Option<String>,
    /// Input-to-sink correlation: this request's remembered GET/POST/cookie
    /// values (fixed size, no heap; see `crate::correlate`). Empty unless the
    /// rule is armed. Zeroed at request begin and by
    /// `howdah_request_forget_inputs`. Compared, never logged.
    inputs: crate::correlate::InputMemory,
    /// Effective `[sinks.input_correlation]` mode, resolved once.
    correlate_mode: Mode,
    /// Effective `[sinks.sql_query]` mode, resolved once. `inputs` is filled
    /// when either this or `correlate_mode` is not off.
    sql_mode: Mode,
    /// What `howdah_body_begin` decided about this request's body.
    body_kind: BodyKind,
    /// The JSON string extractor (about 16 KiB), allocated on the first body
    /// that is lexed and kept for the worker's lifetime; reset (zeroed) with
    /// `inputs`. `json_dirty` says it holds bytes of this request.
    json: Option<Box<crate::jsonscan::JsonStrings>>,
    json_dirty: bool,
    /// The record behind `sink_log` while that line is a Layer-4 finding the
    /// glue may still add script identity to (`howdah_sink_log_set_script`).
    /// `None` for every other line, and when `[behavior] script_identity` is
    /// off. Cleared with `sink_log`.
    sink_script_rec: Option<EventRecord>,
    /// The `risky_env` variables already logged this request: one bit per
    /// entry of `behavior::env::RISKY_ENV`.
    env_logged: u8,
    /// Compiled `[[exceptions]]` (empty when none configured).
    exceptions: Exceptions,
    /// Write matched exceptions as `excepted` events.
    exceptions_log: bool,
    /// Runtime `session.save_path` for the poisonable-local-target firewall
    /// (empty when the glue has not set it). Scanned, never logged.
    session_save_path: String,
    /// Runtime `error_log` for the poisonable-local-target firewall (empty when
    /// unset / logging to SAPI). Scanned, never logged.
    error_log: String,
    /// `[sinks] observe` in force (`SinkConfig::observes`), resolved once.
    observe: bool,
    /// Observe: the include directories already proposed by this worker
    /// (only used while `[sinks.include] allow_paths` is empty). Fixed size.
    observe_seen: crate::sinks::propose::SeenTable,
    /// Observe: the "table full" line was written.
    observe_full_noted: bool,
    /// Compiled `[body_gate] multipart_paths`.
    gate_paths: Vec<Glob>,
    /// `[body_gate]` observe: the entries already proposed by this worker.
    gate_seen: crate::sinks::propose::SeenTable,
    /// `[body_gate]` observe: the "table full" line was written.
    gate_full_noted: bool,
}

fn describe(r: RuleId) -> &'static str {
    match r {
        RuleId::MaxParts => "multipart part count exceeds limit",
        RuleId::MaxFiles => "multipart file count exceeds limit",
        RuleId::MaxPartHeaders => "too many headers in one part",
        RuleId::MaxPartHeaderBytes => "part header too large",
        RuleId::MaxFieldNameLen => "field name too long",
        RuleId::MaxFilenameLen => "filename too long",
        RuleId::ParseMemoryBudget => "body exceeds parse memory budget",
        RuleId::MalformedMultipart => "malformed or truncated multipart body",
        RuleId::UploadProgressAbuse => "upload progress abuse",
        RuleId::FastcgiSmuggle => "fastcgi request smuggling payload in the request body",
        RuleId::SelfTest => "self test",
        RuleId::MaxInputVars => "too many input variables",
        RuleId::MaxInputNestingDepth => "input array nesting too deep",
        RuleId::MaxInputKeyBytes => "input variable key too long",
        RuleId::MaxRequestHeaders => "too many request headers",
        RuleId::MaxRequestHeaderBytes => "request header too large",
        RuleId::SqlInjection => "possible SQL injection in request input",
        RuleId::PathTraversal => "possible path traversal in request input",
        RuleId::CommandInjection => "possible command injection in request input",
        RuleId::CgiArgInjection => "query string shaped like php-cgi command-line arguments",
        RuleId::StatusInjection => "fpm status page: request method, user or script contains HTML metacharacters",
        RuleId::CommandExec => "command execution sink called with a disallowed command",
        RuleId::Include => "file include sink called with a disallowed path",
        RuleId::Eval => "eval sink invoked",
        RuleId::Unserialize => "unserialize sink invoked on untrusted data",
        RuleId::Phar => "phar:// stream wrapper access outside the allowlist",
        RuleId::Ssrf => "outbound request to a disallowed destination",
        RuleId::IncludeWrapper => "include/require of a non-file wrapper or a poisonable local target",
        RuleId::FileOpen => "file-open sink called with a dangerous wrapper or a poisonable local target",
        RuleId::UploadExec => "possible executable or server-side code in an uploaded file",
        RuleId::UnexpectedBinary => "unexpected binary executed following an upload",
        RuleId::UnexpectedEgress => "possible unexpected outbound connection",
        RuleId::PhpWrite => "executable or handler-config file written to disk",
        RuleId::FileDelete => "sensitive file deleted or moved away",
        RuleId::SecretRead => "secret file read",
        RuleId::RiskyEnv => "risky environment variable set",
        RuleId::MailInjection => "mail() called with an unsafe sendmail option or header injection",
        RuleId::PregEval => "preg pattern with the /e modifier",
        RuleId::CreateFunction => "create_function invoked",
        RuleId::AssertString => "assert() evaluating a string as code",
        RuleId::DangerousCallback => "string callback naming a command or code execution function",
        RuleId::Xxe => "XML external entity or entity bomb parsed with a dangerous libxml flag",
        RuleId::TlsVerify => "curl TLS certificate verification disabled",
        RuleId::MysqlEscape => "broken gb18030 byte that unpatched PHP leaves unescaped in a MySQL string",
        RuleId::TlsSchemeCase => "mixed-case https/ftps URL scheme that PHP would send in plaintext",
        RuleId::PharSignature => "phar archive signature downgraded to a keyless digest while an OpenSSL public key is pinned",
        RuleId::SoapRequest => "soap request with a prolog DTD or a malformed array dimension",
        RuleId::InputReachesSink => "request value reached a command, code or include sink verbatim",
        RuleId::SqlInjectionAtQuery => "request value changes the structure of a database query",
        RuleId::OutOfMemory => "worker ended on out-of-memory",
        RuleId::StartupFatal => "fatal error during request startup",
        RuleId::FatalRecycle => "worker recycled after a poisoning-class fatal",
        RuleId::NestedRequest => "PHP request started inside another request",
        RuleId::AbortedInclude => "script included with virtual() was aborted",
        RuleId::MultipartNotAllowed => "multipart body refused: path is not in [body_gate] multipart_paths",
        RuleId::InputEncoding => "request input is not valid text in the site's charset",
        RuleId::PostTooLarge => "request body exceeds post_max_size",
        RuleId::NestingBudget => "too many array-nesting levels across request inputs",
        RuleId::ParseMemoryEstimate => "estimated parse memory exceeds the memory_limit-based ceiling",
    }
}

/// Current UTC time as Unix epoch milliseconds, decimal string. The core has no
/// clock of its own; this stamps every stashed log record so emitted JSON lines
/// always carry a real timestamp.
fn now() -> String {
    // wasm32-unknown-unknown has no wall clock (SystemTime::now panics); the
    // browser demo does not need a real timestamp.
    #[cfg(target_arch = "wasm32")]
    {
        return "0".to_string();
    }
    #[allow(unreachable_code)]
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
        .to_string()
}

/// Copy `len` bytes at `p` (lossy UTF-8). NULL or zero len gives "".
///
/// # Safety
/// `p` must be NULL or valid for `len` readable bytes.
unsafe fn copy_str(p: *const c_char, len: usize) -> String {
    if p.is_null() || len == 0 {
        return String::new();
    }
    String::from_utf8_lossy(std::slice::from_raw_parts(p as *const u8, len)).into_owned()
}

/// Longest client path an event shows, as for the events that end a worker.
const MAX_CLIENT_PATH: usize = 512;

/// The path of a client's request URI: everything before the query string.
fn client_path(uri: &[u8]) -> &[u8] {
    uri.split(|&b| b == b'?').next().unwrap_or_default()
}

/// A client's path as an event shows it: as sent, but cut and made valid UTF-8
/// (the JSON writer escapes the rest).
fn shown_path(path: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(&path[..path.len().min(MAX_CLIENT_PATH)])
}

/// What a request's one `input_encoding` line is about; a later kind replaces an
/// earlier one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EncodingFinding {
    Excepted,
    Path,
    Value,
}

/// A client's variable name as it may appear in an event reason: cut, and made
/// valid UTF-8 (the JSON writer escapes the rest).
fn name_for_reason(name: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(&name[..name.len().min(64)])
}

impl howdah_ctx {
    fn new(config: Config) -> Self {
        // The config was validated by `from_toml`, so this cannot fail; a
        // hand-built config with bad entries simply gets no exceptions.
        let exceptions = Exceptions::compile(&config.exceptions).unwrap_or_default();
        let exceptions_log = config.exceptions_log;
        let correlate_mode = config.sinks.input_correlation_mode(config.mode);
        let sql_mode = config.sinks.sql_query_mode(config.mode);
        let observe = config.sinks.observes(config.mode);
        // Validated by `from_toml`; a bad entry in a hand-built config lists nothing.
        let gate_paths = config.body_gate.multipart_paths.iter().filter_map(|p| Glob::parse(p).ok()).collect();
        let encoding_on = config.inspect.encoding_on(config.mode);
        let charset = config.inspect.charset.resolve(b"");
        howdah_ctx {
            config,
            state: None,
            post_scan: None,
            post_max_size: 0,
            memory_limit: -1,
            post_scan_blocked: false,
            fcgi_scan: crate::fcgi_smuggle::FcgiScan::new(),
            fcgi_reported: false,
            request_id: new_request_id(),
            meta: Meta::default(),
            worst: Action::Allow,
            log: None,
            selftest_only: false,
            input: InputState::new(),
            inspect_values: 0,
            inspect_bytes: 0,
            encoding_on,
            charset,
            encoding_log: None,
            sink_log: None,
            sink_log_extra: None,
            inputs: crate::correlate::InputMemory::new(),
            correlate_mode,
            sql_mode,
            body_kind: BodyKind::Unwanted,
            json: None,
            json_dirty: false,
            sink_script_rec: None,
            env_logged: 0,
            exceptions,
            exceptions_log,
            session_save_path: String::new(),
            error_log: String::new(),
            observe,
            observe_seen: crate::sinks::propose::SeenTable::new(),
            observe_full_noted: false,
            gate_paths,
            gate_seen: crate::sinks::propose::SeenTable::new(),
            gate_full_noted: false,
        }
    }

    fn body_gate_mode(&self) -> GateMode {
        if self.config.mode == Mode::Off {
            GateMode::Off
        } else {
            self.config.body_gate.mode
        }
    }

    /// 0 the path is listed or the gate is off; else the gate's mode (1
    /// observe, 2 block).
    fn body_gate_verdict(&self, uri: &[u8]) -> i32 {
        let listed = || {
            crate::body_gate::request_path(uri)
                .is_some_and(|p| self.gate_paths.iter().any(|g| g.matches(p)))
        };
        match self.body_gate_mode() {
            GateMode::Off => 0,
            _ if listed() => 0,
            mode => mode as i32,
        }
    }

    /// [`Self::body_gate_verdict`], recording a refusal. The gate has its own
    /// mode, so `rules::decide` (global mode, `[rules]`) is not consulted.
    fn body_gate_check(&mut self, uri: &[u8]) -> i32 {
        let verdict = self.body_gate_verdict(uri);
        if verdict == GateMode::Block as i32 {
            let rule = RuleId::MultipartNotAllowed;
            let hit = LimitHit { rule, severity: rule.severity(), detail: String::new() };
            let shown = self.body_gate_uri(uri).into_owned();
            self.fold_at(Some(&hit), Action::Block, None, Some(&shown));
        }
        verdict
    }

    /// The `uri` of a body gate event: the path the client asked for, because the
    /// operator has to list it, and behind a front controller the request's own
    /// `uri` is the script. That one if the client's path is not known.
    fn body_gate_uri<'a>(&'a self, uri: &'a [u8]) -> Cow<'a, str> {
        match client_path(uri) {
            [] => Cow::Borrowed(&self.meta.uri),
            path => shown_path(path),
        }
    }

    /// The observe line for an unlisted path, once per proposed entry, then one
    /// line saying the table is full.
    fn body_gate_propose(&mut self, uri: &[u8]) -> Option<String> {
        use crate::sinks::propose::{Seen, SEEN_SLOTS};
        if self.body_gate_verdict(uri) != GateMode::Observe as i32 {
            return None;
        }
        let reason = crate::body_gate::proposal(crate::body_gate::request_path(uri)?)?;
        let reason = match self.gate_seen.note(reason.as_bytes()) {
            Seen::New => reason,
            Seen::Full if !self.gate_full_noted => {
                self.gate_full_noted = true;
                format!("proposed: body gate path table is full ({SEEN_SLOTS} paths); no further paths are proposed by this worker")
            }
            Seen::Again | Seen::Full => return None,
        };
        Some(self.record_at(RuleId::MultipartNotAllowed, Action::Log, reason, &self.body_gate_uri(uri)))
    }

    /// A Layer 3 event line: [`Self::record`], plus the executing `script`
    /// when `[sinks] observe` is on (and the entry point knows it).
    fn sink_record(&self, rule: RuleId, action: Action, reason: String, script: Option<&str>) -> String {
        if !self.observe {
            return self.record(rule, action, reason);
        }
        crate::log::log_line_with(
            &EventRecord {
                ts: now(),
                request_id: self.request_id.clone(),
                rule,
                action,
                client_ip: self.meta.client_ip.clone(),
                method: self.meta.method.clone(),
                uri: self.meta.uri.clone(),
                reason,
            },
            None,
            script,
        )
    }

    /// The action of a log-first Layer 3 rule in `mode` (never `Off` here):
    /// `block` blocks, unless `[sinks] observe` is on. Observe is
    /// propose-only, like Layer 4's.
    fn observed_action(&self, mode: Mode) -> Action {
        if mode == Mode::Block && !self.observe {
            Action::Block
        } else {
            Action::Log
        }
    }

    /// The `reason` of a log-first Layer 3 rule's line. Unchanged with
    /// observe off. With it on: `proposed: <reason>; <what would cover it>`,
    /// where the cover is `entry` (an allowlist entry built by
    /// `sinks::propose`, already filtered) or, without one, the scoped
    /// exception. Nothing from the sink argument is added here.
    fn proposed(&self, rule: RuleId, reason: String, entry: Option<String>, script: Option<&str>) -> String {
        if !self.observe {
            return reason;
        }
        if let Some(e) = entry {
            return format!("proposed: {reason}; {e} would cover it");
        }
        // The mail check does not consult [[exceptions]]: nothing to propose.
        if rule == RuleId::MailInjection {
            return format!("proposed: {reason}");
        }
        let sel = crate::exceptions::rule_name(rule);
        let scope = match script {
            Some(s) if !s.is_empty() && s.len() <= crate::log::MAX_SCRIPT_FIELD => "script = this line's script",
            _ => "a uri_prefix or client_cidr",
        };
        format!("proposed: {reason}; [[exceptions]] rule = 'sinks.{sel}' with {scope} would cover it")
    }

    /// Build a log record for `rule`/`action` with this request's metadata.
    fn record(&self, rule: RuleId, action: Action, reason: String) -> String {
        self.record_at(rule, action, reason, &self.meta.uri)
    }

    /// [`Self::record`] with another `uri`.
    fn record_at(&self, rule: RuleId, action: Action, reason: String, uri: &str) -> String {
        log_line(&EventRecord {
            ts: now(),
            request_id: self.request_id.clone(),
            rule,
            action,
            client_ip: self.meta.client_ip.clone(),
            method: self.meta.method.clone(),
            uri: uri.to_string(),
            reason,
        })
    }

    /// Does an exception turn `rule` off for this event? `script`, `sha` and
    /// `param` are whatever the calling layer knows (see the design, §3).
    fn excepted(
        &self,
        rule: RuleId,
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
        param: Option<&[u8]>,
    ) -> Option<Match> {
        self.excepted_at(rule, script, sha, param, &self.meta.uri)
    }

    /// [`Self::excepted`] with another `uri`.
    fn excepted_at(
        &self,
        rule: RuleId,
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
        param: Option<&[u8]>,
        uri: &str,
    ) -> Option<Match> {
        if self.exceptions.is_empty() {
            return None;
        }
        self.exceptions.matches(&EventFacts {
            rule,
            script,
            script_sha256: sha,
            param,
            uri,
            client_ip: &self.meta.client_ip,
        })
    }

    /// An excepted Layer 1/2 finding: with `exceptions_log`, use the
    /// per-request slot like the self-test marker does (only when nothing
    /// else is pending; a later real hit replaces it). `worst` is untouched.
    fn note_excepted_request(&mut self, rule: RuleId, m: &Match) {
        if self.exceptions_log && self.log.is_none() && self.worst == Action::Allow {
            self.selftest_only = true;
            self.log = Some(self.record(rule, Action::Excepted, m.log_reason()));
        }
    }

    /// An excepted Layer 3/4 call: with `exceptions_log`, one line in the
    /// per-call sink slot.
    fn note_excepted_sink(&mut self, rule: RuleId, m: &Match) {
        if self.exceptions_log {
            self.sink_log = Some(self.record(rule, Action::Excepted, m.log_reason()));
        }
    }

    fn stash(&mut self, rule: RuleId, action: Action, reason: &str) {
        let rec = EventRecord {
            ts: now(),
            request_id: self.request_id.clone(),
            rule,
            action,
            client_ip: self.meta.client_ip.clone(),
            method: self.meta.method.clone(),
            uri: self.meta.uri.clone(),
            reason: reason.to_string(),
        };
        self.log = Some(log_line(&rec));
    }

    /// Fold a hit into the sticky worst action; log only on escalation. A
    /// Standard hit that an exception covers (URI / client facets; Layer 1
    /// knows no script or parameter) is dropped here, before the mode is
    /// applied. Critical hits never consult the exceptions.
    fn apply(&mut self, hit: Option<&LimitHit>) -> Action {
        if let Some(h) = hit {
            if h.severity == Severity::Standard {
                if let Some(m) = self.excepted(h.rule, None, None, None) {
                    self.note_excepted_request(h.rule, &m);
                    return Action::Allow;
                }
            }
        }
        let a = decide(hit, self.config.mode, &self.config.rule_modes);
        self.fold(hit, a, None);
        a
    }

    /// Fold an already-resolved action into the sticky worst action; log only
    /// on escalation. `reason` overrides the rule's generic description.
    fn fold(&mut self, hit: Option<&LimitHit>, a: Action, reason: Option<&str>) {
        self.fold_at(hit, a, reason, None);
    }

    /// [`Self::fold`] with another `uri` for the event; `None` is the request's own.
    fn fold_at(&mut self, hit: Option<&LimitHit>, a: Action, reason: Option<&str>, uri: Option<&str>) {
        // A real hit always replaces a pending self_test-only line.
        if rank(a) > rank(self.worst) || (self.selftest_only && a != Action::Allow && hit.is_some()) {
            self.selftest_only = false;
            self.worst = a;
            if let Some(h) = hit {
                let reason = reason.unwrap_or_else(|| describe(h.rule)).to_string();
                self.log = Some(self.record_at(h.rule, a, reason, uri.unwrap_or(&self.meta.uri)));
            }
        }
    }

    /// Like `apply`, but resolved against an explicit mode and override map
    /// (Layer 2 uses its own independent mode, not the global one).
    fn apply_with_mode(
        &mut self,
        hit: &LimitHit,
        mode: crate::config::Mode,
        overrides: &std::collections::BTreeMap<RuleId, crate::config::Mode>,
        reason: &str,
    ) -> Action {
        let a = decide(Some(hit), mode, overrides);
        self.fold(Some(hit), a, Some(reason));
        a
    }

    /// Scan one request value (Layer 2). The value is inspected, never logged;
    /// only the (truncated) variable name appears in the reason. Returns the
    /// action for THIS value (the caller decides what to do with it).
    fn inspect_value(&mut self, source: Source, name: &[u8], val: &[u8]) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        // Header values and the raw body are remembered for correlation, not
        // scanned: Layer 2's patterns on User-Agent or Referer would be noise.
        if matches!(source, Source::Header | Source::Body) {
            return Action::Allow;
        }
        let ins = &self.config.inspect;
        if !ins.enabled || (source == Source::Json && !ins.json) {
            return Action::Allow;
        }
        let limits = ins.limits;
        if self.inspect_values >= limits.max_values || self.inspect_bytes >= limits.max_total_bytes {
            return Action::Allow;
        }
        self.inspect_values += 1;
        self.inspect_bytes = self.inspect_bytes.saturating_add(val.len().min(limits.max_value_bytes));

        match source {
            Source::Get => self.check_value_encoding("GET", name, val),
            Source::Post => self.check_value_encoding("POST", name, val),
            _ => {}
        }
        let Some(class) = scan(val, source, &limits) else {
            return Action::Allow;
        };
        if !self.config.inspect.class_enabled(class) {
            return Action::Allow;
        }
        let mode = self.config.inspect.effective_mode(self.config.mode);
        // Off is absolute: no rule_modes override may re-arm the layer.
        if mode == crate::config::Mode::Off {
            return Action::Allow;
        }
        let overrides = self.config.inspect.rule_modes.clone();
        let rule = class_rule(class);
        // Scoped exception: by parameter name, URI or client (never script:
        // Layer 2 runs before any script is known).
        if let Some(m) = self.excepted(rule, None, None, Some(name)) {
            self.note_excepted_request(rule, &m);
            return Action::Allow;
        }
        let class_name = match class {
            InspectClass::SqlInjection => "sql_injection",
            InspectClass::PathTraversal => "path_traversal",
            InspectClass::CommandInjection => "command_injection",
        };
        let reason = if source == Source::Json {
            // A JSON string value has no variable name worth the name; keys
            // are not tracked.
            format!("{class_name} pattern in json body value")
        } else {
            format!("{class_name} pattern in {} variable '{}'", source.label(), name_for_reason(name))
        };
        let hit = LimitHit { rule, severity: Severity::Standard, detail: reason.clone() };
        self.apply_with_mode(&hit, mode, &overrides, &reason)
    }

    /// The part of `val` the scan limit allows, and whether that cut it.
    fn scanned<'a>(&self, val: &'a [u8]) -> (&'a [u8], bool) {
        let seen = &val[..val.len().min(self.config.inspect.limits.max_value_bytes)];
        (seen, seen.len() < val.len())
    }

    /// `input_encoding` for one GET or POST value. Never changes the request's
    /// verdict.
    fn check_value_encoding(&mut self, source: &str, name: &[u8], val: &[u8]) {
        if !self.wants_encoding(EncodingFinding::Value) {
            return;
        }
        let (seen, cut) = self.scanned(val);
        if let Some(problem) = first_problem(seen, self.charset, cut) {
            let what = format!("{source} variable '{}'", name_for_reason(name));
            let uri = self.meta.uri.clone();
            self.note_encoding(EncodingFinding::Value, problem, &what, Some(name), &uri, &uri);
        }
    }

    /// `input_encoding` for the path of a request URI. Browsers send a path as
    /// UTF-8 whatever the site's charset is, so it must be bad text in both. Not
    /// charged to the per-request budgets, which are for variables.
    fn inspect_path_encoding(&mut self, uri: &[u8]) {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        if !self.wants_encoding(EncodingFinding::Path) {
            return;
        }
        let path = client_path(uri);
        let decoded = crate::inspect::percent_decode(path);
        let (seen, cut) = self.scanned(&decoded);
        let problem = match (first_problem(seen, Charset::Utf8, cut), first_problem(seen, self.charset, cut)) {
            (Some(Problem::Invalid), Some(Problem::Invalid)) => Problem::Invalid,
            (Some(_), Some(_)) => Problem::Nul,
            _ => return,
        };
        // Behind a front controller the request's own `uri` is the script.
        let shown = shown_path(path);
        // An exception is judged on the whole path: what the cut drops can be what
        // makes the path not plain.
        let whole = String::from_utf8_lossy(path);
        self.note_encoding(EncodingFinding::Path, problem, "request path", None, &whole, &shown);
    }

    /// Whether a finding of this kind would still be this request's line.
    fn wants_encoding(&self, kind: EncodingFinding) -> bool {
        self.encoding_on && self.encoding_log.as_ref().is_none_or(|(have, _)| *have < kind)
    }

    /// Record an `input_encoding` finding, or that an exception covers it.
    /// `name` is the variable's; `uri` is what a `uri_prefix` is matched
    /// against, and `shown` the part of it the event shows.
    fn note_encoding(
        &mut self,
        kind: EncodingFinding,
        problem: Problem,
        what: &str,
        name: Option<&[u8]>,
        uri: &str,
        shown: &str,
    ) {
        let rule = RuleId::InputEncoding;
        if let Some(m) = self.excepted_at(rule, None, None, name, uri) {
            if self.exceptions_log && self.encoding_log.is_none() {
                let line = self.record_at(rule, Action::Excepted, m.log_reason(), shown);
                self.encoding_log = Some((EncodingFinding::Excepted, line));
            }
            return;
        }
        let reason = match problem {
            Problem::Invalid => format!("{what} is not valid {}", self.charset.label()),
            Problem::Nul => format!("{what} holds a NUL byte"),
        };
        self.encoding_log = Some((kind, self.record_at(rule, Action::Log, reason, shown)));
    }

    /// Layer-2 php-cgi argument-injection check on the raw query string
    /// (CVE-2012-1823, CVE-2024-4577). The query is scanned, never logged: the
    /// reason is a fixed string. Not subject to the per-request value/byte
    /// budgets of `inspect_value`, so a flood of ordinary variables cannot
    /// exhaust a budget before it runs. Its mode is `[inspect] cgi_arg` (default
    /// `block`, whatever the global `detect`/`block`), see
    /// `InspectConfig::cgi_arg_mode`.
    fn inspect_query(&mut self, query: &[u8]) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        let ins = &self.config.inspect;
        let mode = ins.cgi_arg_mode(self.config.mode);
        if mode == crate::config::Mode::Off {
            return Action::Allow;
        }
        if !crate::inspect::cgi_arg_injection(query, ins.limits.max_total_bytes) {
            return Action::Allow;
        }
        let rule = RuleId::CgiArgInjection;
        // Scoped exception: URI or client facets (the "parameter" is the query
        // string itself; a `param` facet is matched against that pseudo-name).
        if let Some(m) = self.excepted(rule, None, None, Some(&b"QUERY_STRING"[..])) {
            self.note_excepted_request(rule, &m);
            return Action::Allow;
        }
        let reason = "php-cgi argument-injection pattern in query string".to_string();
        let hit = LimitHit { rule, severity: Severity::Standard, detail: reason.clone() };
        self.apply_with_mode(&hit, mode, &std::collections::BTreeMap::new(), &reason)
    }

    /// Layer-2 FPM status-page HTML injection check (CVE-2026-129292) on the
    /// three scoreboard-visible fields. Values are classified, never logged:
    /// the reason is a fixed per-field-class string. Mode `[inspect]
    /// status_injection` (default `detect`).
    fn inspect_status(&mut self, user: Option<&[u8]>, method: Option<&[u8]>, script: Option<&[u8]>) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        let mode = self.config.inspect.status_injection_mode(self.config.mode);
        if mode == crate::config::Mode::Off {
            return Action::Allow;
        }
        let mask = crate::inspect::status_injection_fields(user, method, script);
        if mask == 0 {
            return Action::Allow;
        }
        let rule = RuleId::StatusInjection;
        if let Some(m) = self.excepted(rule, None, None, None) {
            self.note_excepted_request(rule, &m);
            return Action::Allow;
        }
        let reason = crate::inspect::status_injection_reason(mask);
        let hit = LimitHit { rule, severity: Severity::Standard, detail: reason.clone() };
        self.apply_with_mode(&hit, mode, &std::collections::BTreeMap::new(), &reason)
    }

    /// Stash a firewall hit (shared by the include and open paths): honor a
    /// scoped exception, resolve the action from the rule's own mode (block →
    /// Block, else Log), and record the line. `reason` carries only a
    /// scheme/category label and the construct name — never the target content.
    fn emit_firewall(
        &mut self,
        rule: RuleId,
        mode: Mode,
        reason: String,
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        if let Some(m) = self.excepted(rule, script, sha, None) {
            self.note_excepted_sink(rule, &m);
            return Action::Allow;
        }
        let action = if mode == Mode::Block { Action::Block } else { Action::Log };
        self.sink_log = Some(self.sink_record(rule, action, reason, script));
        action
    }

    /// The `include` allowlist finding (a log-first rule, so observe applies):
    /// `listed` says `allow_paths` is set and the target is outside it;
    /// otherwise the list is empty and this call exists only because observe
    /// is on, so it is written once per directory per worker.
    fn emit_include_allowlist(
        &mut self,
        mode: Mode,
        n: &str,
        arg: &[u8],
        listed: bool,
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        use crate::sinks::propose::{include_dir, Seen, SEEN_SLOTS};
        let rule = RuleId::Include;
        let dir = if self.observe { include_dir(arg) } else { None };
        if !listed {
            match self.observe_seen.note(dir.as_deref().unwrap_or("").as_bytes()) {
                Seen::New => {}
                Seen::Again => return Action::Allow,
                Seen::Full => {
                    if !self.observe_full_noted {
                        self.observe_full_noted = true;
                        self.sink_log = Some(self.sink_record(
                            rule,
                            Action::Log,
                            format!("proposed: include directory table is full ({SEEN_SLOTS} directories); no further include directories are proposed by this worker"),
                            None,
                        ));
                        return Action::Log;
                    }
                    return Action::Allow;
                }
            }
        }
        if let Some(m) = self.excepted(rule, script, sha, None) {
            self.note_excepted_sink(rule, &m);
            return Action::Allow;
        }
        let action = self.observed_action(mode);
        let reason = if listed {
            format!("include path outside allowlist via {n}")
        } else {
            format!("include via {n} with an empty allow_paths")
        };
        let entry = dir.map(|d| format!("[sinks.include] allow_paths = ['{d}']"));
        let reason = self.proposed(rule, reason, entry, script);
        self.sink_log = Some(self.sink_record(rule, action, reason, script));
        action
    }

    /// Layer-3 include/require firewall (T4): classify the resolved target's
    /// stream-wrapper scheme (`wrapper`, default block), then flag a poisonable
    /// local target (`poison`, default block), then the legacy `allow_paths`
    /// check (inherits `sinks.mode`). First hit wins. The target is scanned,
    /// never logged. `arg` is the fully resolved include target the hook saw.
    fn include_firewall_check(
        &mut self,
        name: &[u8],
        arg: &[u8],
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        use crate::sinks::wrapper::{classify_poison, classify_scheme};
        let global = self.config.mode;
        let n = String::from_utf8_lossy(&name[..name.len().min(64)]).into_owned();
        let observe = self.observe;
        // `Some(listed)`: the allowlist check has a finding (see
        // `emit_include_allowlist`).
        let mut allowlist: Option<(Mode, bool)> = None;
        let decision: Option<(RuleId, Mode, String)> = (|| {
            let sinks = &self.config.sinks;
            let wmode = sinks.include_wrapper_mode(global);
            let pmode = sinks.include_poison_mode(global);
            let imode = sinks.effective_mode(SinkId::Include, global);
            let cls = classify_scheme(arg);
            if wmode != Mode::Off && cls.blocks_include() {
                return Some((RuleId::IncludeWrapper, wmode, format!("include of {} wrapper refused via {n}", cls.as_label())));
            }
            if pmode != Mode::Off {
                if let Some(kind) =
                    classify_poison(arg, self.session_save_path.as_bytes(), self.error_log.as_bytes())
                {
                    return Some((RuleId::IncludeWrapper, pmode, format!("include of poisonable local target ({}) via {n}", kind.as_label())));
                }
            }
            if imode != Mode::Off {
                let listed = !sinks.include.allow_paths.is_empty();
                if (listed && !include_allowed(arg, &sinks.include.allow_paths)) || (!listed && observe) {
                    allowlist = Some((imode, listed));
                }
            }
            None
        })();
        match (decision, allowlist) {
            (Some((rule, mode, reason)), _) => self.emit_firewall(rule, mode, reason, script, sha),
            (None, Some((mode, listed))) => self.emit_include_allowlist(mode, &n, arg, listed, script, sha),
            (None, None) => Action::Allow,
        }
    }

    /// The file-op hub (T4 firewall + T5 guards). `op` is a `HOWDAH_FILE_OP_*`
    /// class:
    ///
    /// * `DELETE` (unlink/rmdir) and `MOVE_SRC` (rename's source): the Layer-4
    ///   delete guard only (`file_delete`).
    /// * `READ`/`WRITE` opens (fopen/file_get_contents/readfile/file): the T3/T4
    ///   Layer-3 firewall (dangerous wrapper, poisonable local target; remote is
    ///   the SSRF sink's job), then for `READ` the Layer-4 secret-read guard.
    ///
    /// `script_raw`/`line` are the calling PHP script and line (origin; empty/0
    /// when unknown); they are only turned into text on a hit. The target is
    /// scanned, never logged; a Layer-4 line names a path CATEGORY and the origin.
    fn open_check(
        &mut self,
        name: &[u8],
        target: &[u8],
        op: i32,
        script_raw: &[u8],
        line: u32,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        let script_str = std::str::from_utf8(script_raw).unwrap_or("");
        let script = (!script_str.is_empty()).then_some(script_str);
        if op == HOWDAH_FILE_OP_DELETE || op == HOWDAH_FILE_OP_MOVE_SRC {
            return self.file_guard(name, target, op, script_str, line, script, sha);
        }
        let act = self.open_firewall(name, target, script, sha);
        if act != Action::Allow || op != HOWDAH_FILE_OP_READ {
            return act;
        }
        self.file_guard(name, target, op, script_str, line, script, sha)
    }

    /// The Layer-4 file guards that classify a path argument: the delete guard
    /// (`DELETE`/`MOVE_SRC`) and the secret-read guard (`READ`). Cheap early-out
    /// when the guard's own mode is off.
    #[allow(clippy::too_many_arguments)]
    fn file_guard(
        &mut self,
        name: &[u8],
        target: &[u8],
        op: i32,
        file: &str,
        line: u32,
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        let b = &self.config.behavior;
        let armed = if op == HOWDAH_FILE_OP_READ {
            b.secret_read != Mode::Off
        } else {
            b.delete_guard != Mode::Off
        };
        if !armed {
            return Action::Allow;
        }
        let Ok(t) = std::str::from_utf8(target) else {
            return Action::Allow; // a non-UTF-8 path is never one of the named secrets
        };
        // The guarded function's name (a short ASCII constant); no allocation.
        let n = std::str::from_utf8(&name[..name.len().min(32)]).unwrap_or("?");
        let origin = crate::behavior::Origin { file, line };
        if op == HOWDAH_FILE_OP_READ {
            self.behavior_check(|cfg| crate::behavior::secret_read_hit(origin, n, t, cfg), script, sha)
        } else {
            let is_move = op == HOWDAH_FILE_OP_MOVE_SRC;
            self.behavior_check(|cfg| crate::behavior::delete_hit(origin, n, t, is_move, cfg), script, sha)
        }
    }

    /// Layer-3 file-open firewall (T4): a file-open sink (fopen/
    /// file_get_contents/readfile) called with a dangerous wrapper
    /// (`php://filter`/`data:`/`expect://`; remote is the SSRF sink's job) or a
    /// poisonable local target. The verdict does not depend on the read/write
    /// class. Target scanned, never logged.
    fn open_firewall(
        &mut self,
        name: &[u8],
        target: &[u8],
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        use crate::sinks::wrapper::{classify_poison, classify_scheme};
        let global = self.config.mode;
        let n = String::from_utf8_lossy(&name[..name.len().min(64)]).into_owned();
        let decision: Option<(RuleId, Mode, String)> = (|| {
            let sinks = &self.config.sinks;
            let wmode = sinks.include_wrapper_mode(global);
            let pmode = sinks.include_poison_mode(global);
            let cls = classify_scheme(target);
            if wmode != Mode::Off && cls.blocks_open() {
                return Some((RuleId::FileOpen, wmode, format!("open of {} wrapper refused via {n}", cls.as_label())));
            }
            if pmode != Mode::Off {
                if let Some(kind) =
                    classify_poison(target, self.session_save_path.as_bytes(), self.error_log.as_bytes())
                {
                    return Some((RuleId::FileOpen, pmode, format!("open of poisonable local target ({}) via {n}", kind.as_label())));
                }
            }
            None
        })();
        match decision {
            Some((rule, mode, reason)) => self.emit_firewall(rule, mode, reason, script, sha),
            None => Action::Allow,
        }
    }

    /// True when something reads the table of remembered request values:
    /// `input_reaches_sink` or `sql_injection_at_query`.
    fn inputs_wanted(&self) -> bool {
        self.correlate_mode != Mode::Off || self.sql_mode != Mode::Off
    }

    /// Remember one GET/POST/cookie/header value for the two rules that
    /// compare request values with what the script does (`input_reaches_sink`
    /// and `sql_injection_at_query`). A no-op unless one of them is armed and
    /// the value is long enough. Never allocates; the value is never logged.
    fn remember_input(&mut self, source: Source, val: &[u8]) {
        let ic = &self.config.sinks.input_correlation;
        if !self.inputs_wanted() || (source == Source::Header && !ic.headers) {
            return;
        }
        // The table ignores the sources it does not hold (path, raw body).
        self.inputs.remember(source, val, ic.min_value_bytes);
    }

    /// True when the request body feeds the table of remembered values.
    fn body_correlated(&self) -> bool {
        self.inputs_wanted() && self.config.sinks.input_correlation.body
    }

    /// Decide what to do with this request's body (called once, on its first
    /// read): nothing, remember it as one value, and/or lex it as JSON. A JSON
    /// `Content-Type` settles it; any other type is sniffed from the first
    /// bytes, because `json_decode(file_get_contents('php://input'))` does
    /// not look at the header either.
    fn body_begin(&mut self, content_type: &[u8]) -> bool {
        if self.json_dirty {
            if let Some(j) = self.json.as_mut() {
                j.reset();
            }
            self.json_dirty = false;
        }
        let scanned = self.config.inspect.enabled && self.config.inspect.json;
        self.body_kind = if !self.body_correlated() && !scanned {
            BodyKind::Unwanted
        } else if crate::jsonscan::content_type_is_json(content_type) {
            BodyKind::Json
        } else {
            BodyKind::Undecided
        };
        self.body_kind != BodyKind::Unwanted
    }

    /// The next chunk of the request body, as the SAPI read it. Remembers the
    /// raw body (one value) and feeds the JSON extractor; each JSON string
    /// value is remembered and scanned like a GET/POST/cookie value. Nothing
    /// of the body is logged. Returns the most severe Layer 2 action of the
    /// values completed by this chunk.
    fn body_feed(&mut self, chunk: &[u8]) -> Action {
        if self.body_kind == BodyKind::Unwanted || chunk.is_empty() {
            return Action::Allow;
        }
        let correlated = self.body_correlated();
        let min = self.config.sinks.input_correlation.min_value_bytes;
        if correlated {
            self.inputs.remember_body(chunk, min);
        }
        if self.body_kind == BodyKind::Undecided {
            self.body_kind = match crate::jsonscan::looks_like_json(chunk) {
                Some(true) => BodyKind::Json,
                Some(false) => BodyKind::Raw,
                None => BodyKind::Undecided, // only whitespace so far
            };
        }
        if self.body_kind != BodyKind::Json {
            return Action::Allow;
        }
        // Taken out for the call so the callback can borrow the context.
        let mut j = self.json.take().unwrap_or_else(|| Box::new(crate::jsonscan::JsonStrings::new()));
        self.json_dirty = true;
        let mut worst = Action::Allow;
        j.feed(chunk, &mut |v, full| {
            if correlated {
                self.inputs.remember_len(Source::Json, v, full, min);
            }
            let a = self.inspect_value(Source::Json, b"", v);
            if rank(a) > rank(worst) {
                worst = a;
            }
        });
        self.json = Some(j);
        worst
    }

    /// Wipe everything remembered of this request's input: the correlation
    /// table and the JSON extractor's buffer.
    fn forget_inputs(&mut self) {
        self.inputs.clear();
        if self.json_dirty {
            if let Some(j) = self.json.as_mut() {
                j.reset();
            }
            self.json_dirty = false;
        }
        self.body_kind = BodyKind::Unwanted;
    }

    /// Input-to-sink correlation at an outbound call: is a remembered request
    /// value the whole URL, or its host? `arg` is what the script passed to a
    /// function the SSRF hooks watch. Allocates nothing unless something
    /// matched; then the SSRF parser has the last word on whether the target
    /// is a network target at all.
    fn correlate_url_probe(&self, arg: &[u8], bare_host_ok: bool) -> Option<(Source, crate::correlate::UrlMatch)> {
        if self.correlate_mode == Mode::Off || !self.config.sinks.input_correlation.outbound_url {
            return None;
        }
        let hit = self.inputs.find_url(arg, bare_host_ok)?;
        let form = if bare_host_ok { HostForm::BareHostOk } else { HostForm::SchemeRequired };
        parse_host(arg, form).map(|_| hit)
    }

    /// The event for [`Self::correlate_url_probe`]. Detect only: a script that
    /// fetches a URL it was given (a webhook, an avatar import, oEmbed) is
    /// ordinary, so this never refuses the call, whatever the rule's mode.
    fn correlate_url(
        &mut self,
        name: &[u8],
        arg: &[u8],
        bare_host_ok: bool,
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        let Some((source, kind)) = self.correlate_url_probe(arg, bare_host_ok) else {
            return Action::Allow;
        };
        let rule = RuleId::InputReachesSink;
        if let Some(m) = self.excepted(rule, script, sha, None) {
            if self.exceptions_log {
                self.sink_log_extra = Some(self.record(rule, Action::Excepted, m.log_reason()));
            }
            return Action::Allow;
        }
        let n = String::from_utf8_lossy(&name[..name.len().min(64)]);
        let reason = format!("{} value reached {n} verbatim ({})", source.label(), kind.label());
        let reason = self.proposed(rule, reason, None, script);
        self.sink_log_extra = Some(self.sink_record(rule, Action::Log, reason, script));
        Action::Log
    }

    /// Input-to-sink correlation (`input_reaches_sink`): did a remembered
    /// request value reach this sink verbatim? Runs beside the sink's own
    /// policy check, with its own mode, and writes its own line (the extra
    /// slot). The no-match path allocates nothing. The line names the sink,
    /// the input source and how the value sits in the argument; never the
    /// value, the parameter name or the argument.
    fn correlate_check(
        &mut self,
        sink: SinkId,
        name: &[u8],
        arg: &[u8],
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        use crate::correlate::SinkClass;
        let class = match sink {
            SinkId::CommandExec => SinkClass::Command,
            SinkId::Eval | SinkId::Assert | SinkId::CreateFunction => SinkClass::Code,
            SinkId::Include => SinkClass::Path,
            SinkId::Unserialize if self.config.sinks.input_correlation.unserialize => SinkClass::Serialized,
            _ => return Action::Allow,
        };
        // `inputs` is also filled for `sql_injection_at_query`.
        if self.correlate_mode == Mode::Off || self.inputs.is_empty() {
            return Action::Allow;
        }
        let Some(hit) = self.inputs.find(arg, class) else {
            return Action::Allow;
        };
        // `unserialize($_COOKIE[...])` of scalars and arrays is everywhere and
        // harmless; only a value that asks for an object is an event.
        let mut what = hit.kind.label();
        if class == SinkClass::Serialized {
            let scan = unserialize_classes(arg);
            if !scan.has_classes() && !scan.capped {
                return Action::Allow;
            }
            what = "whole argument, serialized object";
        }
        self.correlate_hit(hit, what, name, script, sha)
    }

    /// Record one correlation match (exception, mode, line). Shared by the
    /// string sinks and the `proc_open` array form. `what` says how the value
    /// sits in the argument.
    fn correlate_hit(
        &mut self,
        hit: crate::correlate::Hit,
        what: &str,
        name: &[u8],
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        let rule = RuleId::InputReachesSink;
        if let Some(m) = self.excepted(rule, script, sha, None) {
            if self.exceptions_log {
                self.sink_log_extra = Some(self.record(rule, Action::Excepted, m.log_reason()));
            }
            return Action::Allow;
        }
        let action = self.observed_action(self.correlate_mode);
        let n = String::from_utf8_lossy(&name[..name.len().min(64)]);
        let reason = format!("{} value reached {n} verbatim ({what})", hit.source.label());
        let reason = self.proposed(rule, reason, None, script);
        self.sink_log_extra = Some(self.sink_record(rule, action, reason, script));
        action
    }

    /// `sql_injection_at_query`: the cheap first half. True iff the rule is
    /// armed and a remembered request value is in `query` at all. Allocates
    /// nothing, logs nothing.
    fn sql_probe(&self, query: &[u8]) -> bool {
        self.sql_mode != Mode::Off && self.inputs.probe_sql(query)
    }

    /// `sql_injection_at_query`: `query` is the text `name` (a database
    /// function or method) is about to send, read as `dialect`. An event when
    /// a remembered request value is in it verbatim and changes its structure
    /// (`crate::sqllex`). The no-match path allocates nothing. The line names
    /// the function, the input source and the kind of change; never the
    /// query, the value, a parameter name or a table name.
    fn sql_check(
        &mut self,
        name: &[u8],
        query: &[u8],
        dialect: crate::sqllex::Dialect,
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        if self.sql_mode == Mode::Off || self.inputs.is_empty() {
            return Action::Allow;
        }
        let Some(hit) = self.inputs.find_sql(query, dialect) else {
            return Action::Allow;
        };
        let rule = RuleId::SqlInjectionAtQuery;
        if let Some(m) = self.excepted(rule, script, sha, None) {
            if self.exceptions_log {
                self.sink_log = Some(self.record(rule, Action::Excepted, m.log_reason()));
            }
            return Action::Allow;
        }
        let action = self.observed_action(self.sql_mode);
        let n = String::from_utf8_lossy(&name[..name.len().min(64)]);
        let reason = format!(
            "{} value changes the structure of the query passed to {n} ({})",
            hit.source.label(),
            hit.kind.label()
        );
        let reason = self.proposed(rule, reason, None, script);
        self.sink_log = Some(self.sink_record(rule, action, reason, script));
        self.sink_script_rec = None;
        action
    }

    /// Layer-3 sink check: the sink's own policy (`sink_policy_check`), then
    /// the input-to-sink correlation for the same call. The more severe action
    /// wins; each writes its own line.
    fn sink_check(
        &mut self,
        sink: SinkId,
        name: &[u8],
        arg: &[u8],
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        let a = self.sink_policy_check(sink, name, arg, script, sha);
        let b = self.correlate_check(sink, name, arg, script, sha);
        if rank(b) > rank(a) {
            b
        } else {
            a
        }
    }

    /// `sink_check` for a `proc_open` array command (`packed`: see
    /// `sinks::parse_argv`). PHP runs `argv[0]` directly, with no shell.
    ///
    /// * `command_exec`: the allowlist is matched against the array written as
    ///   a command line (`sinks::argv_command_line`), so the same `allow`
    ///   patterns cover both forms and every pattern starts at the program.
    /// * `input_reaches_sink`: an event when a request value IS `argv[0]` (the
    ///   request chose the program), or, when the program is a shell run with
    ///   `-c`, when a value sits in that shell's command line the way it would
    ///   in `system()`'s. A value passed as any other argument is not an
    ///   event: with no shell it is data.
    ///
    /// Nothing of the array is logged.
    fn sink_check_argv(
        &mut self,
        name: &[u8],
        packed: &[u8],
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        use crate::correlate::SinkClass;
        let Some(argv) = crate::sinks::parse_argv(packed) else {
            return Action::Allow;
        };
        let a = self.argv_policy_check(name, &argv, script, sha);
        let b = if self.correlate_mode == Mode::Off || self.inputs.is_empty() {
            Action::Allow
        } else {
            // Path class: a whole-argument match only.
            let hit = self.inputs.find(argv.elems[0], SinkClass::Path).or_else(|| {
                crate::sinks::argv_shell_command(&argv).and_then(|c| self.inputs.find(c, SinkClass::Command))
            });
            match hit {
                Some(h) => self.correlate_hit(h, h.kind.label(), name, script, sha),
                None => Action::Allow,
            }
        };
        if rank(b) > rank(a) {
            b
        } else {
            a
        }
    }

    fn argv_policy_check(
        &mut self,
        name: &[u8],
        argv: &crate::sinks::Argv<'_>,
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        let mode = self.config.sinks.effective_mode(SinkId::CommandExec, self.config.mode);
        if mode == Mode::Off || crate::sinks::argv_allowed(argv, &self.config.sinks.command_exec.allow) {
            return Action::Allow;
        }
        let rule = RuleId::CommandExec;
        if let Some(m) = self.excepted(rule, script, sha, None) {
            self.note_excepted_sink(rule, &m);
            return Action::Allow;
        }
        let action = self.observed_action(mode);
        let n = String::from_utf8_lossy(&name[..name.len().min(64)]).into_owned();
        let entry = if self.observe {
            crate::sinks::propose::argv_entry(argv).map(|p| format!("[sinks.command_exec] allow = ['{p}']"))
        } else {
            None
        };
        let reason = self.proposed(rule, format!("non-allowlisted command via {n}"), entry, script);
        self.sink_log = Some(self.sink_record(rule, action, reason, script));
        action
    }

    /// The sink's own policy. `arg` is scanned, never logged. Independent of
    /// `worst`/`log`: a hit goes only to `sink_log`. All sinks honor block;
    /// include/eval block is enforced by the C opcode handler (PHP 7.0+); PHP
    /// 5.x has no such handler and uses a compile-time swap instead.
    fn sink_policy_check(
        &mut self,
        sink: SinkId,
        name: &[u8],
        arg: &[u8],
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        // Include/require goes through the T4 firewall (wrapper scheme + poison
        // local target, each with its own default-block mode), which also runs
        // the legacy allow_paths check. Its modes are independent of the
        // include sink's `effective_mode`, so it must not pass through the gate
        // below.
        if sink == SinkId::Include {
            return self.include_firewall_check(name, arg, script, sha);
        }
        let mode = self.config.sinks.effective_mode(sink, self.config.mode);
        if mode == Mode::Off {
            return Action::Allow;
        }
        let sinks = &self.config.sinks;
        let n = String::from_utf8_lossy(&name[..name.len().min(64)]).into_owned();
        let (rule, matched): (RuleId, Option<String>) = match sink {
            SinkId::CommandExec => (
                RuleId::CommandExec,
                (!command_allowed(arg, &sinks.command_exec.allow))
                    .then(|| format!("non-allowlisted command via {n}")),
            ),
            SinkId::Include => (
                RuleId::Include,
                (!sinks.include.allow_paths.is_empty() && !include_allowed(arg, &sinks.include.allow_paths))
                    .then(|| format!("include path outside allowlist via {n}")),
            ),
            SinkId::Eval => (RuleId::Eval, Some(format!("dynamic code evaluation via {n}"))),
            // Never log the path: only the guarded function name.
            SinkId::Phar => (
                RuleId::Phar,
                (!phar_allowed(arg, &sinks.phar.allow_paths))
                    .then(|| format!("phar stream access outside allowlist via {n}")),
            ),
            // SSRF has its own entry point (howdah_sink_check_ssrf).
            SinkId::Ssrf => (RuleId::Ssrf, None),
            // mail has its own entry point (howdah_sink_check_mail).
            SinkId::Mail => (RuleId::MailInjection, None),
            SinkId::PregEval => (
                RuleId::PregEval,
                legacy::preg_pattern_has_e(arg).then(|| format!("{} via {n}", legacy::REASON_PREG_EVAL)),
            ),
            SinkId::CreateFunction => {
                (RuleId::CreateFunction, Some(format!("dynamic code evaluation via {n}")))
            }
            SinkId::Assert => {
                (RuleId::AssertString, Some(format!("string assertion evaluated as code via {n}")))
            }
            // The callback NAME is a function identifier from a fixed list,
            // never the data the callback would receive.
            SinkId::Callback => (
                RuleId::DangerousCallback,
                legacy::dangerous_callback(arg).map(|cb| format!("dangerous callback '{cb}' via {n}")),
            ),
            // xml has its own entry point (howdah_sink_check_xml): the verdict
            // needs the call's libxml flags, which this one-argument path lacks.
            SinkId::Xml => (RuleId::Xxe, None),
            // `arg` is the option token the shim passes ("verifypeer" /
            // "verifyhost"), not user data.
            SinkId::Tls => (RuleId::TlsVerify, legacy::tls_reason(arg).map(|r| format!("{r} via {n}"))),
            // `arg` is the full URL (scanned, never logged); `n` is the lowercased
            // scheme name. Fixed reason: no URL, host or credential.
            SinkId::SchemeCase => (
                RuleId::TlsSchemeCase,
                (crate::sinks::scheme::mixed_case_tls_scheme_len(arg) > 0).then(|| {
                    if sinks.scheme_case_mode(self.config.mode) == crate::config::SchemeCaseMode::Fix {
                        format!("mixed-case {n} URL scheme lowercased so TLS is used via fopen wrapper")
                    } else {
                        format!("mixed-case {n} URL scheme sent in plaintext (detect only, not fixed) via fopen wrapper")
                    }
                }),
            ),
            // The shim calls this only after it saw the bytes differ.
            SinkId::MysqlEscape => (
                RuleId::MysqlEscape,
                Some(
                    if sinks.mysql_escape_mode(self.config.mode) == crate::config::MysqlEscapeMode::Fix {
                        format!("broken gb18030 byte escaped correctly via {n}")
                    } else {
                        format!("broken gb18030 byte left unescaped by PHP (detect only, not fixed) via {n}")
                    },
                ),
            ),
            // `arg` is a glue-computed token, never the path or archive bytes:
            // `downgrade` (blockable) or `indeterminate` (log only).
            SinkId::PharSig => (
                RuleId::PharSignature,
                match arg {
                    b"downgrade" => Some(format!(
                        "signature-downgrade: keyless signature on a phar with a pinned .pubkey via {n}"
                    )),
                    b"indeterminate" => Some(format!(
                        "signature-indeterminate: signature type unreadable on a phar with a pinned .pubkey, not blocked via {n}"
                    )),
                    _ => None,
                },
            ),
            SinkId::Unserialize => {
                let scan = unserialize_classes(arg);
                let allow = &sinks.unserialize.allow_classes;
                let bad = scan.classes.iter().find(|c| !allow.contains(c));
                let m = if scan.capped {
                    Some(format!("unserialize via {n}: too many classes to enumerate (fail closed)"))
                } else {
                    bad.map(|c| format!("unserialize via {n}: class '{c}' not allowlisted"))
                };
                (RuleId::Unserialize, m)
            }
        };
        let Some(reason) = matched else {
            return Action::Allow;
        };
        // Scoped exception (script / hash / URI / client): the sink is not
        // checked for this script. Decided after the finding, before the mode.
        if let Some(m) = self.excepted(rule, script, sha, None) {
            self.note_excepted_sink(rule, &m);
            return Action::Allow;
        }
        // Observe covers the log-first sinks; the two guards with their own
        // enforced-by-default mode keep it.
        let observed = self.observe && !matches!(sink, SinkId::PharSig | SinkId::SchemeCase | SinkId::MysqlEscape);
        // tls is detect-only in this release: a block mode is logged as log.
        let action = match mode {
            Mode::Block
                if sink != SinkId::Tls && !(sink == SinkId::PharSig && arg == b"indeterminate") && !observed =>
            {
                Action::Block
            }
            _ => Action::Log,
        };
        let reason = if observed {
            use crate::sinks::propose;
            let entry = match sink {
                SinkId::CommandExec => {
                    propose::command_entry(arg).map(|p| format!("[sinks.command_exec] allow = ['{p}']"))
                }
                SinkId::Phar => propose::phar_dir(arg).map(|d| format!("[sinks.phar] allow_paths = ['{d}']")),
                SinkId::Unserialize => {
                    propose::class_list(&unserialize_classes(arg), &self.config.sinks.unserialize.allow_classes)
                        .map(|l| format!("[sinks.unserialize] allow_classes = {l}"))
                }
                _ => None,
            };
            self.proposed(rule, reason, entry, script)
        } else {
            reason
        };
        self.sink_log = Some(self.sink_record(rule, action, reason, script));
        action
    }

    /// Layer-3 `xxe` check for an XML string about to be parsed with libxml
    /// option mask `flags`. Flag-aware: nothing happens unless a dangerous
    /// flag (`LIBXML_NOENT`/`DTDLOAD`/`DTDATTR`/`DTDVALID`) coincides with
    /// an external entity or an entity bomb in `doc`; a bare DOCTYPE or a bare
    /// external DTD (SAML, SVG, XHTML, Office XML) is never an attack. `caps`
    /// is `HOWDAH_XML_CAN_STRIP` | `HOWDAH_XML_ENGINE_IGNORES_FLAGS` bits from
    /// the glue. In block mode an attack is neutralized by removing the
    /// dangerous flags when the glue can rewrite them (and the engine honours
    /// them), else by refusing the call. A bare external DTD, fetched because
    /// of `DTDLOAD`/`DTDATTR`, only ever logs. The document is scanned, never
    /// logged. Returns the action and whether the caller should strip.
    fn sink_check_xml(
        &mut self,
        name: &[u8],
        doc: &[u8],
        flags: i64,
        caps: i32,
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> (Action, bool) {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        let mode = self.config.sinks.effective_mode(SinkId::Xml, self.config.mode);
        if mode == Mode::Off {
            return (Action::Allow, false);
        }
        let legacy_engine = caps & HOWDAH_XML_ENGINE_IGNORES_FLAGS != 0;
        let Some(hit) = legacy::xml_flag_aware_hit(doc, flags, legacy_engine) else {
            return (Action::Allow, false);
        };
        let rule = RuleId::Xxe;
        if let Some(m) = self.excepted(rule, script, sha, None) {
            self.note_excepted_sink(rule, &m);
            return (Action::Allow, false);
        }
        let n = String::from_utf8_lossy(&name[..name.len().min(64)]).into_owned();
        let what = format!("{} ({}) via {n}", hit.reason, legacy::xml_flag_names(flags, legacy_engine));
        let (action, strip, reason) = match mode {
            Mode::Block if hit.is_attack() => {
                let strip = caps & HOWDAH_XML_CAN_STRIP != 0
                    && !legacy_engine
                    && flags & legacy::XML_DANGEROUS_FLAGS != 0;
                let how = if strip { "dangerous flags removed, parse continued" } else { "call refused" };
                (Action::Block, strip, format!("{what}; {how}"))
            }
            _ => (Action::Log, false, what),
        };
        self.sink_log = Some(self.sink_record(rule, action, reason, script));
        (action, strip)
    }

    /// `mail()` check: the 4th (headers) and 5th (additional_parameters)
    /// arguments, each possibly absent. Scanned, never logged.
    fn sink_check_mail(&mut self, headers: &[u8], params: &[u8]) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        let mode = self.config.sinks.effective_mode(SinkId::Mail, self.config.mode);
        if mode == Mode::Off {
            return Action::Allow;
        }
        let reason = match (legacy::mail_params_hit(params), legacy::mail_headers_hit(headers)) {
            (Some(r), _) | (None, Some(r)) => r,
            (None, None) => return Action::Allow,
        };
        let action = self.observed_action(mode);
        let rec = EventRecord {
            ts: now(),
            request_id: self.request_id.clone(),
            rule: RuleId::MailInjection,
            action,
            client_ip: self.meta.client_ip.clone(),
            method: self.meta.method.clone(),
            uri: self.meta.uri.clone(),
            reason: self.proposed(RuleId::MailInjection, reason.to_string(), None, None),
        };
        self.sink_log = Some(log_line(&rec));
        action
    }

    /// Layer-3 SOAP request guard (CVE-2026-129506, CVE-2026-15353). `xml` is
    /// the raw request body about to reach `ext/soap`; it is scanned, never
    /// logged (only the FIXED reason string is). `truncated` says the caller
    /// capped an oversized body and scanned only the prefix. On a dangerous
    /// shape the verdict is resolved against `[sinks.soap] mode` (default
    /// `block`); a block records the hit and returns Block so the glue delivers
    /// a clean 403 instead of calling SOAP. Reuses the per-call `sink_log` slot.
    fn soap_check(&mut self, xml: &[u8], truncated: bool) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        let mode = self.config.sinks.soap_mode(self.config.mode);
        if mode == Mode::Off {
            return Action::Allow;
        }
        let Some(kind) = crate::sinks::soap::soap_request_verdict(xml) else {
            return Action::Allow;
        };
        let rule = RuleId::SoapRequest;
        // Scoped exception: URI or client facets only (no script/param at the
        // SOAP entry point).
        if let Some(m) = self.excepted(rule, None, None, None) {
            self.note_excepted_sink(rule, &m);
            return Action::Allow;
        }
        let action = match mode {
            Mode::Block => Action::Block,
            _ => Action::Log,
        };
        let what = match kind {
            crate::sinks::soap::REASON_DTD => {
                "soap request (dtd): DTD/DOCTYPE in the prolog refused before ext/soap (CVE-2026-129506)"
            }
            _ => {
                "soap request (array dimensions): malformed SOAP-ENC arraySize refused before ext/soap (CVE-2026-15353)"
            }
        };
        let reason = if truncated { format!("{what}; scanned a capped prefix") } else { what.to_string() };
        self.sink_log = Some(self.record(rule, action, reason));
        action
    }

    /// Layer-4 behavior check. Reuses `sink_log`. `hit` runs the classifier
    /// against the config; the target is never logged (the classifier's
    /// detail is a dir/host/basename only). `script` is the executing file
    /// (the caller for binary/egress/php-write, the file itself for exec-dir).
    fn behavior_check(
        &mut self,
        hit: impl FnOnce(&crate::config::BehaviorConfig) -> Option<crate::behavior::BehaviorHit>,
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        self.sink_script_rec = None;
        let mode = self.config.behavior.effective_mode(self.config.mode);
        if mode == Mode::Off {
            return Action::Allow;
        }
        let Some(crate::behavior::BehaviorHit { rule, detail, mode: own }) = hit(&self.config.behavior) else {
            return Action::Allow;
        };
        // The file guards carry their own mode (enforced by default); the other
        // facets follow the section mode. The section mode already gated Off above.
        let mode = own.unwrap_or(mode);
        if let Some(m) = self.excepted(rule, script, sha, None) {
            self.note_excepted_sink(rule, &m);
            return Action::Allow;
        }
        // Observe is propose-only: never block, and mark the line as a proposal.
        let observe = self.config.behavior.observe;
        let action = match mode {
            Mode::Block if !observe => Action::Block,
            _ => Action::Log,
        };
        let rec = EventRecord {
            ts: now(),
            request_id: self.request_id.clone(),
            rule,
            action,
            client_ip: self.meta.client_ip.clone(),
            method: self.meta.method.clone(),
            uri: self.meta.uri.clone(),
            reason: if observe { format!("proposed: {detail}") } else { detail },
        };
        self.sink_log = Some(log_line(&rec));
        // Kept so the glue can re-write the line with the acting script's
        // identity; it asks only now, with a finding in hand.
        if self.config.behavior.script_identity {
            self.sink_script_rec = Some(rec);
        }
        action
    }

    /// The `risky_env` guard: does `data` (read as `kind` says) set a listed
    /// variable? Every such call gets the guard's verdict and consults the
    /// exceptions; only the first per variable and request leaves a line.
    fn env_check(
        &mut self,
        kind: i32,
        func: &[u8],
        data: &[u8],
        file: &str,
        line: u32,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        use crate::behavior::env::{env_hit, risky_assignment, risky_in_command, risky_name, RISKY_ENV};
        if self.config.behavior.risky_env == Mode::Off {
            return Action::Allow;
        }
        let var = match kind {
            HOWDAH_ENV_PUTENV => risky_assignment(data),
            HOWDAH_ENV_PROC => risky_name(data),
            HOWDAH_ENV_COMMAND => risky_in_command(data),
            _ => None,
        };
        let Some(var) = var else {
            return Action::Allow;
        };
        let func = std::str::from_utf8(&func[..func.len().min(32)]).unwrap_or("?");
        let origin = crate::behavior::Origin { file, line };
        let script = (!file.is_empty()).then_some(file);
        let action = self.behavior_check(|cfg| Some(env_hit(origin, func, var, cfg)), script, sha);
        if action != Action::Allow {
            let bit = RISKY_ENV.iter().position(|v| *v == var).map_or(0, |i| 1u8 << i);
            if self.env_logged & bit != 0 {
                self.sink_log = None;
                self.sink_script_rec = None;
            }
            self.env_logged |= bit;
        }
        action
    }

    /// Original check-time SSRF verdict (kind RANGE).
    fn sink_check_ssrf(
        &mut self,
        scheme: &[u8],
        host: &[u8],
        port: u16,
        recs: &[u8],
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        self.sink_check_ssrf_kind(HOWDAH_SSRF_KIND_RANGE, scheme, host, port, recs, script, sha)
    }

    /// SSRF check; `recs` is a multiple of 17 bytes (see `howdah_sink_check_ssrf`).
    /// `kind` picks the mode that governs the verdict and the wording of the
    /// reason: RANGE the original `[sinks.ssrf] mode`, REBIND the connect-time
    /// `rebind` knob (the addresses are those the connection resolved to or used),
    /// REDIRECT the `redirect` knob (the addresses are a 3xx hop's target).
    #[allow(clippy::too_many_arguments)]
    fn sink_check_ssrf_kind(
        &mut self,
        kind: i32,
        scheme: &[u8],
        host: &[u8],
        port: u16,
        recs: &[u8],
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        let mode = match kind {
            HOWDAH_SSRF_KIND_REBIND => self.config.sinks.ssrf_rebind_mode(self.config.mode),
            HOWDAH_SSRF_KIND_REDIRECT => self.config.sinks.ssrf_redirect_mode(self.config.mode),
            _ => self.config.sinks.effective_mode(SinkId::Ssrf, self.config.mode),
        };
        if mode == Mode::Off {
            return Action::Allow;
        }
        let literal = decode_literal_ip(host);
        let mut resolved: Vec<IpRepr> = Vec::new();
        #[allow(unknown_lints, clippy::chunks_exact_to_as_chunks)] // as_chunks needs Rust 1.88+
        for r in recs.chunks_exact(17) {
            let Ok(r): Result<&[u8; 17], _> = r.try_into() else { continue };
            match r[0] {
                4 => resolved.push(IpRepr::V4([r[1], r[2], r[3], r[4]])),
                6 => {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&r[1..17]);
                    resolved.push(IpRepr::V6(a));
                }
                _ => {}
            }
        }
        if host_allowed(host, &resolved, literal, &self.config.sinks.ssrf.allow_hosts) {
            return Action::Allow;
        }
        let hit = literal
            .into_iter()
            .chain(resolved.iter().copied())
            .find_map(|ip| classify_ip(ip).map(|c| (ip, c)));
        let Some((ip, class)) = hit else {
            return Action::Allow;
        };
        let ip_s = match ip {
            IpRepr::V4(a) => std::net::Ipv4Addr::from(a).to_string(),
            IpRepr::V6(a) => std::net::Ipv6Addr::from(a).to_string(),
        };
        let clip = |b: &[u8]| -> String {
            String::from_utf8_lossy(&b[..b.len().min(255)])
                .chars()
                .filter(|c| !c.is_control())
                .collect()
        };
        // Defense in depth: log only the bare host. Cut at the first
        // /, ? or #, then drop userinfo.
        let bare_host = {
            let h = clip(host);
            // Cut first (an '@' in path/query is not userinfo), then take the
            // text after the LAST '@' of the authority (userinfo may hold '@').
            let end = h.find(['/', '?', '#']).unwrap_or(h.len());
            let auth = &h[..end];
            auth.rsplit_once('@').map_or(auth, |(_, host)| host).to_string()
        };
        let lead = match kind {
            HOWDAH_SSRF_KIND_REBIND => "ssrf rebind via",
            HOWDAH_SSRF_KIND_REDIRECT => "ssrf redirect via",
            _ => "ssrf via",
        };
        let reason = format!(
            "{lead} {}: host={} port={} ip={} class={}",
            clip(scheme),
            bare_host,
            port,
            ip_s,
            class.as_str()
        );
        if let Some(m) = self.excepted(RuleId::Ssrf, script, sha, None) {
            self.note_excepted_sink(RuleId::Ssrf, &m);
            return Action::Allow;
        }
        let action = self.observed_action(mode);
        let entry = if self.observe {
            crate::sinks::propose::host_entry(&bare_host).map(|h| format!("[sinks.ssrf] allow_hosts = ['{h}']"))
        } else {
            None
        };
        let reason = self.proposed(RuleId::Ssrf, reason, entry, script);
        self.sink_log = Some(self.sink_record(RuleId::Ssrf, action, reason, script));
        action
    }

    /// A host too long to resolve (>256 bytes; DNS max is 253) is never
    /// legitimate and can hide a zero-padded numeric IP, so it is treated as
    /// suspicious per the effective mode. The host bytes are never logged.
    fn sink_ssrf_oversize(&mut self, script: Option<&str>, sha: Option<&[u8; 32]>) -> Action {
        self.sink_ssrf_oversize_kind(HOWDAH_SSRF_KIND_RANGE, script, sha)
    }

    /// [`Ctx::sink_ssrf_oversize`] for an SSRF event `kind`: the same verdict,
    /// governed by the kind's own mode (a redirect hop with an oversize host is
    /// judged by `redirect`, not by the range `mode`).
    fn sink_ssrf_oversize_kind(&mut self, kind: i32, script: Option<&str>, sha: Option<&[u8; 32]>) -> Action {
        let mode = match kind {
            HOWDAH_SSRF_KIND_REBIND => self.config.sinks.ssrf_rebind_mode(self.config.mode),
            HOWDAH_SSRF_KIND_REDIRECT => self.config.sinks.ssrf_redirect_mode(self.config.mode),
            _ => self.config.sinks.effective_mode(SinkId::Ssrf, self.config.mode),
        };
        if mode == Mode::Off {
            return Action::Allow;
        }
        if let Some(m) = self.excepted(RuleId::Ssrf, script, sha, None) {
            self.note_excepted_sink(RuleId::Ssrf, &m);
            return Action::Allow;
        }
        let action = self.observed_action(mode);
        let lead = if kind == HOWDAH_SSRF_KIND_REDIRECT { "ssrf redirect" } else { "ssrf" };
        let reason = self.proposed(
            RuleId::Ssrf,
            format!("{lead}: oversize host (>256 bytes) or more than 32 resolved addresses - treated as suspicious"),
            None,
            script,
        );
        self.sink_log = Some(self.sink_record(RuleId::Ssrf, action, reason, script));
        action
    }

    /// Egress-scheme denial (`[sinks.ssrf] scheme`). `via` is `HOWDAH_SSRF_VIA_*`.
    /// Only the scheme CATEGORY is logged, never the URL. `[[exceptions]]`
    /// `rule = "ssrf"` applies; `allow_hosts` does not (it names destinations,
    /// this is a protocol policy).
    fn sink_ssrf_scheme(
        &mut self,
        via: i32,
        url: &[u8],
        script: Option<&str>,
        sha: Option<&[u8; 32]>,
    ) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        let mode = self.config.sinks.ssrf_scheme_mode(self.config.mode);
        if mode == Mode::Off {
            return Action::Allow;
        }
        let (ctx, name) = if via == HOWDAH_SSRF_VIA_CURL {
            (SchemeCtx::Curl, "curl")
        } else {
            (SchemeCtx::Stream, "stream")
        };
        let Some(label) = denied_scheme(url, ctx) else {
            return Action::Allow;
        };
        if let Some(m) = self.excepted(RuleId::Ssrf, script, sha, None) {
            self.note_excepted_sink(RuleId::Ssrf, &m);
            return Action::Allow;
        }
        let action = self.observed_action(mode);
        let reason = self.proposed(
            RuleId::Ssrf,
            format!("ssrf scheme via {name}: scheme={label} is not http/https"),
            None,
            script,
        );
        self.sink_log = Some(self.sink_record(RuleId::Ssrf, action, reason, script));
        action
    }

    /// Record the self-test marker: always a Log event, NEVER a block. A
    /// Standard hit would block in `mode = block`, so clamp Block to Log. Off
    /// (global or per-rule) stays silent. Never masks an already-decided Block.
    fn selftest(&mut self) {
        let hit = crate::limits::selftest_hit();
        let a = decide(Some(&hit), self.config.mode, &self.config.rule_modes);
        // Only when nothing else was flagged: never displace, suppress or
        // downgrade a real detection. A later real hit replaces this line.
        // (Any client can trigger one self_test line per request by sending
        // the marker; low risk, by design.)
        if a == Action::Allow || self.worst != Action::Allow {
            return;
        }
        self.selftest_only = true;
        self.worst = Action::Log;
        self.stash(RuleId::SelfTest, Action::Log, describe(RuleId::SelfTest));
    }

    /// CVE-2026-115560: an upload-progress field value carried `|`. Resolves
    /// the rule's action (excepted/off -> Allow). Anything else means the glue
    /// withholds the event from session; Block additionally refuses at END.
    fn upload_progress_abuse(&mut self) -> Action {
        let hit = crate::limits::upload_progress_abuse_hit();
        self.apply(Some(&hit))
    }

    fn malformed(&mut self) {
        let hit = LimitHit {
            rule: RuleId::MalformedMultipart,
            severity: Severity::Standard,
            detail: String::new(),
        };
        self.apply(Some(&hit));
    }

    fn feed(&mut self, chunk: &[u8]) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        if self.worst == Action::Block {
            return self.worst; // already blocked: stop parsing hostile input
        }
        let Some(state) = self.state.as_mut() else {
            return self.worst; // no request in progress: fail-open
        };
        let res = state.feed(chunk);
        let limits = &self.config.limits;
        let mut hits: Vec<Option<LimitHit>> = Vec::new();
        match &res {
            Ok(events) => {
                for ev in events {
                    hits.push(limits.check(state, ev));
                }
                if events.is_empty() {
                    hits.push(limits.check(state, &Event::PartEnd));
                }
            }
            // Events from a failing call are dropped; check counters anyway.
            Err(_) => hits.push(limits.check(state, &Event::PartEnd)),
        }
        hits.push(limits.check_fed_bytes(state.total_fed_bytes()));
        for h in hits {
            self.apply(h.as_ref());
        }
        if res.is_err() {
            self.malformed();
        }
        self.worst
    }

    fn end(&mut self) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        let truncated = match self.state.as_mut() {
            Some(state) => state.finish().is_err(),
            None => false,
        };
        if truncated {
            self.malformed();
        }
        self.worst
    }

    /// §4.2: arm the byte-stream scanner on the request's real boundary, taken
    /// from `content_type`. A non-multipart type or an absent boundary leaves the
    /// scanner off (fail open; the parsed-event counter still enforces the
    /// structural limits).
    fn scan_post_begin(&mut self, content_type: &[u8], post_max_size: i64, memory_limit: i64) {
        self.post_scan = crate::boundary::extract(content_type).map(|b| MultipartState::new(&b));
        self.post_max_size = post_max_size;
        self.memory_limit = memory_limit;
        self.post_scan_blocked = false;
        self.fcgi_scan = crate::fcgi_smuggle::FcgiScan::new();
        self.fcgi_reported = false;
    }

    /// §4.2: feed `chunk` raw body bytes to the byte-stream scanner and fold any
    /// limit hit into the sticky worst. Mirrors `feed`, but on `self.post_scan`,
    /// so the exact per-part header counts (and, later, byte/estimate checks) run
    /// independently of the parsed-event counter. A feed error is a malformed
    /// body (over-counts, never under-counts).
    fn scan_post(&mut self, chunk: &[u8]) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        // The scanner's return drives the read_post wrapper's EOF: it stops the
        // body ONLY on an unbounded-growth limit (see `rule_stops_the_read`),
        // never for a bounded count limit — even one the scanner detects itself.
        // A bounded body that trips `max_parts`/`max_files` must drain so
        // `deliver_startup_refusal` can answer with a clean 403; truncating it
        // leaves the FastCGI body unread and resets the client.
        if self.post_scan_blocked {
            return Action::Block; // scanner already stopped the body; stay stopped
        }
        let pms = self.post_max_size;
        let Some(state) = self.post_scan.as_mut() else {
            // Not multipart / no boundary: never truncate. Every byte of such a
            // body is eligible for the CVE-2026-129289 framing check.
            self.fcgi_scan.feed(chunk);
            if self.fcgi_scan.hit() {
                self.report_fcgi_smuggle();
            }
            return Action::Allow;
        };
        let res = state.feed(chunk);
        let limits = &self.config.limits;
        let mut hits: Vec<Option<LimitHit>> = Vec::new();
        match &res {
            Ok(events) => {
                for ev in events {
                    hits.push(limits.check(state, ev));
                }
                if events.is_empty() {
                    hits.push(limits.check(state, &Event::PartEnd));
                }
            }
            Err(_) => hits.push(limits.check(state, &Event::PartEnd)),
        }
        hits.push(limits.check_fed_bytes(state.total_fed_bytes()));
        // Gap B (§4.3): bytes actually read vs PHP's effective post_max_size.
        hits.push(limits.check_post_bytes(state.total_fed_bytes(), pms));
        if state.fcgi_smuggle() {
            self.report_fcgi_smuggle();
        }
        // Every hit folds into `worst` (verdict + fail-closed), but only an
        // UNBOUNDED-growth limit stops the body: a bounded one (max_parts, etc.)
        // the scanner also detects must still drain for a clean 403.
        let mut scanner_block = false;
        for h in hits {
            let stops_read = h.as_ref().is_some_and(|x| rule_stops_the_read(x.rule));
            scanner_block |= self.apply(h.as_ref()) == Action::Block && stops_read;
        }
        // A scanner parse error is NOT a block: PHP's rfc1867 accepts shapes this
        // strict scanner rejects (LF-only line endings, header folding, a
        // non-`form-data` disposition, a part with no Content-Disposition), and
        // blocking them would refuse bodies PHP serves. On an error the scanner
        // just stops advancing — its high-water counts so far still hold and the
        // independent parsed-event counter remains the floor (over-count, never
        // under-count; §4.2). `MalformedMultipart` is deliberately not raised.
        // §4.5: the buffered non-file bytes may have grown; re-check the estimate.
        scanner_block |= self.apply_memory_estimate() == Action::Block;
        if scanner_block {
            self.post_scan_blocked = true;
        }
        if self.post_scan_blocked {
            Action::Block
        } else {
            Action::Allow
        }
    }

    /// CVE-2026-129289: fold the `fastcgi_smuggle` hit once per request. It never
    /// stops the read (see `rule_stops_the_read`); the verdict is delivered at the
    /// end through the existing refusal path.
    fn report_fcgi_smuggle(&mut self) {
        if !self.fcgi_reported {
            self.fcgi_reported = true;
            let h = crate::limits::fastcgi_smuggle_hit();
            self.apply(Some(&h));
        }
    }

    /// §4.5: fold the parse-memory estimate (summed nesting levels from the input
    /// paths + buffered non-file field bytes from the byte scanner) against the
    /// live-`memory_limit` ceiling. Called whenever either input grows.
    fn apply_memory_estimate(&mut self) -> Action {
        let levels = self.input.total_levels();
        let nonfile = self.post_scan.as_ref().map(|s| s.total_nonfile_bytes()).unwrap_or(0);
        let hit = self.config.limits.check_memory_estimate(levels, nonfile, self.memory_limit);
        self.apply(hit.as_ref())
    }

    /// One already-parsed multipart part (the PHP glue's `FORMDATA` /
    /// `FILE_START`). Counting happens in `MultipartState::note_part` and does
    /// not depend on any byte parsing, so part data can never suppress it.
    fn part(&mut self, kind: i32, name_len: usize, filename_len: usize) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        if self.worst == Action::Block {
            return self.worst; // already blocked: every further part is refused
        }
        let Some(state) = self.state.as_mut() else {
            return self.worst; // no request in progress: fail-open
        };
        let filename = (kind == HOWDAH_PART_FILE).then_some(filename_len);
        state.note_part(name_len, filename);
        let hit = self.config.limits.check(state, &Event::PartStart);
        self.apply(hit.as_ref());
        self.worst
    }

    /// `len` bytes of part data (a `FORMDATA` value or a `FILE_DATA` chunk).
    fn part_data(&mut self, len: usize) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        if self.worst == Action::Block {
            return self.worst;
        }
        let Some(state) = self.state.as_mut() else {
            return self.worst;
        };
        state.note_data(len as u64);
        let hit = self.config.limits.check(state, &Event::PartData { len: len as u64 });
        self.apply(hit.as_ref());
        self.worst
    }

    fn input_var(&mut self, name: &[u8]) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        self.input.note_var(name);
        let hit = self.config.limits.check_input(&self.input);
        self.apply(hit.as_ref());
        self.apply_memory_estimate(); // §4.5: nesting levels just grew
        self.worst
    }

    /// Feed one multipart FORMDATA/FILE_START name into the gap-C nesting budget
    /// (the part is already counted by `MultipartState`; this only adds its
    /// array levels). The name is inspected for `[` depth, never logged.
    fn note_name(&mut self, name: &[u8], is_file: bool) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        self.input.note_name(name, is_file);
        let hit = self.config.limits.check_input(&self.input);
        self.apply(hit.as_ref());
        self.apply_memory_estimate(); // §4.5: nesting levels just grew
        self.worst
    }

    fn request_header(&mut self, name_len: usize, value_len: usize) -> Action {
        #[cfg(test)]
        if tests::FORCE_PANIC.with(|f| f.get()) {
            panic!("injected test panic");
        }
        self.input.note_header(name_len, value_len);
        let hit = self.config.limits.check_input(&self.input);
        self.apply(hit.as_ref());
        self.worst
    }

    fn panic_note(&mut self) {
        // Best effort; must not itself unwind out of the boundary.
        // Do not clobber an already-stashed real Log/Block line.
        if self.log.is_some() {
            return;
        }
        let _ = catch_unwind(AssertUnwindSafe(|| {
            self.stash(RuleId::SelfTest, Action::Log, "internal panic caught at FFI boundary; failed open");
        }));
    }
}

/// Must never unwind: the stderr write ignores errors (`eprintln!` would panic
/// on EIO/EPIPE) and the whole body is itself guarded.
///
/// # Safety
/// `ctx` must be NULL or a live howdah_ctx.
unsafe fn report_panic(ctx: *mut howdah_ctx) {
    use std::io::Write;
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _ = writeln!(
            std::io::stderr(),
            "howdah: panic caught at FFI boundary; failing open (Allow)"
        );
        if !ctx.is_null() {
            (*ctx).panic_note();
        }
    }));
}

/// Create a context from TOML config. Invalid, non-UTF-8 or NULL config falls
/// back to safe defaults. Never returns NULL (barring allocation failure).
/// Caller owns the result; release with `howdah_free`.
///
/// # Safety
/// `toml` must be NULL or valid for `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_init(toml: *const c_char, len: usize) -> *mut howdah_ctx {
    let cfg = catch_unwind(AssertUnwindSafe(|| {
        if toml.is_null() {
            return Config::safe_defaults();
        }
        let s = copy_str(toml, len);
        Config::from_toml(&s).unwrap_or_else(|_| Config::safe_defaults())
    }))
    .unwrap_or_else(|_| Config::safe_defaults());
    let ctx = catch_unwind(AssertUnwindSafe(|| howdah_ctx::new(cfg)))
        .unwrap_or_else(|_| howdah_ctx::new(Config::safe_defaults()));
    Box::into_raw(Box::new(ctx))
}

/// Begin a new request: resets state, new request id, copies `meta`.
///
/// # Safety
/// `ctx` NULL or live; `boundary` NULL or valid for `len` bytes; `meta` NULL
/// or a valid RequestMeta whose pointers are each NULL or valid for their len.
#[no_mangle]
pub unsafe extern "C" fn howdah_request_begin(
    ctx: *mut howdah_ctx,
    boundary: *const c_char,
    len: usize,
    meta: *const RequestMeta,
) {
    if ctx.is_null() {
        return;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let c = &mut *ctx;
        let b = if boundary.is_null() || len == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(boundary as *const u8, len).to_vec()
        };
        c.state = Some(MultipartState::new(&b));
        c.post_scan = None; // set by howdah_scan_post_begin once the boundary is known
        c.fcgi_scan = crate::fcgi_smuggle::FcgiScan::new();
        c.fcgi_reported = false;
        c.post_max_size = 0;
        c.memory_limit = -1;
        c.request_id = new_request_id();
        c.worst = Action::Allow;
        c.log = None;
        c.selftest_only = false;
        c.input = InputState::new();
        c.inspect_values = 0;
        c.inspect_bytes = 0;
        c.encoding_log = None;
        c.sink_log = None;
        c.sink_log_extra = None;
        c.forget_inputs();
        c.sink_script_rec = None;
        c.env_logged = 0;
        c.meta = match meta.as_ref() {
            Some(m) => Meta {
                client_ip: copy_str(m.client_ip, m.client_ip_len),
                method: copy_str(m.method, m.method_len),
                uri: copy_str(m.uri, m.uri_len),
            },
            None => Meta::default(),
        };
    }));
    if r.is_err() {
        report_panic(ctx);
    }
}

/// Feed a body chunk; returns the most severe action so far this request
/// (0 Allow, 1 Log, 2 Block). Panic or NULL ctx returns 0.
///
/// # Safety
/// `ctx` NULL or live; `chunk` NULL or valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_feed(ctx: *mut howdah_ctx, chunk: *const c_char, len: usize) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let data: &[u8] = if chunk.is_null() || len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(chunk as *const u8, len)
        };
        code((*ctx).feed(data))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// §4.2: arm the byte-stream scanner from the request's `Content-Type` (the real
/// boundary is extracted here). Call once per request before `howdah_scan_post`,
/// when the SAPI reports a `multipart/form-data` body. A non-multipart type or an
/// absent boundary leaves the scanner off. NULL ctx / panic is a no-op.
///
/// `post_max_size` and `memory_limit` are PHP's effective INI values for this
/// request in bytes (`post_max_size <= 0` = unlimited → gap B off;
/// `memory_limit = -1` = no limit → §4.5 fallback ceiling).
///
/// # Safety
/// `ctx` NULL or live; `content_type` NULL or valid for `ct_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_scan_post_begin(
    ctx: *mut howdah_ctx,
    content_type: *const c_char,
    ct_len: usize,
    post_max_size: i64,
    memory_limit: i64,
) {
    if ctx.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let ct: &[u8] = if content_type.is_null() || ct_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(content_type as *const u8, ct_len)
        };
        (*ctx).scan_post_begin(ct, post_max_size, memory_limit);
    }));
}

/// §4.2: feed `len` raw body bytes (as the `read_post` wrapper reads them) to the
/// byte-stream scanner. Returns the most severe action so far (0 Allow / 1 Log /
/// 2 Block); `Block` tells the wrapper to stop reading. The bytes are scanned for
/// framing only, never logged. NULL ctx, a scanner that was never armed, or a
/// panic returns 0 (fail open).
///
/// # Safety
/// `ctx` NULL or live; `buf` NULL or valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_scan_post(ctx: *mut howdah_ctx, buf: *const c_char, len: usize) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let data: &[u8] = if buf.is_null() || len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(buf as *const u8, len)
        };
        code((*ctx).scan_post(data))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Signal end of body: detects a truncated body (MalformedMultipart) and
/// returns the final action code. Panic or NULL ctx returns 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_request_end(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| code((*ctx).end())));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Report one already-parsed multipart part: `kind` is `HOWDAH_PART_FIELD` or
/// `HOWDAH_PART_FILE`; `name_len` is the form field name's byte length and
/// `filename_len` the upload filename's (ignored for a field). This is how the
/// PHP glue reports parts: PHP hands it parsed events, never request bytes, so
/// nothing in the part data can influence the count. Returns the most severe
/// action so far (0 Allow, 1 Log, 2 Block); `Block` for a part means the
/// caller must not let PHP allocate it. Panic or NULL ctx returns 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_part(
    ctx: *mut howdah_ctx,
    kind: i32,
    name_len: usize,
    filename_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| code((*ctx).part(kind, name_len, filename_len))));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Report `len` bytes of data for the current part (a field value or one file
/// chunk). Only the length is used, so the bytes are not passed. Returns the
/// most severe action so far. Panic or NULL ctx returns 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_part_data(ctx: *mut howdah_ctx, len: usize) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| code((*ctx).part_data(len))));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Record one request variable name (GET/POST/COOKIE key) and run the
/// input-shape checks. The name is inspected, never logged. Returns the most
/// severe action so far this request (0 Allow, 1 Log, 2 Block). Panic or NULL
/// ctx returns 0.
///
/// # Safety
/// `ctx` NULL or live; `name` NULL or valid for `name_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_input_var(ctx: *mut howdah_ctx, name: *const c_char, name_len: usize) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let bytes: &[u8] = if name.is_null() || name_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(name as *const u8, name_len)
        };
        code((*ctx).input_var(bytes))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Feed one multipart FORMDATA/FILE_START name into the gap-C nesting budget
/// (§4.4). `is_file` is non-zero for a FILE_START name (weighted higher). The
/// part itself is counted by `howdah_part`; this only adds its array levels. The
/// name is inspected for `[` depth, never logged. Returns the most severe action
/// so far (0 Allow, 1 Log, 2 Block). Panic or NULL ctx returns 0.
///
/// # Safety
/// `ctx` NULL or live; `name` NULL or valid for `name_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_note_name(
    ctx: *mut howdah_ctx,
    name: *const c_char,
    name_len: usize,
    is_file: i32,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let bytes: &[u8] = if name.is_null() || name_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(name as *const u8, name_len)
        };
        code((*ctx).note_name(bytes, is_file != 0))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Inspect one request value (Layer 2). `source` is a `HOWDAH_SRC_*` code.
/// The value is scanned binary-safe and NEVER logged; the log carries only the
/// class, source and (truncated) variable name. Resolved against the
/// independent `[inspect]` mode, so a global `block` never arms blocking here.
/// Returns the action for this value (0 Allow, 1 Log, 2 Block); it never drops
/// the variable. NULL ctx, unknown source or panic returns 0.
///
/// `HOWDAH_SRC_QUERY` is different: `val` is the raw query string, `name` is
/// ignored, and the check is the php-cgi argument-injection rule, whose mode is
/// `[inspect] cgi_arg` (default `block`, independent of the global mode and of
/// `[inspect] mode`) and which is exempt from the per-request scan budgets.
///
/// # Safety
/// `ctx` NULL or live; `name`/`val` NULL or valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn howdah_inspect_value(
    ctx: *mut howdah_ctx,
    source: i32,
    name: *const c_char,
    name_len: usize,
    val: *const c_char,
    val_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    // `None` is the raw query string (the php-cgi argument-injection rule); the
    // rest are the budgeted per-variable scans.
    let src = match source {
        HOWDAH_SRC_GET => Some(Source::Get),
        HOWDAH_SRC_POST => Some(Source::Post),
        HOWDAH_SRC_COOKIE => Some(Source::Cookie),
        HOWDAH_SRC_PATH => Some(Source::Path),
        HOWDAH_SRC_HEADER => Some(Source::Header),
        HOWDAH_SRC_QUERY => None,
        _ => return HOWDAH_ALLOW,
    };
    let r = catch_unwind(AssertUnwindSafe(|| {
        let n: &[u8] = if name.is_null() || name_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(name as *const u8, name_len)
        };
        let v: &[u8] = if val.is_null() || val_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(val as *const u8, val_len)
        };
        // Input-to-sink correlation remembers the value first; it does not
        // depend on `[inspect]` being enabled or on the scan budgets.
        if let Some(s) = src {
            (*ctx).remember_input(s, v);
        }
        code(match src {
            Some(s) => (*ctx).inspect_value(s, n, v),
            None => (*ctx).inspect_query(v),
        })
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// The active checks that see input variables only through PHP's input filter, by
/// the name a warning can use. Rust-only, not part of the C ABI: for the glue's
/// startup check that the filter is still in place.
///
/// # Safety
/// `ctx` NULL or live.
pub unsafe fn howdah_input_checks(ctx: *const howdah_ctx) -> Vec<&'static str> {
    if ctx.is_null() {
        return Vec::new();
    }
    let config = &(*ctx).config;
    let any_on = |rules: &[RuleId]| {
        rules.iter().any(|&rule| {
            let hit = LimitHit { rule, severity: rule.severity(), detail: String::new() };
            decide(Some(&hit), config.mode, &config.rule_modes) != Action::Allow
        })
    };
    let ins = &config.inspect;
    let inspects = ins.effective_mode(config.mode) != Mode::Off
        && (ins.sqli || ins.traversal || ins.cmdi || ins.encoding_on(config.mode));
    let limits = [RuleId::MaxInputVars, RuleId::MaxInputNestingDepth, RuleId::MaxInputKeyBytes, RuleId::NestingBudget];
    let headers = [RuleId::MaxRequestHeaders, RuleId::MaxRequestHeaderBytes];
    [
        (any_on(&limits), "the input-variable limits"),
        (any_on(&headers), "the request-header limits"),
        (inspects, "[inspect]"),
        ((*ctx).correlate_mode != Mode::Off, "input_reaches_sink"),
        ((*ctx).sql_mode != Mode::Off, "sql_injection_at_query"),
    ]
    .into_iter()
    .filter_map(|(on, name)| on.then_some(name))
    .collect()
}

/// What `input_encoding` checks against, or `None` when it is off. Rust-only, not
/// part of the C ABI: for the glue's startup decision and phpinfo.
///
/// # Safety
/// `ctx` NULL or live.
pub unsafe fn howdah_encoding_charset(ctx: *const howdah_ctx) -> Option<CharsetSetting> {
    if ctx.is_null() {
        return None;
    }
    let c = &*ctx;
    c.encoding_on.then_some(c.config.inspect.charset)
}

/// Tell the core PHP's `default_charset` (empty when unset), which
/// `[inspect] charset = "auto"` follows. It can differ per request, so the glue
/// calls this at each request's start. NULL ctx or panic is a no-op.
///
/// # Safety
/// `ctx` NULL or live; `name` NULL or valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_set_default_charset(ctx: *mut howdah_ctx, name: *const c_char, len: usize) {
    if ctx.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let name: &[u8] = if name.is_null() { &[] } else { std::slice::from_raw_parts(name as *const u8, len) };
        let c = &mut *ctx;
        c.charset = c.config.inspect.charset.resolve(name);
    }));
}

/// `input_encoding` for the path of `uri` (the client's request URI): it is
/// percent-decoded, and the query string is left out. A path is invalid only when it
/// is in UTF-8 too, which browsers use whatever the site's charset is. The event's
/// `uri` is this path, still encoded. Log only; the line comes
/// from `howdah_take_encoding_log_line`. NULL ctx or `uri`, or a panic, is a
/// no-op.
///
/// # Safety
/// `ctx` NULL or live; `uri` NULL or valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_inspect_path_encoding(ctx: *mut howdah_ctx, uri: *const c_char, len: usize) {
    if ctx.is_null() || uri.is_null() {
        return;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        (*ctx).inspect_path_encoding(std::slice::from_raw_parts(uri as *const u8, len));
    }));
    if r.is_err() {
        report_panic(ctx);
    }
}

/// Take this request's `input_encoding` line, or NULL if none. At most one per
/// request, separate from `howdah_take_log_line`. Caller owns the string; free
/// with `howdah_free_str`.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_take_encoding_log_line(ctx: *mut howdah_ctx) -> *mut c_char {
    if ctx.is_null() {
        return std::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let line = (*ctx).encoding_log.take();
        line.and_then(|(_, s)| CString::new(s).ok()).map_or(std::ptr::null_mut(), CString::into_raw)
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Record one request header by LENGTHS ONLY (names and values never cross the
/// ABI) and run the header count/size checks. Returns the most severe action so
/// far this request (0 Allow, 1 Log, 2 Block). Panic or NULL ctx returns 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_request_header(ctx: *mut howdah_ctx, name_len: usize, value_len: usize) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| code((*ctx).request_header(name_len, value_len))));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Take the pending JSON log line (single line, no newline), or NULL if none.
/// Caller owns the string; free with `howdah_free_str`.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_take_log_line(ctx: *mut howdah_ctx) -> *mut c_char {
    if ctx.is_null() {
        return std::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| match (*ctx).log.take() {
        Some(s) => CString::new(s.replace('\0', ""))
            .map(|c| c.into_raw())
            .unwrap_or(std::ptr::null_mut()),
        None => std::ptr::null_mut(),
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Layer-3 sink check: `sink` is a `HOWDAH_SINK_*` id, `name` the guarded
/// function/construct, `arg` the sink argument (binary-safe; scanned, never
/// logged). Returns 0 Allow / 1 Log / 2 Block. NULL ctx, unknown sink or panic
/// returns 0 (fail-open: a sink-check bug must never neutralize a legitimate
/// call). A hit is retrievable with `howdah_take_sink_log_line`.
///
/// # Safety
/// `ctx` NULL or live; `name`/`arg` NULL or valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_check(
    ctx: *mut howdah_ctx,
    sink: i32,
    name: *const c_char,
    name_len: usize,
    arg: *const c_char,
    arg_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let id = match sink {
        HOWDAH_SINK_COMMAND_EXEC | HOWDAH_SINK_COMMAND_ARGV => SinkId::CommandExec,
        HOWDAH_SINK_INCLUDE => SinkId::Include,
        HOWDAH_SINK_EVAL => SinkId::Eval,
        HOWDAH_SINK_UNSERIALIZE => SinkId::Unserialize,
        HOWDAH_SINK_PHAR => SinkId::Phar,
        HOWDAH_SINK_PREG_EVAL => SinkId::PregEval,
        HOWDAH_SINK_CREATE_FUNCTION => SinkId::CreateFunction,
        HOWDAH_SINK_ASSERT => SinkId::Assert,
        HOWDAH_SINK_CALLBACK => SinkId::Callback,
        HOWDAH_SINK_XML => SinkId::Xml,
        HOWDAH_SINK_TLS => SinkId::Tls,
        HOWDAH_SINK_SCHEME_CASE => SinkId::SchemeCase,
        HOWDAH_SINK_MYSQL_ESCAPE => SinkId::MysqlEscape,
        HOWDAH_SINK_PHAR_SIG => SinkId::PharSig,
        _ => return HOWDAH_ALLOW,
    };
    let r = catch_unwind(AssertUnwindSafe(|| {
        let n: &[u8] = if name.is_null() || name_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(name as *const u8, name_len)
        };
        let a: &[u8] = if arg.is_null() || arg_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(arg as *const u8, arg_len)
        };
        if sink == HOWDAH_SINK_COMMAND_ARGV {
            return code((*ctx).sink_check_argv(n, a, None, None));
        }
        code((*ctx).sink_check(id, n, a, None, None))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// 1 iff the given Layer-4 facet (`HOWDAH_BEHAVIOR_*`) is armed; NULL ctx,
/// unknown facet or panic is 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_behavior_armed(ctx: *mut howdah_ctx, facet: i32) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        let b = &c.config.behavior;
        if b.effective_mode(c.config.mode) == Mode::Off {
            return 0;
        }
        let scoped = b.observe || !b.deny_exec_dirs.is_empty();
        i32::from(match facet {
            HOWDAH_BEHAVIOR_EXEC_DIR => !b.deny_exec_dirs.is_empty(),
            HOWDAH_BEHAVIOR_BINARY => scoped || !b.allow_exec_binaries.is_empty(),
            HOWDAH_BEHAVIOR_EGRESS => scoped || !b.allow_egress_hosts.is_empty(),
            HOWDAH_BEHAVIOR_PHP_WRITE => b.deny_php_writes,
            HOWDAH_BEHAVIOR_UPLOAD_WRITE => b.upload_write != Mode::Off,
            HOWDAH_BEHAVIOR_DELETE => b.delete_guard != Mode::Off,
            HOWDAH_BEHAVIOR_SECRET_READ => b.secret_read != Mode::Off,
            HOWDAH_BEHAVIOR_RISKY_ENV => b.risky_env != Mode::Off,
            _ => false,
        })
    }))
    .unwrap_or(0)
}

/// 1 iff the behavior egress facet is armed (for the widened SSRF hook).
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_behavior_egress_active(ctx: *mut howdah_ctx) -> i32 {
    howdah_behavior_armed(ctx, HOWDAH_BEHAVIOR_EGRESS)
}

/// Layer-4: script about to execute at realpath `path`. 0/1/2; fail-open.
///
/// # Safety
/// `ctx` NULL or live; `path` NULL or valid for `path_len`.
#[no_mangle]
pub unsafe extern "C" fn howdah_behavior_check_exec_dir(
    ctx: *mut howdah_ctx,
    path: *const c_char,
    path_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let p = copy_str(path, path_len);
        code((*ctx).behavior_check(|cfg| crate::behavior::exec_dir_hit(&p, cfg), None, None))
    }))
    .unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Layer-4: caller spawning program `prog`. 0/1/2; fail-open.
///
/// # Safety
/// `ctx` NULL or live; pointers NULL or valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn howdah_behavior_check_binary(
    ctx: *mut howdah_ctx,
    caller: *const c_char,
    caller_len: usize,
    prog: *const c_char,
    prog_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = copy_str(caller, caller_len);
        let p = copy_str(prog, prog_len);
        code((*ctx).behavior_check(|cfg| crate::behavior::binary_hit(&c, &p, cfg), None, None))
    }))
    .unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Layer-4: caller connecting out to `host`. 0/1/2; fail-open.
///
/// # Safety
/// `ctx` NULL or live; pointers NULL or valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn howdah_behavior_check_egress(
    ctx: *mut howdah_ctx,
    caller: *const c_char,
    caller_len: usize,
    host: *const c_char,
    host_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = copy_str(caller, caller_len);
        let h = copy_str(host, host_len);
        code((*ctx).behavior_check(|cfg| crate::behavior::egress_hit(&c, &h, cfg), None, None))
    }))
    .unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Layer-4: caller opening `target`; `is_write_mode` non-zero for write modes.
/// 0/1/2; fail-open.
///
/// # Safety
/// `ctx` NULL or live; pointers NULL or valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn howdah_behavior_check_php_write(
    ctx: *mut howdah_ctx,
    caller: *const c_char,
    caller_len: usize,
    target: *const c_char,
    target_len: usize,
    is_write_mode: i32,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = copy_str(caller, caller_len);
        let t = copy_str(target, target_len);
        let op = crate::behavior::WriteOp::from_code(is_write_mode);
        let org = crate::behavior::Origin { file: &c, line: 0 };
        code((*ctx).behavior_check(|cfg| crate::behavior::php_write_hit(org, &t, op, cfg), None, None))
    }))
    .unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// 1 iff SSRF guarding is armed (effective mode != off); NULL ctx or panic is
/// 0. Never stashes a log line. Lets the shim skip DNS work when disarmed.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_ssrf_armed(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        i32::from(c.config.sinks.effective_mode(SinkId::Ssrf, c.config.mode) != Mode::Off)
    }))
    .unwrap_or(0)
}

/// Random-access read callback for `howdah_phar_sig_classify`: fill `buf[..len]`
/// from absolute offset `off`; 1 on a full read, 0 otherwise.
pub type howdah_phar_read_t = Option<unsafe extern "C" fn(*mut c_void, u64, *mut u8, usize) -> i32>;

/// Classify the signature type a phar archive declares (CVE-2026-128090): 0 an
/// OpenSSL type, 1 a keyless digest (downgrade candidate), 2 indeterminate
/// (compressed, unreadable or not a phar). Only reads through `read`; never
/// verifies or executes anything. NULL `read` or a panic is 2.
///
/// # Safety
/// `read` must be safe to call with `ctx` for any in-range offset/len.
#[no_mangle]
pub unsafe extern "C" fn howdah_phar_sig_classify(size: u64, read: howdah_phar_read_t, ctx: *mut c_void) -> i32 {
    let Some(read) = read else { return 2 };
    catch_unwind(AssertUnwindSafe(|| {
        let mut rd = |off: u64, buf: &mut [u8]| read(ctx, off, buf.as_mut_ptr(), buf.len()) == 1;
        match crate::sinks::phar_sig::classify(size, &mut rd) {
            crate::sinks::phar_sig::PharSig::OpenSsl(_) => 0,
            crate::sinks::phar_sig::PharSig::Keyless(_) => 1,
            crate::sinks::phar_sig::PharSig::Indeterminate => 2,
        }
    }))
    .unwrap_or(2)
}

/// `[sinks.scheme_case]` mode for the stream-wrapper proxy: 0 off, 1 detect
/// (log only, PHP still goes plaintext), 2 fix (lowercase the scheme). NULL ctx
/// or panic is 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_scheme_case_mode(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        match c.config.sinks.scheme_case_mode(c.config.mode) {
            crate::config::SchemeCaseMode::Off => 0,
            crate::config::SchemeCaseMode::Detect => 1,
            crate::config::SchemeCaseMode::Fix => 2,
        }
    }))
    .unwrap_or(0)
}

/// Length of the scheme token if `url` is a mixed-case `https://`/`ftps://`
/// URL (so the caller lowercases that many leading bytes of a COPY), else 0.
/// Pure; NULL url is 0.
///
/// # Safety
/// `url` NULL or valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_scheme_case_len(url: *const c_char, len: usize) -> usize {
    if url.is_null() || len == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        crate::sinks::scheme::mixed_case_tls_scheme_len(std::slice::from_raw_parts(url as *const u8, len))
    }))
    .unwrap_or(0)
}

/// `[sinks.mysql_escape]` mode for the shim: 0 off, 1 detect (log only), 2 fix.
/// NULL ctx or panic is 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_mysql_escape_mode(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        match c.config.sinks.mysql_escape_mode(c.config.mode) {
            crate::config::MysqlEscapeMode::Off => 0,
            crate::config::MysqlEscapeMode::Detect => 1,
            crate::config::MysqlEscapeMode::Fix => 2,
        }
    }))
    .unwrap_or(0)
}

/// 1 iff `s` holds a gb18030 lead byte that starts no valid 2 or 4 byte
/// character. Pure; NULL is 0. A panic is 1: the caller then takes the
/// corrected path, which is also right for well-formed text.
///
/// # Safety
/// `s` NULL or valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_gb18030_stray_lead(s: *const c_char, len: usize) -> i32 {
    if s.is_null() || len == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        i32::from(crate::sinks::gb18030::has_stray_lead(std::slice::from_raw_parts(s as *const u8, len)))
    }))
    .unwrap_or(1)
}

/// 1 iff the given sink (`HOWDAH_SINK_*`) is armed (effective mode != off);
/// NULL ctx, unknown sink or panic is 0. Never stashes a log line. Used by the
/// glue to decide, once per process, whether to install the phar/ssrf hooks.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_armed(ctx: *mut howdah_ctx, sink: i32) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    let id = match sink {
        HOWDAH_SINK_COMMAND_EXEC | HOWDAH_SINK_COMMAND_ARGV => SinkId::CommandExec,
        HOWDAH_SINK_INCLUDE => SinkId::Include,
        HOWDAH_SINK_EVAL => SinkId::Eval,
        HOWDAH_SINK_UNSERIALIZE => SinkId::Unserialize,
        HOWDAH_SINK_PHAR => SinkId::Phar,
        HOWDAH_SINK_SSRF => SinkId::Ssrf,
        HOWDAH_SINK_MAIL => SinkId::Mail,
        HOWDAH_SINK_PREG_EVAL => SinkId::PregEval,
        HOWDAH_SINK_CREATE_FUNCTION => SinkId::CreateFunction,
        HOWDAH_SINK_ASSERT => SinkId::Assert,
        HOWDAH_SINK_CALLBACK => SinkId::Callback,
        HOWDAH_SINK_XML => SinkId::Xml,
        HOWDAH_SINK_TLS => SinkId::Tls,
        HOWDAH_SINK_SCHEME_CASE => SinkId::SchemeCase,
        HOWDAH_SINK_MYSQL_ESCAPE => SinkId::MysqlEscape,
        HOWDAH_SINK_PHAR_SIG => SinkId::PharSig,
        _ => return 0,
    };
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        i32::from(c.config.sinks.effective_mode(id, c.config.mode) != Mode::Off)
    }))
    .unwrap_or(0)
}

/// SSRF decision for one intercepted outbound call. `ips` points to
/// `ips_count` fixed 17-byte records `[family (4|6)][16 address bytes]` (a v4
/// uses the first 4). Returns 0 Allow / 1 Log / 2 Block; NULL ctx, malformed
/// input or panic is 0 (fail-open). The log line carries scheme/host/port/
/// matched-ip/class only (in `reason`), never userinfo/path/query.
///
/// # Safety
/// `ctx` NULL or live; each pointer NULL or valid for its length (`ips`: 17 *
/// `ips_count` bytes).
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_check_ssrf(
    ctx: *mut howdah_ctx,
    scheme: *const c_char,
    scheme_len: usize,
    host: *const c_char,
    host_len: usize,
    port: u16,
    ips: *const u8,
    ips_count: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let sl = |p: *const c_char, n: usize| -> &[u8] {
            if p.is_null() || n == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(p as *const u8, n)
            }
        };
        let recs: &[u8] = if ips.is_null() || ips_count == 0 {
            &[]
        } else {
            match ips_count.checked_mul(17) {
                Some(total) if total <= (1 << 24) => std::slice::from_raw_parts(ips, total),
                _ => return HOWDAH_ALLOW,
            }
        };
        code((*ctx).sink_check_ssrf(sl(scheme, scheme_len), sl(host, host_len), port, recs, None, None))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// SSRF parse seam: parse the target of an intercepted outbound call so the C
/// shim never parses URLs itself. `scheme_required != 0` selects
/// `HostForm::SchemeRequired` (URL-only sinks), else `BareHostOk` (fsockopen,
/// curl); `scheme_required == 2` is `SchemeRequired` for a redirect `Location`
/// value, where a leading `//` (scheme-relative) is read as `http://` and a
/// plain relative reference is a skip. Returns 2 when the host parsed but is longer than `out_host_cap`
/// (suspicious: nothing is written; call `howdah_sink_ssrf_oversize`). Returns 1 ("act") after writing the clean host (no userinfo/brackets/
/// port, lowercased) to `out_host`, its length to `*out_host_len` and the port
/// (0 if none) to `*out_port`. Returns 0 ("skip") for a non-network target
/// (local path, `unix://`, no scheme when required), any NULL argument, or a
/// panic: fail-open, the call is chained. Return codes: 0 = skip (not a network
/// target), 1 = host written, 2 = oversize (host longer than the buffer; the
/// caller treats it as suspicious via `howdah_sink_ssrf_oversize`).
///
/// # Safety
/// `input` NULL or valid for `input_len` bytes; `out_host` NULL or writable for
/// `out_host_cap` bytes; `out_host_len` / `out_port` NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn howdah_ssrf_prepare(
    input: *const u8,
    input_len: usize,
    scheme_required: i32,
    out_host: *mut u8,
    out_host_cap: usize,
    out_host_len: *mut usize,
    out_port: *mut u16,
) -> i32 {
    if input.is_null() || out_host.is_null() || out_host_len.is_null() || out_port.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let form = if scheme_required != 0 { HostForm::SchemeRequired } else { HostForm::BareHostOk };
        let raw = std::slice::from_raw_parts(input, input_len);
        // 2 = a redirect `Location` value: an absolute URL or a scheme-relative
        // `//host/..` (which libcurl resolves against the current scheme). A plain
        // relative reference stays on the same host: not a new target.
        let scheme_relative;
        let raw = if scheme_required == 2 && raw.trim_ascii_start().starts_with(b"//") {
            scheme_relative = [b"http:".as_slice(), raw.trim_ascii_start()].concat();
            &scheme_relative[..]
        } else {
            raw
        };
        let Some(h) = parse_host(raw, form) else {
            return 0;
        };
        if h.suspicious {
            return 2; // NUL in the authority: ambiguous host, treat as suspicious
        }
        if h.name.len() > out_host_cap {
            return 2; // oversize: suspicious, see howdah_sink_ssrf_oversize
        }
        std::ptr::copy_nonoverlapping(h.name.as_ptr(), out_host, h.name.len());
        *out_host_len = h.name.len();
        *out_port = h.port.unwrap_or(0);
        1
    }))
    .unwrap_or(0)
}

/// Verdict for an oversize (>cap) SSRF host, called when `howdah_ssrf_prepare`
/// returned 2. 0 Allow (off) / 1 Log / 2 Block per the effective SSRF mode;
/// stashes a log line with no host bytes. NULL ctx or panic is 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_ssrf_oversize(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| code((*ctx).sink_ssrf_oversize(None, None))));
    r.unwrap_or(HOWDAH_ALLOW)
}

/// Take the pending sink log line, or NULL if none. Same ownership contract as
/// `howdah_take_log_line`; free with `howdah_free_str`. One sink call can
/// leave two lines (the sink's own event and `input_reaches_sink`): call
/// until NULL.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_take_sink_log_line(ctx: *mut howdah_ctx) -> *mut c_char {
    if ctx.is_null() {
        return std::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        (*ctx).sink_script_rec = None;
        match (*ctx).sink_log.take().or_else(|| (*ctx).sink_log_extra.take()) {
            Some(s) => CString::new(s.replace('\0', ""))
                .map(|c| c.into_raw())
                .unwrap_or(std::ptr::null_mut()),
            None => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Report that the request carried the self-test marker (see
/// `limits::SELFTEST_FIELD`): stashes one `self_test` Log line, never a block.
/// Returns the resulting action code (Log=1; 0 if Howdah is off, the ctx is
/// NULL or a panic occurred; 2 if the request was already blocked).
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_selftest(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        (*ctx).selftest();
        code((*ctx).worst)
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        code((*ctx).worst)
    })
}

/// CVE-2026-115560: report that the session.upload_progress field value held a
/// serializer-breaking byte. Returns HOWDAH_ALLOW when the rule is off or
/// excepted (the glue chains the event normally), otherwise HOWDAH_LOG (the glue
/// withholds the event from session) or HOWDAH_BLOCK (withhold and refuse).
/// The value is never passed to the core. Panic or NULL ctx returns 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_upload_progress_abuse(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| code((*ctx).upload_progress_abuse())));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Free a string from `howdah_take_log_line`. NULL is a no-op.
///
/// # Safety
/// `s` must be NULL or a pointer returned by `howdah_take_log_line`, freed once.
#[no_mangle]
pub unsafe extern "C" fn howdah_free_str(s: *mut c_char) {
    if !s.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(CString::from_raw(s))));
    }
}

/// Free a context. NULL is a no-op.
///
/// # Safety
/// `ctx` must be NULL or from `howdah_init`, freed once.
#[no_mangle]
pub unsafe extern "C" fn howdah_free(ctx: *mut howdah_ctx) {
    if !ctx.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(Box::from_raw(ctx))));
    }
}

/// 1 iff Layer 2 can return Block for at least one class: the `[inspect]`
/// effective mode is not off AND (it is `block`, or a `[inspect.rule_modes]`
/// override is `block`). Mirrors the decision `howdah_inspect_value` makes,
/// so the glue can decide per process whether to force `$_SERVER` at RINIT
/// and refuse before the script. A global `block` never arms it. NULL ctx or
/// panic is 0. Never stashes a log line.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_inspect_armed(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        let ins = &c.config.inspect;
        let mode = ins.effective_mode(c.config.mode);
        if mode == Mode::Off {
            return 0;
        }
        i32::from(mode == Mode::Block || ins.rule_modes.values().any(|m| *m == Mode::Block))
    }))
    .unwrap_or(0)
}

/// The context's parsed `[log]` table (a copy). Rust-only, not part of the C
/// ABI: the glue reads it once at startup to set up the log destination and
/// hook. A NULL ctx or a caught panic gives the defaults, matching the safe
/// defaults an unparseable config falls back to.
///
/// # Safety
/// `ctx` NULL or live.
pub unsafe fn howdah_log_config(ctx: *const howdah_ctx) -> crate::config::LogConfig {
    if ctx.is_null() {
        return crate::config::LogConfig::default();
    }
    catch_unwind(AssertUnwindSafe(|| (*ctx).config.log.clone())).unwrap_or_default()
}

// ---- scoped [[exceptions]] --------------------------------------------------
//
// The `_at` entry points below are the originals plus the executing script
// (and an optional 32-byte SHA-256 of its bytes) so `script` / `script_sha256`
// facets can match. The originals stay and behave as before.

/// Set the request's client IP when it is still empty (the CLI built-in
/// server has no `sapi_getenv`, so the glue hands over the `REMOTE_ADDR`
/// variable it sees in the input filter instead). A non-empty IP already set
/// by `howdah_request_begin` is kept. NULL ctx or panic is a no-op.
///
/// # Safety
/// `ctx` NULL or live; `ip` NULL or valid for `ip_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_request_client_ip(ctx: *mut howdah_ctx, ip: *const c_char, ip_len: usize) {
    if ctx.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let c = &mut *ctx;
        if c.meta.client_ip.is_empty() {
            let v = copy_str(ip, ip_len.min(64));
            if !v.is_empty() && v.chars().all(|ch| ch.is_ascii_hexdigit() || matches!(ch, '.' | ':')) {
                c.meta.client_ip = v;
            }
        }
    }));
}

/// Number of `[[exceptions]]` entries active in this context (0 for NULL /
/// panic). For `php --ri howdah`.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_exceptions_count(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| (*ctx).exceptions.len().min(i32::MAX as usize) as i32)).unwrap_or(0)
}

/// 1 iff the context's config has `exceptions_log = true`; 0 otherwise, for
/// NULL and on panic. For the startup summary line.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_exceptions_log(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| i32::from((*ctx).exceptions_log))).unwrap_or(0)
}

/// 1 iff the context's config has `oom_exit = true` (the default); 0 otherwise,
/// for NULL and on panic. Read by the glue at MINIT to decide whether to install
/// the out-of-memory backstop (`zend_error_cb` hook). A NULL ctx or a caught
/// panic yields 0 (do not install: the fail-open direction — no behavior change).
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_oom_exit(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| i32::from((*ctx).config.oom_exit))).unwrap_or(0)
}

/// 1 iff the config ARMS the out-of-memory backstop: `oom_exit` is on AND the
/// global mode is not `off`. A global `off` disables every layer (the backstop
/// included), matching `[rules] decide` and the sink/inspect/behavior layers;
/// `detect` keeps it armed, since it is a Critical fail-stop that cannot be
/// "detected only". 0 for NULL and on panic. The glue applies the SAPI and
/// patched-engine gates on top of this.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_oom_armed(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        i32::from(c.config.oom_exit && c.config.mode != Mode::Off)
    }))
    .unwrap_or(0)
}

/// 1 iff the context's config has `recycle_on_fatal = true` (the §4.7 recycle
/// facet opt-in); 0 otherwise, for NULL and on panic. Read by the glue at MINIT
/// for the phpinfo row. Off by default. See [`howdah_recycle_armed`].
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_recycle_on_fatal(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| i32::from((*ctx).config.recycle_on_fatal))).unwrap_or(0)
}

/// 1 iff the config ARMS the unread-body drain (CVE-2026-129289):
/// `drain_unread_body` is on AND the global mode is not `off`. 0 for NULL and
/// on panic (do not drain: the fail-open direction, no behavior change). The glue
/// applies the SAPI gate on top.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_drain_unread_armed(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        i32::from(c.config.drain_unread_body && c.config.mode != Mode::Off)
    }))
    .unwrap_or(0)
}

/// 1 iff the config ARMS the §4.7 recycle facet: `recycle_on_fatal` is on AND
/// the global mode is not `off` (a global `off` disables every layer, this one
/// included; `detect` keeps it armed, like the OOM backstop). The glue applies
/// the SAPI and patched-engine gates on top of this, and chooses observe vs
/// enforce from [`howdah_recycle_observe`]. 0 for NULL and on panic (do not arm
/// — the fail-open direction).
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_recycle_armed(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        i32::from(c.config.recycle_on_fatal && c.config.mode != Mode::Off)
    }))
    .unwrap_or(0)
}

/// 1 iff the config has `recycle_observe = true`: the §4.7 facet logs a
/// "would-recycle" event but does NOT exit, so an operator can size their
/// uncaught-fatal rate before enforcing. Only meaningful when the facet is
/// armed. 0 (enforce) for NULL and on panic.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_recycle_observe(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| i32::from((*ctx).config.recycle_observe))).unwrap_or(0)
}

/// 1 iff the global mode is `off`, so the glue can say in phpinfo() why a guard is
/// not armed. 0 for NULL and on panic.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_mode_off(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| i32::from((*ctx).config.mode == Mode::Off))).unwrap_or(0)
}

/// 1 iff the config ARMS the nested-request guard: `nested_request` is on AND
/// the global mode is not `off` (`detect` keeps it armed). 0 for NULL and on
/// panic. The glue applies the SAPI gate on top.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_nested_request_armed(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        i32::from(c.config.nested_request && c.config.mode != Mode::Off)
    }))
    .unwrap_or(0)
}

/// 1 iff the config ARMS the aborted-include guard: `aborted_include` is on AND
/// the global mode is not `off` (`detect` keeps it armed). 0 for NULL and on
/// panic. The glue applies the SAPI gate on top.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_aborted_include_armed(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        i32::from(c.config.aborted_include && c.config.mode != Mode::Off)
    }))
    .unwrap_or(0)
}

/// 1 iff the `no_new_privs` key is on, whatever the mode: for the phpinfo row. 0
/// for NULL and on panic. Use `howdah_no_new_privs_armed` to decide.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_no_new_privs(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| i32::from((*ctx).config.no_new_privs))).unwrap_or(0)
}

/// 1 iff the config ARMS `no_new_privs`: the key is on AND the global mode is not
/// `off` (`detect` keeps it armed: the kernel has no log-only form). 0 for NULL
/// and on panic. The glue applies the SAPI gate on top.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_no_new_privs_armed(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        i32::from(c.config.no_new_privs && c.config.mode != Mode::Off)
    }))
    .unwrap_or(0)
}

/// The body gate's effective mode: 0 off (also under a global `off`), 1
/// observe, 2 block. 0 for NULL and on panic.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_body_gate_mode(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| (*ctx).body_gate_mode() as i32)).unwrap_or(0)
}

/// Number of `[body_gate] multipart_paths` entries (0 for NULL / panic). For
/// `php --ri howdah`.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_body_gate_path_count(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| (*ctx).gate_paths.len().min(i32::MAX as usize) as i32)).unwrap_or(0)
}

/// Judge a multipart body sent to `uri` (the client's request URI, query string
/// and all): 0 the path is listed or the gate is off, 1 not listed (observe), 2
/// refused (block). A refusal is recorded like any Layer 1 block, so
/// `howdah_take_log_line` returns its line. A NULL or empty `uri` is not listed.
/// NULL ctx or panic is 0 (fail open).
///
/// # Safety
/// `ctx` NULL or live; `uri` NULL or valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_body_gate_check(ctx: *mut howdah_ctx, uri: *const c_char, len: usize) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let uri: &[u8] = if uri.is_null() { &[] } else { std::slice::from_raw_parts(uri as *const u8, len) };
        (*ctx).body_gate_check(uri)
    }))
    .unwrap_or_else(|_| {
        report_panic(ctx);
        0
    })
}

/// Observe mode: the `proposed:` log line for `uri`, or NULL when the gate is
/// not observing, the path is listed or may not be shown, its entry was already
/// proposed by this worker. Once the table of proposed entries is full, the next
/// new entry gets one line saying so, and then nothing. Caller
/// owns the string; free with `howdah_free_str`.
///
/// # Safety
/// `ctx` NULL or live; `uri` NULL or valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_body_gate_propose(
    ctx: *mut howdah_ctx,
    uri: *const c_char,
    len: usize,
) -> *mut c_char {
    if ctx.is_null() || uri.is_null() {
        return std::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let line = (*ctx).body_gate_propose(std::slice::from_raw_parts(uri as *const u8, len));
        line.and_then(|s| CString::new(s).ok()).map_or(std::ptr::null_mut(), CString::into_raw)
    }))
    .unwrap_or_else(|_| {
        report_panic(ctx);
        std::ptr::null_mut()
    })
}

/// 1 iff some exception has a `script_sha256` facet that could apply to
/// `script` (so the glue should hash the file); else 0. NULL / panic is 0.
///
/// # Safety
/// `ctx` NULL or live; `script` NULL or valid for `script_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_exceptions_want_hash(
    ctx: *mut howdah_ctx,
    script: *const c_char,
    script_len: usize,
) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        if (*ctx).exceptions.is_empty() || script.is_null() || script_len == 0 {
            return 0; // nothing to hash for: no copy, no walk
        }
        let s = copy_str(script, script_len);
        i32::from((*ctx).exceptions.want_hash(&s))
    }))
    .unwrap_or(0)
}

/// `howdah_sink_check` plus the executing script (as PHP reports it) and an
/// optional SHA-256 (`sha256_len` must be 32, else ignored).
///
/// # Safety
/// `ctx` NULL or live; every pointer NULL or valid for its length.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_check_at(
    ctx: *mut howdah_ctx,
    sink: i32,
    name: *const c_char,
    name_len: usize,
    arg: *const c_char,
    arg_len: usize,
    script: *const c_char,
    script_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let id = match sink {
        HOWDAH_SINK_COMMAND_EXEC | HOWDAH_SINK_COMMAND_ARGV => SinkId::CommandExec,
        HOWDAH_SINK_INCLUDE => SinkId::Include,
        HOWDAH_SINK_EVAL => SinkId::Eval,
        HOWDAH_SINK_UNSERIALIZE => SinkId::Unserialize,
        HOWDAH_SINK_PHAR => SinkId::Phar,
        // Legacy-era sinks (1.5) route through here too (the glue calls the
        // `_at` variant for every one-argument sink).
        HOWDAH_SINK_PREG_EVAL => SinkId::PregEval,
        HOWDAH_SINK_CREATE_FUNCTION => SinkId::CreateFunction,
        HOWDAH_SINK_ASSERT => SinkId::Assert,
        HOWDAH_SINK_CALLBACK => SinkId::Callback,
        HOWDAH_SINK_XML => SinkId::Xml,
        HOWDAH_SINK_TLS => SinkId::Tls,
        HOWDAH_SINK_SCHEME_CASE => SinkId::SchemeCase,
        HOWDAH_SINK_MYSQL_ESCAPE => SinkId::MysqlEscape,
        HOWDAH_SINK_PHAR_SIG => SinkId::PharSig,
        _ => return HOWDAH_ALLOW,
    };
    let r = catch_unwind(AssertUnwindSafe(|| {
        let n: &[u8] = if name.is_null() || name_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(name as *const u8, name_len)
        };
        let a: &[u8] = if arg.is_null() || arg_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(arg as *const u8, arg_len)
        };
        let s = copy_script(script, script_len);
        let h = copy_sha(sha256, sha256_len);
        if sink == HOWDAH_SINK_COMMAND_ARGV {
            return code((*ctx).sink_check_argv(n, a, s.as_deref(), h.as_ref()));
        }
        code((*ctx).sink_check(id, n, a, s.as_deref(), h.as_ref()))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Store the runtime `session.save_path` and `error_log` for the include/open
/// poisonable-local-target firewall (the glue reads them from PHP's ini). An
/// empty value (NULL / 0 len) clears the slot, so that category simply does not
/// fire. NULL ctx or panic is a no-op. Scanned, never logged.
///
/// # Safety
/// `ctx` NULL or live; each pointer NULL or valid for its length.
#[no_mangle]
pub unsafe extern "C" fn howdah_set_runtime_paths(
    ctx: *mut howdah_ctx,
    session: *const c_char,
    session_len: usize,
    error_log: *const c_char,
    error_log_len: usize,
) {
    if ctx.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        (*ctx).session_save_path = copy_str(session, session_len);
        (*ctx).error_log = copy_str(error_log, error_log_len);
    }));
}

/// 1 iff the file-op hub is armed: the include/open wrapper-or-poison firewall
/// (either mode not off), or a T5 guard that shares it (the delete guard or the
/// secret-read guard). The glue reads this once per process to decide whether to
/// install the file-op trampolines; NULL ctx or panic is 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_open_armed(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        let g = c.config.mode;
        let b = &c.config.behavior;
        i32::from(
            c.config.sinks.include_wrapper_mode(g) != Mode::Off
                || c.config.sinks.include_poison_mode(g) != Mode::Off
                // T5: the delete (unlink/rmdir) and secret-read guards share the
                // file-op hub, so arming either arms the hub.
                || b.delete_guard_mode(g) != Mode::Off
                || b.secret_read_mode(g) != Mode::Off,
        )
    }))
    .unwrap_or(0)
}

/// File-op hub check: the T4 file-open firewall for fopen / file_get_contents /
/// readfile, plus the T5 Layer-4 guards (delete for unlink/rmdir/rename-source,
/// secret-read for read opens). `name` is the guarded function, `target` the
/// path/URL argument (scanned, never logged), `op` a `HOWDAH_FILE_OP_*` class,
/// `script`/`line` the calling PHP script and line (logged on a Layer-4 hit and
/// matched by `[[exceptions]]` `script` facets), `sha256` as the other `_at`
/// entry points. Returns 0 Allow / 1 Log / 2 Block; NULL ctx or panic is 0
/// (fail-open). A hit is retrievable with `howdah_take_sink_log_line`.
///
/// # Safety
/// `ctx` NULL or live; every pointer NULL or valid for its length.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn howdah_sink_check_open_at(
    ctx: *mut howdah_ctx,
    name: *const c_char,
    name_len: usize,
    target: *const c_char,
    target_len: usize,
    op: i32,
    script: *const c_char,
    script_len: usize,
    sha256: *const u8,
    sha256_len: usize,
    line: u32,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let slice = |p: *const c_char, n: usize| -> &[u8] {
            if p.is_null() || n == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(p as *const u8, n)
            }
        };
        let h = copy_sha(sha256, sha256_len);
        code((*ctx).open_check(
            slice(name, name_len),
            slice(target, target_len),
            op,
            slice(script, script_len),
            line,
            h.as_ref(),
        ))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// `howdah_sink_check_ssrf` plus the executing script and optional SHA-256.
///
/// # Safety
/// As `howdah_sink_check_ssrf`; `script`/`sha256` NULL or valid for their lengths.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn howdah_sink_check_ssrf_at(
    ctx: *mut howdah_ctx,
    scheme: *const c_char,
    scheme_len: usize,
    host: *const c_char,
    host_len: usize,
    port: u16,
    ips: *const u8,
    ips_count: usize,
    script: *const c_char,
    script_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let sl = |p: *const c_char, n: usize| -> &[u8] {
            if p.is_null() || n == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(p as *const u8, n)
            }
        };
        let recs: &[u8] = if ips.is_null() || ips_count == 0 {
            &[]
        } else {
            match ips_count.checked_mul(17) {
                Some(total) if total <= (1 << 24) => std::slice::from_raw_parts(ips, total),
                _ => return HOWDAH_ALLOW,
            }
        };
        let s = copy_script(script, script_len);
        let h = copy_sha(sha256, sha256_len);
        code((*ctx).sink_check_ssrf(
            sl(scheme, scheme_len),
            sl(host, host_len),
            port,
            recs,
            s.as_deref(),
            h.as_ref(),
        ))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// `howdah_sink_ssrf_oversize` plus the executing script and optional SHA-256.
///
/// # Safety
/// `ctx` NULL or live; pointers NULL or valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_ssrf_oversize_at(
    ctx: *mut howdah_ctx,
    script: *const c_char,
    script_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let s = copy_script(script, script_len);
        let h = copy_sha(sha256, sha256_len);
        code((*ctx).sink_ssrf_oversize(s.as_deref(), h.as_ref()))
    }))
    .unwrap_or(HOWDAH_ALLOW)
}

/// `howdah_sink_ssrf_oversize_at` for an SSRF event `kind` (`HOWDAH_SSRF_KIND_*`):
/// a redirect hop whose host is longer than the resolver buffer is judged by the
/// `redirect` mode, not the range `mode`. 0 Allow / 1 Log / 2 Block; NULL ctx or
/// a panic is 0. The host bytes are never logged.
///
/// # Safety
/// `ctx` NULL or live; pointers NULL or valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_ssrf_oversize_kind_at(
    ctx: *mut howdah_ctx,
    kind: i32,
    script: *const c_char,
    script_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let s = copy_script(script, script_len);
        let h = copy_sha(sha256, sha256_len);
        code((*ctx).sink_ssrf_oversize_kind(kind, s.as_deref(), h.as_ref()))
    }))
    .unwrap_or(HOWDAH_ALLOW)
}

/// Which parts of the SSRF hardening are armed, as a `HOWDAH_SSRF_ARM_*` mask
/// (0 = nothing: the shim chains with zero overhead). RANGE is the original
/// `[sinks.ssrf] mode`; REBIND / SCHEME / REDIRECT are the three hardening
/// knobs; PIN and PROTOCOLS add that the rebind / scheme knob is `block` (the
/// shim may then also set `CURLOPT_RESOLVE` / `CURLOPT_PROTOCOLS`). NULL ctx or
/// a panic is 0. Never stashes a log line.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_ssrf_armed_mask(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        let sinks = &c.config.sinks;
        let mut m = 0;
        if sinks.effective_mode(SinkId::Ssrf, c.config.mode) != Mode::Off {
            m |= HOWDAH_SSRF_ARM_RANGE;
        }
        match sinks.ssrf_rebind_mode(c.config.mode) {
            Mode::Off => {}
            Mode::Detect => m |= HOWDAH_SSRF_ARM_REBIND,
            Mode::Block => m |= HOWDAH_SSRF_ARM_REBIND | HOWDAH_SSRF_ARM_PIN,
        }
        match sinks.ssrf_scheme_mode(c.config.mode) {
            Mode::Off => {}
            Mode::Detect => m |= HOWDAH_SSRF_ARM_SCHEME,
            Mode::Block => m |= HOWDAH_SSRF_ARM_SCHEME | HOWDAH_SSRF_ARM_PROTOCOLS,
        }
        if sinks.ssrf_redirect_mode(c.config.mode) != Mode::Off {
            m |= HOWDAH_SSRF_ARM_REDIRECT;
        }
        m
    }))
    .unwrap_or(0)
}

/// SSRF verdict of a given kind (`HOWDAH_SSRF_KIND_*`) plus the executing
/// script and optional SHA-256: the connect-time (REBIND) and redirect-hop
/// (REDIRECT) variants of `howdah_sink_check_ssrf_at`. `ips` is `ips_count` x
/// 17-byte records. 0 Allow / 1 Log / 2 Block; NULL ctx, malformed input or a
/// panic is 0 (fail-open).
///
/// # Safety
/// As `howdah_sink_check_ssrf_at`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn howdah_sink_check_ssrf_kind_at(
    ctx: *mut howdah_ctx,
    kind: i32,
    scheme: *const c_char,
    scheme_len: usize,
    host: *const c_char,
    host_len: usize,
    port: u16,
    ips: *const u8,
    ips_count: usize,
    script: *const c_char,
    script_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let sl = |p: *const c_char, n: usize| -> &[u8] {
            if p.is_null() || n == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(p as *const u8, n)
            }
        };
        let recs: &[u8] = if ips.is_null() || ips_count == 0 {
            &[]
        } else {
            match ips_count.checked_mul(17) {
                Some(total) if total <= (1 << 24) => std::slice::from_raw_parts(ips, total),
                _ => return HOWDAH_ALLOW,
            }
        };
        let s = copy_script(script, script_len);
        let h = copy_sha(sha256, sha256_len);
        code((*ctx).sink_check_ssrf_kind(
            kind,
            sl(scheme, scheme_len),
            sl(host, host_len),
            port,
            recs,
            s.as_deref(),
            h.as_ref(),
        ))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Egress-scheme verdict for a URL (`via`: `HOWDAH_SSRF_VIA_STREAM` /
/// `HOWDAH_SSRF_VIA_CURL`) plus the executing script and optional SHA-256. 0
/// Allow / 1 Log / 2 Block per `[sinks.ssrf] scheme`; the log line carries the
/// scheme category only. NULL ctx or a panic is 0.
///
/// # Safety
/// `ctx` NULL or live; pointers NULL or valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_ssrf_scheme_at(
    ctx: *mut howdah_ctx,
    via: i32,
    url: *const c_char,
    url_len: usize,
    script: *const c_char,
    script_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() || url.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let u = std::slice::from_raw_parts(url as *const u8, url_len);
        let s = copy_script(script, script_len);
        let h = copy_sha(sha256, sha256_len);
        code((*ctx).sink_ssrf_scheme(via, u, s.as_deref(), h.as_ref()))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Build the `CURLOPT_RESOLVE` entry that pins `input`'s hostname (an HTTP(S) or
/// scheme-less curl URL) to the validated IPv4 addresses in `recs`
/// (`recs_count` x 17-byte records), writing `host:port:ip[,ip...]` (no NUL) to
/// `out`. `multi != 0` allows a comma list (libcurl 7.59+), else only the first
/// address is pinned. Returns the byte count written, or 0 when there is
/// nothing safe to pin (literal-IP host, non-HTTP(S) URL, IPv6-only/unresolved
/// host, odd host spelling, or `out_cap` too small). NULL arguments or a panic
/// is 0. Pure: no ctx, no logging.
///
/// # Safety
/// `input` valid for `input_len`; `recs` NULL or valid for `recs_count * 17`
/// bytes; `out` writable for `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_ssrf_pin_entry(
    input: *const u8,
    input_len: usize,
    recs: *const u8,
    recs_count: usize,
    multi: i32,
    out: *mut u8,
    out_cap: usize,
) -> usize {
    if input.is_null() || out.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let r: &[u8] = if recs.is_null() || recs_count == 0 {
            &[]
        } else {
            match recs_count.checked_mul(17) {
                Some(total) if total <= (1 << 24) => std::slice::from_raw_parts(recs, total),
                _ => return 0,
            }
        };
        let Some(e) = resolve_pin_entry(std::slice::from_raw_parts(input, input_len), r, multi != 0) else {
            return 0;
        };
        if e.len() > out_cap {
            return 0;
        }
        std::ptr::copy_nonoverlapping(e.as_ptr(), out, e.len());
        e.len()
    }))
    .unwrap_or(0)
}

/// `howdah_behavior_check_exec_dir` plus an optional SHA-256 of the file at
/// `path` (the executing script for this check is the file itself).
///
/// # Safety
/// `ctx` NULL or live; pointers NULL or valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn howdah_behavior_check_exec_dir_at(
    ctx: *mut howdah_ctx,
    path: *const c_char,
    path_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let p = copy_str(path, path_len);
        let h = copy_sha(sha256, sha256_len);
        let s = (!p.is_empty()).then_some(p.as_str());
        code((*ctx).behavior_check(|cfg| crate::behavior::exec_dir_hit(&p, cfg), s, h.as_ref()))
    }))
    .unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// `howdah_behavior_check_binary` plus an optional SHA-256 of `caller`.
///
/// # Safety
/// `ctx` NULL or live; pointers NULL or valid for their lengths.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn howdah_behavior_check_binary_at(
    ctx: *mut howdah_ctx,
    caller: *const c_char,
    caller_len: usize,
    prog: *const c_char,
    prog_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = copy_str(caller, caller_len);
        let p = copy_str(prog, prog_len);
        let h = copy_sha(sha256, sha256_len);
        let s = (!c.is_empty()).then_some(c.as_str());
        code((*ctx).behavior_check(|cfg| crate::behavior::binary_hit(&c, &p, cfg), s, h.as_ref()))
    }))
    .unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// `howdah_behavior_check_binary_at` for a `proc_open` array command:
/// `argv0` is the program PHP runs directly, taken whole (it is not split on
/// whitespace, because no shell will split it).
///
/// # Safety
/// `ctx` NULL or live; pointers NULL or valid for their lengths.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn howdah_behavior_check_binary_argv0_at(
    ctx: *mut howdah_ctx,
    caller: *const c_char,
    caller_len: usize,
    argv0: *const c_char,
    argv0_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = copy_str(caller, caller_len);
        let p = copy_str(argv0, argv0_len);
        let h = copy_sha(sha256, sha256_len);
        let s = (!c.is_empty()).then_some(c.as_str());
        code((*ctx).behavior_check(|cfg| crate::behavior::binary_hit_argv0(&c, &p, cfg), s, h.as_ref()))
    }))
    .unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// `howdah_behavior_check_egress` plus an optional SHA-256 of `caller`.
///
/// # Safety
/// `ctx` NULL or live; pointers NULL or valid for their lengths.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn howdah_behavior_check_egress_at(
    ctx: *mut howdah_ctx,
    caller: *const c_char,
    caller_len: usize,
    host: *const c_char,
    host_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = copy_str(caller, caller_len);
        let hst = copy_str(host, host_len);
        let h = copy_sha(sha256, sha256_len);
        let s = (!c.is_empty()).then_some(c.as_str());
        code((*ctx).behavior_check(|cfg| crate::behavior::egress_hit(&c, &hst, cfg), s, h.as_ref()))
    }))
    .unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// `howdah_behavior_check_php_write` plus an optional SHA-256 of `caller` and the
/// `line` of the call in `caller` (0 = unknown; logged as `file:line`).
///
/// # Safety
/// `ctx` NULL or live; pointers NULL or valid for their lengths.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn howdah_behavior_check_php_write_at(
    ctx: *mut howdah_ctx,
    caller: *const c_char,
    caller_len: usize,
    target: *const c_char,
    target_len: usize,
    is_write_mode: i32,
    sha256: *const u8,
    sha256_len: usize,
    line: u32,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = copy_str(caller, caller_len);
        let t = copy_str(target, target_len);
        let h = copy_sha(sha256, sha256_len);
        let s = (!c.is_empty()).then_some(c.as_str());
        let op = crate::behavior::WriteOp::from_code(is_write_mode);
        let org = crate::behavior::Origin { file: &c, line };
        code((*ctx).behavior_check(
            |cfg| crate::behavior::php_write_hit(org, &t, op, cfg),
            s,
            h.as_ref(),
        ))
    }))
    .unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Layer-4 `risky_env`: a PHP call that sets `LD_PRELOAD`, `GCONV_PATH` or
/// another listed variable. `kind` (`HOWDAH_ENV_*`) says what `data` holds:
/// `putenv`'s argument, one variable name from `proc_open`'s `env`, or a
/// command text. `func` is the called function, `script`/`line` the calling
/// PHP script and line (empty/0 when unknown), `sha256` as the other `_at`
/// entry points. Returns 0 Allow / 1 Log / 2 Block; NULL ctx or panic is 0
/// (fail-open). Every matching call gets the verdict, but only the first per
/// variable and request leaves a line for `howdah_take_sink_log_line`. The
/// value is never logged.
///
/// # Safety
/// `ctx` NULL or live; every pointer NULL or valid for its length.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn howdah_behavior_check_env_at(
    ctx: *mut howdah_ctx,
    kind: i32,
    func: *const c_char,
    func_len: usize,
    data: *const c_char,
    data_len: usize,
    script: *const c_char,
    script_len: usize,
    sha256: *const u8,
    sha256_len: usize,
    line: u32,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let slice = |p: *const c_char, n: usize| -> &[u8] {
            if p.is_null() || n == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(p as *const u8, n)
            }
        };
        let file = copy_str(script, script_len);
        let h = copy_sha(sha256, sha256_len);
        code((*ctx).env_check(
            kind,
            slice(func, func_len),
            slice(data, data_len),
            &file,
            line,
            h.as_ref(),
        ))
    }))
    .unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

// ---- include/eval hook selection (`[sinks] hook`; JIT compatibility) -------
// Appended after the [[exceptions]] `_at` entry points (append-only file).

// Mechanism half of `howdah_sink_hook_plan` (low nibble).
/// Install nothing (nothing armed needs the hook; JIT stays on).
pub const HOWDAH_HOOK_PLAN_NONE: i32 = 0;
/// Install the `ZEND_INCLUDE_OR_EVAL` user opcode handler.
pub const HOWDAH_HOOK_PLAN_OPCODE: i32 = 1;
/// Install the `zend_compile_file`/`zend_compile_string` pointer swap.
pub const HOWDAH_HOOK_PLAN_COMPILE: i32 = 2;
// Reason half (`plan >> 4`), for the phpinfo row.
pub const HOWDAH_HOOK_WHY_CONFIGURED: i32 = 0;
pub const HOWDAH_HOOK_WHY_EVAL_ONLY: i32 = 1;
pub const HOWDAH_HOOK_WHY_INCLUDE_ALLOW_PATHS: i32 = 2;
pub const HOWDAH_HOOK_WHY_DENY_EXEC_DIRS: i32 = 3;
pub const HOWDAH_HOOK_WHY_INCLUDE_FIREWALL: i32 = 4;

/// The startup plan for the include/eval hook: `mechanism | (reason << 4)`
/// with the `HOWDAH_HOOK_PLAN_*` / `HOWDAH_HOOK_WHY_*` codes. Mechanism
/// `NONE` means nothing armed needs the hook (the Layer-3 `eval`/`include`
/// verdict combined with Layer 4's `deny_exec_dirs`, which the plan takes
/// from `howdah_behavior_armed`); otherwise what `[sinks] hook` resolves to
/// (`auto`, the default: compile when only eval needs it, opcode when include
/// has `allow_paths` or `deny_exec_dirs` is set). NULL ctx or panic is `NONE`
/// (install nothing: the fail-open direction for a startup decision that only
/// adds visibility). Never stashes a log line. The only hook-selection export;
/// the glue reads nothing else for this decision.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_hook_plan(ctx: *mut howdah_ctx) -> i32 {
    use crate::config::{HookReason, SinkHook};
    if ctx.is_null() {
        return HOWDAH_HOOK_PLAN_NONE;
    }
    let l4 = howdah_behavior_armed(ctx, HOWDAH_BEHAVIOR_EXEC_DIR) != 0;
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        match c.config.sinks.include_eval_hook_plan(c.config.mode, l4) {
            None => HOWDAH_HOOK_PLAN_NONE,
            Some((mech, why)) => {
                let m = match mech {
                    SinkHook::Compile => HOWDAH_HOOK_PLAN_COMPILE,
                    SinkHook::Opcode | SinkHook::Auto => HOWDAH_HOOK_PLAN_OPCODE,
                };
                let w = match why {
                    HookReason::Configured => HOWDAH_HOOK_WHY_CONFIGURED,
                    HookReason::EvalOnly => HOWDAH_HOOK_WHY_EVAL_ONLY,
                    HookReason::IncludeAllowPaths => HOWDAH_HOOK_WHY_INCLUDE_ALLOW_PATHS,
                    HookReason::DenyExecDirs => HOWDAH_HOOK_WHY_DENY_EXEC_DIRS,
                    HookReason::IncludeFirewall => HOWDAH_HOOK_WHY_INCLUDE_FIREWALL,
                };
                m | (w << 4)
            }
        }
    }))
    .unwrap_or(HOWDAH_HOOK_PLAN_NONE)
}

// ---- legacy-era sinks (1.5) -----------------------------------------------

/// `mail()` sink check. `headers` is the 4th argument when it is a string
/// (NULL/0 otherwise), `params` the 5th. Both are scanned, never logged.
/// Returns 0 Allow / 1 Log / 2 Block; NULL ctx or panic is 0 (fail-open). A
/// hit is retrievable with `howdah_take_sink_log_line`.
///
/// # Safety
/// `ctx` NULL or live; `headers`/`params` NULL or valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_check_mail(
    ctx: *mut howdah_ctx,
    headers: *const c_char,
    headers_len: usize,
    params: *const c_char,
    params_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let sl = |p: *const c_char, n: usize| -> &[u8] {
            if p.is_null() || n == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(p as *const u8, n)
            }
        };
        code((*ctx).sink_check_mail(sl(headers, headers_len), sl(params, params_len)))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// XML sink check (`xxe`), flag-aware: `doc` is the XML string about to be
/// parsed (`simplexml_load_string`, `DOMDocument::loadXML`, `new
/// SimpleXMLElement`, `XMLReader::XML`), `flags` the libxml option mask the call
/// passes (0 when absent), `caps` a `HOWDAH_XML_*` bit set, `script`/`sha256` the
/// executing script for `[[exceptions]]`. Scanned, never logged. Returns 0
/// Allow / 1 Log / 2 Block, or 3 (`HOWDAH_STRIP`) to neutralize by removing
/// the dangerous flags from the options argument and continuing; a strip is
/// logged as `block`. Nothing fires without a dangerous flag AND an external
/// entity (or entity bomb) together. NULL ctx or panic is 0 (fail-open). A hit
/// is retrievable with `howdah_take_sink_log_line`.
///
/// # Safety
/// `ctx` NULL or live; every pointer NULL or valid for its length.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn howdah_sink_check_xml(
    ctx: *mut howdah_ctx,
    name: *const c_char,
    name_len: usize,
    doc: *const c_char,
    doc_len: usize,
    flags: i64,
    caps: i32,
    script: *const c_char,
    script_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let sl = |p: *const c_char, n: usize| -> &[u8] {
            if p.is_null() || n == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(p as *const u8, n)
            }
        };
        let s = copy_script(script, script_len);
        let h = copy_sha(sha256, sha256_len);
        let (action, strip) =
            (*ctx).sink_check_xml(sl(name, name_len), sl(doc, doc_len), flags, caps, s.as_deref(), h.as_ref());
        if strip {
            HOWDAH_STRIP
        } else {
            code(action)
        }
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// 1 iff `[sinks.xml] external_entities = "deny"` is in force (set, global
/// mode not off, sinks enabled); the glue then turns libxml's external
/// entity loader off at every request start. NULL ctx or panic is 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_xml_deny_external_entities(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        i32::from(c.config.sinks.xml_deny_external_entities(c.config.mode))
    }))
    .unwrap_or(0)
}

/// 1 iff the SOAP request guard (`[sinks.soap]`) is armed (effective mode !=
/// off); NULL ctx or panic is 0. Used by the glue to decide, once per process,
/// whether to swap `SoapServer::handle`.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_soap_armed(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        i32::from(c.config.sinks.soap_mode(c.config.mode) != Mode::Off)
    }))
    .unwrap_or(0)
}

/// SOAP request guard (CVE-2026-129506, CVE-2026-15353). `xml` is the raw
/// request body about to reach `ext/soap`; `truncated != 0` says the caller
/// capped an oversized body and `xml` is only its prefix. The body is scanned,
/// never logged (only a FIXED reason string is). Returns 0 Allow / 1 Log / 2
/// Block; on Block the glue delivers a clean 403 and does NOT call SOAP. NULL
/// ctx or a panic is 0 (fail-open). A hit is retrievable with
/// `howdah_take_sink_log_line`.
///
/// # Safety
/// `ctx` NULL or live; `xml` NULL or valid for `xml_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_soap_check(
    ctx: *mut howdah_ctx,
    xml: *const c_char,
    xml_len: usize,
    truncated: i32,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let bytes: &[u8] = if xml.is_null() || xml_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(xml as *const u8, xml_len)
        };
        code((*ctx).soap_check(bytes, truncated != 0))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// Layer-2 FPM status-page HTML injection check (CVE-2026-129292), called once
/// at RINIT under php-fpm. Each field is a NUL-free byte string or NULL when the
/// SAPI supplied none. The values are classified for HTML metacharacters and
/// NEVER logged. Detect-only by default (`[inspect] status_injection`): php-fpm
/// writes the scoreboard before any extension runs, so even `block` (a clean
/// refusal) cannot un-plant the entry. Returns 0 Allow, 1 Log, 2 Block; NULL ctx
/// or panic returns 0.
///
/// # Safety
/// `ctx` NULL or live; each pointer NULL or valid for its length.
#[no_mangle]
pub unsafe extern "C" fn howdah_inspect_status(
    ctx: *mut howdah_ctx,
    user: *const c_char,
    user_len: usize,
    method: *const c_char,
    method_len: usize,
    script: *const c_char,
    script_len: usize,
) -> i32 {
    if ctx.is_null() {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let f = |p: *const c_char, n: usize| -> Option<&'static [u8]> {
            if p.is_null() {
                None
            } else {
                Some(std::slice::from_raw_parts(p as *const u8, n))
            }
        };
        code((*ctx).inspect_status(f(user, user_len), f(method, method_len), f(script, script_len)))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

// ---- sql_injection_at_query -------------------------------------------------

/// `howdah_sql_check_at` dialect codes (mirrored in `howdah_sink.h`).
/// Unknown: report only what is an event under both readings.
pub const HOWDAH_SQL_DIALECT_UNKNOWN: i32 = 0;
/// MySQL / MariaDB (mysqli, mysql, pdo_mysql).
pub const HOWDAH_SQL_DIALECT_MYSQL: i32 = 1;
/// Everything else (SQLite, PostgreSQL, other PDO drivers).
pub const HOWDAH_SQL_DIALECT_ANSI: i32 = 2;

/// 1 iff `sql_injection_at_query` is armed (`[sinks.sql_query]` effective
/// mode not off); NULL ctx or panic is 0. Used by the glue to decide, once
/// per process, whether to swap the database query functions.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_sql_armed(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| i32::from((*ctx).sql_mode != Mode::Off))).unwrap_or(0)
}

/// Cheap first half of `sql_injection_at_query`: 1 iff the rule is armed and
/// a remembered request value (ignoring the whitespace around it) is anywhere
/// in `query`. Allocates nothing and stashes no line. The PDO trampoline
/// calls it before asking the object for its driver name. NULL ctx, NULL
/// query or panic is 0.
///
/// # Safety
/// `ctx` NULL or live; `query` NULL or valid for `query_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_sql_probe(ctx: *mut howdah_ctx, query: *const c_char, query_len: usize) -> i32 {
    if ctx.is_null() || query.is_null() || query_len == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let q = std::slice::from_raw_parts(query as *const u8, query_len);
        i32::from((*ctx).sql_probe(q))
    }))
    .unwrap_or(0)
}

/// `sql_injection_at_query` for one database call: `name` is the function or
/// method (`mysqli_query`, `PDO::prepare`), `query` the SQL text it was
/// given (binary-safe; compared and lexed, never logged), `dialect` a
/// `HOWDAH_SQL_DIALECT_*` code, `script` the executing script and `sha256`
/// its optional hash (for `[[exceptions]]`). Returns 0 Allow / 1 Log / 2
/// Block; on Block the caller must not run the query. NULL ctx or panic is 0
/// (fail-open). A hit is retrievable with `howdah_take_sink_log_line`.
///
/// # Safety
/// `ctx` NULL or live; every pointer NULL or valid for its length.
#[no_mangle]
pub unsafe extern "C" fn howdah_sql_check_at(
    ctx: *mut howdah_ctx,
    name: *const c_char,
    name_len: usize,
    query: *const c_char,
    query_len: usize,
    dialect: i32,
    script: *const c_char,
    script_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() || query.is_null() || query_len == 0 {
        return HOWDAH_ALLOW;
    }
    let d = match dialect {
        HOWDAH_SQL_DIALECT_MYSQL => crate::sqllex::Dialect::MySql,
        HOWDAH_SQL_DIALECT_ANSI => crate::sqllex::Dialect::Ansi,
        _ => crate::sqllex::Dialect::Unknown,
    };
    let r = catch_unwind(AssertUnwindSafe(|| {
        let n: &[u8] = if name.is_null() || name_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(name as *const u8, name_len)
        };
        let q = std::slice::from_raw_parts(query as *const u8, query_len);
        let s = copy_script(script, script_len);
        let h = copy_sha(sha256, sha256_len);
        code((*ctx).sql_check(n, q, d, s.as_deref(), h.as_ref()))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

// ---- input-to-sink correlation ---------------------------------------------

/// Forget (and zero) the request values remembered for input-to-sink
/// correlation. The glue calls it when the request is over; `howdah_request_begin`
/// does the same, so a skipped call only delays the wipe to the next request.
/// NULL ctx or panic is a no-op.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_request_forget_inputs(ctx: *mut howdah_ctx) {
    if ctx.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        (*ctx).forget_inputs();
        (*ctx).sink_log_extra = None;
    }));
}

/// The request has a body that PHP is about to read (or the script is, through
/// `php://input`): decide whether the core wants its bytes. Call once per
/// request, before the first `howdah_body_feed`, for a body that is not
/// `multipart/form-data`. `content_type` is the request's `Content-Type` (NULL
/// when absent). Returns 1 when `howdah_body_feed` should be called for this
/// request, else 0 (correlation's `body` source off and Layer 2 disabled, NULL
/// ctx, panic).
///
/// # Safety
/// `ctx` NULL or live; `content_type` NULL or valid for `content_type_len`.
#[no_mangle]
pub unsafe extern "C" fn howdah_body_begin(
    ctx: *mut howdah_ctx,
    content_type: *const c_char,
    content_type_len: usize,
) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let ct: &[u8] = if content_type.is_null() || content_type_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(content_type as *const u8, content_type_len)
        };
        i32::from((*ctx).body_begin(ct))
    }))
    .unwrap_or(0)
}

/// The next chunk of the request body, exactly as the SAPI handed it over.
/// The raw body is remembered as one value for input-to-sink correlation
/// (source `body`); when the body is JSON (by `Content-Type`, or because it
/// starts with `{` or `[`), each string value is remembered (source `json`)
/// and scanned by Layer 2 like a GET/POST/cookie value. Bounded: see
/// `crate::jsonscan` and `crate::correlate`. Nothing of the body is logged.
/// Returns the Layer 2 action of the values this chunk completed (0 Allow, 1
/// Log, 2 Block: the caller latches a block for the request-end refusal and
/// keeps reading). NULL ctx or panic is 0.
///
/// # Safety
/// `ctx` NULL or live; `buf` NULL or valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_body_feed(ctx: *mut howdah_ctx, buf: *const c_char, len: usize) -> i32 {
    if ctx.is_null() || buf.is_null() || len == 0 {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        code((*ctx).body_feed(std::slice::from_raw_parts(buf as *const u8, len)))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

/// 1 iff outbound-URL correlation is on (`[sinks.input_correlation]` mode not
/// off, `outbound_url = true` set by the operator, sinks enabled). NULL ctx or panic is 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_correlate_url_armed(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = &*ctx;
        i32::from(c.correlate_mode != Mode::Off && c.config.sinks.input_correlation.outbound_url)
    }))
    .unwrap_or(0)
}

/// Cheap first half of the outbound-URL correlation: 1 iff a remembered
/// request value is the whole target `url` of an outbound call or its host
/// (see `InputMemory::find_url`). `bare_host_ok != 0` for the callers whose
/// argument may be a bare `host[:port]` (the socket openers, curl). Writes no
/// line and allocates nothing when it answers 0; the caller then asks
/// `howdah_correlate_url_at` for the event. NULL ctx or panic is 0.
///
/// # Safety
/// `ctx` NULL or live; `url` NULL or valid for `url_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_correlate_url_probe(
    ctx: *mut howdah_ctx,
    url: *const c_char,
    url_len: usize,
    bare_host_ok: i32,
) -> i32 {
    if ctx.is_null() || url.is_null() || url_len == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let u = std::slice::from_raw_parts(url as *const u8, url_len);
        i32::from((*ctx).correlate_url_probe(u, bare_host_ok != 0).is_some())
    }))
    .unwrap_or(0)
}

/// The `input_reaches_sink` event for an outbound call whose target is a
/// request value: `name` is the PHP function, `script`/`sha256` the executing
/// script for `[[exceptions]]`. Detect only: returns 0 Allow or 1 Log, never
/// Block. The line (taken with `howdah_take_sink_log_line`) names the source,
/// the function and `whole URL` or `URL host`; never the URL or the host.
///
/// # Safety
/// `ctx` NULL or live; each pointer NULL or valid for its length.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn howdah_correlate_url_at(
    ctx: *mut howdah_ctx,
    name: *const c_char,
    name_len: usize,
    url: *const c_char,
    url_len: usize,
    bare_host_ok: i32,
    script: *const c_char,
    script_len: usize,
    sha256: *const u8,
    sha256_len: usize,
) -> i32 {
    if ctx.is_null() || url.is_null() || url_len == 0 {
        return HOWDAH_ALLOW;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let n: &[u8] = if name.is_null() || name_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(name as *const u8, name_len)
        };
        let u = std::slice::from_raw_parts(url as *const u8, url_len);
        let s = copy_script(script, script_len);
        let h = copy_sha(sha256, sha256_len);
        code((*ctx).correlate_url(n, u, bare_host_ok != 0, s.as_deref(), h.as_ref()))
    }));
    r.unwrap_or_else(|_| {
        report_panic(ctx);
        HOWDAH_ALLOW
    })
}

// ---- Layer-4 script identity on the event line -----------------------------
// Appended (append-only file). Two steps so the glue stats and hashes the
// acting script only when a Layer-4 line is actually pending: ask
// `howdah_sink_log_wants_script`, and only on 1 do the file work and hand the
// result to `howdah_sink_log_set_script`, both before
// `howdah_take_sink_log_line`.

/// 1 iff the pending sink line is a Layer-4 finding that script identity can
/// be added to (`[behavior] script_identity`, on by default); 0 otherwise,
/// including for NULL, no pending line, an `excepted` line and every Layer-3
/// line. Fail-soft 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_log_wants_script(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| ((*ctx).sink_log.is_some() && (*ctx).sink_script_rec.is_some()) as i32))
        .unwrap_or(0)
}

/// Re-write the pending Layer-4 sink line with the acting script file's
/// identity: `script_mtime` (Unix seconds) and `script_uid` always, and
/// `script_sha256` when `sha256` points at 32 bytes (NULL / any other length =
/// the file could not be hashed; the key is omitted). A no-op unless
/// `howdah_sink_log_wants_script` is 1. Nothing else about the line changes,
/// and the verdict already returned is unaffected.
///
/// # Safety
/// `ctx` NULL or live; `sha256` NULL or valid for `sha256_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn howdah_sink_log_set_script(
    ctx: *mut howdah_ctx,
    sha256: *const u8,
    sha256_len: usize,
    mtime: i64,
    uid: u32,
) {
    if ctx.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let c = &mut *ctx;
        if c.sink_log.is_none() {
            c.sink_script_rec = None;
            return;
        }
        if let Some(rec) = c.sink_script_rec.take() {
            let id = ScriptIdentity { sha256: copy_sha(sha256, sha256_len), mtime, uid };
            c.sink_log = Some(log_line_with_script(&rec, Some(&id)));
        }
    }));
}

// ---- observe-and-propose for Layer 3 (`[sinks] observe`) ------------------

/// 1 iff `[sinks] observe = true` is in force (set, Layer 3 not off). The glue
/// then hands the executing script to every Layer 3 check, so the line can
/// carry it (`script`), and shows a `Layer 3 observe` info row. NULL / panic
/// is 0.
///
/// # Safety
/// `ctx` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn howdah_sinks_observe(ctx: *mut howdah_ctx) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| i32::from((*ctx).observe))).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::ffi::CStr;

    thread_local! {
        pub(super) static FORCE_PANIC: Cell<bool> = const { Cell::new(false) };
    }

    const BODY: &[u8] = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--\r\n";

    fn init(toml: &str) -> *mut howdah_ctx {
        unsafe { howdah_init(toml.as_ptr() as *const c_char, toml.len()) }
    }
    fn begin(c: *mut howdah_ctx) {
        begin_at(c, "/up");
    }
    fn begin_at(c: *mut howdah_ctx, u: &str) {
        let (ip, m) = ("1.2.3.4", "POST");
        let meta = RequestMeta {
            client_ip: ip.as_ptr() as _,
            client_ip_len: ip.len(),
            method: m.as_ptr() as _,
            method_len: m.len(),
            uri: u.as_ptr() as _,
            uri_len: u.len(),
        };
        unsafe { howdah_request_begin(c, b"B".as_ptr() as _, 1, &meta) };
    }
    fn feed(c: *mut howdah_ctx, b: &[u8]) -> i32 {
        unsafe { howdah_feed(c, b.as_ptr() as _, b.len()) }
    }
    fn take(c: *mut howdah_ctx) -> Option<String> {
        unsafe {
            let p = howdah_take_log_line(c);
            if p.is_null() {
                return None;
            }
            let s = CStr::from_ptr(p).to_string_lossy().into_owned();
            howdah_free_str(p);
            Some(s)
        }
    }

    #[test]
    fn selftest_logs_in_detect_and_never_blocks_even_in_block_mode() {
        for mode in ["detect", "block"] {
            let c = init(&format!("mode = \"{mode}\""));
            begin(c);
            feed(c, BODY);
            assert_eq!(unsafe { howdah_selftest(c) }, HOWDAH_LOG, "{mode}");
            let line = take(c).expect("self_test line");
            assert!(line.contains("\"rule\":\"self_test\""), "{line}");
            assert!(line.contains("\"action\":\"log\""), "{line}");
            assert_eq!(unsafe { howdah_request_end(c) }, HOWDAH_LOG);
            unsafe { howdah_free(c) };
        }
    }

    #[test]
    fn selftest_silent_when_off_and_null_safe() {
        let c = init("mode = \"off\"");
        begin(c);
        assert_eq!(unsafe { howdah_selftest(c) }, HOWDAH_ALLOW);
        assert!(take(c).is_none());
        unsafe { howdah_free(c) };
        assert_eq!(unsafe { howdah_selftest(std::ptr::null_mut()) }, HOWDAH_ALLOW);
    }

    #[test]
    fn selftest_then_real_standard_hit_logs_the_real_rule() {
        let c = init("mode = \"detect\"");
        begin(c);
        feed(c, BODY);
        assert_eq!(unsafe { howdah_selftest(c) }, HOWDAH_LOG);
        // Malformed continuation (garbage after a delimiter) then truncation.
        feed(c, b"--Bzzz");
        unsafe { howdah_request_end(c) };
        let line = take(c).unwrap();
        assert!(line.contains("malformed_multipart"), "{line}");
        assert!(!line.contains("self_test"), "{line}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn selftest_after_real_log_hit_preserves_it() {
        let c = init("mode = \"detect\"");
        begin(c);
        feed(c, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx");
        unsafe { howdah_request_end(c) }; // truncated -> malformed Log
        unsafe { howdah_selftest(c) };
        let line = take(c).unwrap();
        assert!(line.contains("malformed_multipart"), "{line}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn selftest_does_not_mask_a_block() {
        let c = init("mode = \"detect\"\n[limits]\nmax_parts = 1");
        begin(c);
        let two = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nx\r\n";
        assert_eq!(feed(c, two), HOWDAH_BLOCK);
        assert_eq!(unsafe { howdah_selftest(c) }, HOWDAH_BLOCK);
        assert!(take(c).unwrap().contains("max_parts"));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn action_codes_pinned() {
        assert_eq!(code(Action::Allow), 0);
        assert_eq!(code(Action::Log), 1);
        assert_eq!(code(Action::Block), 2);
    }

    #[test]
    fn clean_body_allows() {
        let c = init("");
        begin(c);
        assert_eq!(feed(c, BODY), 0);
        assert_eq!(unsafe { howdah_request_end(c) }, 0);
        assert!(take(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn critical_limit_blocks_and_logs_json() {
        let c = init("[limits]\nmax_parts = 1\n");
        begin(c);
        let body = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\ny\r\n--B--\r\n";
        assert_eq!(feed(c, body), 2);
        let line = take(c).expect("log line");
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["action"], "block");
        assert_eq!(v["rule"], "max_parts");
        assert_eq!(v["client_ip"], "1.2.3.4");
        assert_eq!(v["uri"], "/up");
        let rid = unsafe { (*c).request_id.clone() };
        assert_eq!(v["request_id"].as_str().unwrap(), rid);
        assert!(take(c).is_none(), "line is taken once");
        assert_eq!(feed(c, b"more"), 2, "block is sticky");
        begin(c);
        assert_ne!(unsafe { (*c).request_id.clone() }, rid);
        assert_eq!(feed(c, BODY), 0, "new request resets");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn malformed_is_standard_so_blocks_only_in_block_mode() {
        let bad = b"--B\r\nnot a header line\r\n\r\nx";
        let c = init("mode = \"detect\"\n");
        begin(c);
        assert_eq!(feed(c, bad), 1);
        assert!(take(c).unwrap().contains("malformed_multipart"));
        unsafe { howdah_free(c) };
        let c = init("mode = \"block\"\n");
        begin(c);
        assert_eq!(feed(c, bad), 2);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn truncated_body_detected_at_request_end() {
        let c = init("");
        begin(c);
        assert_eq!(feed(c, &BODY[..BODY.len() - 8]), 0);
        assert_eq!(unsafe { howdah_request_end(c) }, 2);
        assert!(take(c).unwrap().contains("malformed_multipart"));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn invalid_toml_falls_back_to_safe_defaults() {
        for c in [init("this is = = not toml"), unsafe { howdah_init(std::ptr::null(), 0) }] {
            assert!(!c.is_null());
            unsafe { assert!((*c).config == Config::safe_defaults()) };
            begin(c);
            assert_eq!(feed(c, BODY), 0);
            unsafe { howdah_free(c) };
        }
    }

    #[test]
    fn panic_is_caught_and_fails_open() {
        let c = init("");
        begin(c);
        FORCE_PANIC.with(|f| f.set(true));
        assert_eq!(feed(c, BODY), 0);
        assert_eq!(unsafe { howdah_request_end(c) }, 0);
        FORCE_PANIC.with(|f| f.set(false));
        let line = take(c).expect("panic noted in log");
        assert!(line.contains("panic caught"));
        begin(c);
        assert_eq!(feed(c, BODY), 0, "ctx usable after a caught panic");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn input_var_flood_blocks_and_logs_json() {
        let c = init("[limits]\nmax_input_vars = 2\n");
        begin(c);
        for n in ["a", "b", "c"] {
            unsafe { howdah_input_var(c, n.as_ptr() as _, n.len()) };
        }
        let line = take(c).unwrap();
        assert!(line.contains("\"rule\":\"max_input_vars\""), "{line}");
        assert!(line.contains("\"action\":\"block\""), "{line}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn new_entrypoints_null_and_panic_safe() {
        assert_eq!(unsafe { howdah_input_var(std::ptr::null_mut(), std::ptr::null(), 0) }, 0);
        assert_eq!(unsafe { howdah_request_header(std::ptr::null_mut(), 0, 0) }, 0);
        let c = init("");
        begin(c);
        FORCE_PANIC.with(|f| f.set(true));
        assert_eq!(unsafe { howdah_input_var(c, b"a".as_ptr() as _, 1) }, 0);
        assert_eq!(unsafe { howdah_request_header(c, 1, 1) }, 0);
        FORCE_PANIC.with(|f| f.set(false));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn part_entrypoints_null_and_panic_safe() {
        unsafe {
            assert_eq!(howdah_part(std::ptr::null_mut(), HOWDAH_PART_FILE, 1, 1), 0);
            assert_eq!(howdah_part_data(std::ptr::null_mut(), 1), 0);
            // No request begun: fail-open, no state touched.
            let c = init("");
            assert_eq!(howdah_part(c, HOWDAH_PART_FILE, 1, 1), 0);
            assert_eq!(howdah_part_data(c, 1), 0);
            // A panic inside is caught and fails open, and the ctx stays usable.
            howdah_request_begin(c, std::ptr::null(), 0, std::ptr::null());
            FORCE_PANIC.with(|f| f.set(true));
            assert_eq!(howdah_part(c, HOWDAH_PART_FILE, 1, 1), 0);
            assert_eq!(howdah_part_data(c, 1), 0);
            FORCE_PANIC.with(|f| f.set(false));
            assert!(take(c).expect("panic noted").contains("panic caught"));
            for i in 0..300 {
                howdah_part(c, HOWDAH_PART_FILE, 1, 1);
                assert!(i < 200 || howdah_part(c, HOWDAH_PART_FILE, 1, 1) == 2, "part {i}");
            }
            howdah_free(c);
        }
    }

    fn inspect(c: *mut howdah_ctx, src: i32, name: &str, val: &[u8]) -> i32 {
        unsafe { howdah_inspect_value(c, src, name.as_ptr() as _, name.len(), val.as_ptr() as _, val.len()) }
    }

    #[test]
    fn inspect_logs_under_global_block_when_inspect_detect() {
        let c = init("mode = \"block\"");
        begin(c);
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"' OR 1=1 --"), HOWDAH_LOG);
        let line = take(c).expect("log line");
        assert!(line.contains("\"rule\":\"sql_injection\""), "{line}");
        assert!(line.contains("\"action\":\"log\""), "{line}");
        assert!(line.contains("sql_injection pattern in get variable 'q'"), "{line}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn inspect_blocks_only_when_inspect_mode_block() {
        let c = init("[inspect]\nmode = \"block\"");
        begin(c);
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"' OR 1=1 --"), HOWDAH_BLOCK);
        let line = take(c).expect("log line");
        assert!(line.contains("\"action\":\"block\""), "{line}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn inspect_log_omits_value() {
        let c = init("");
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "q", b"' OR 1=1 --");
        let line = take(c).expect("log line");
        assert!(line.contains('q') && line.contains("sql_injection"), "{line}");
        assert!(!line.contains("OR 1=1") && !line.contains("1=1"), "{line}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn inspect_disabled_is_allow() {
        let c = init("[inspect]\nenabled = false");
        begin(c);
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"' OR 1=1 --"), HOWDAH_ALLOW);
        assert!(take(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn aggregate_budget_caps_total_scan() {
        let c = init("[inspect.limits]\nmax_values = 3");
        begin(c);
        for _ in 0..3 {
            assert_eq!(inspect(c, HOWDAH_SRC_GET, "a", b"hello"), HOWDAH_ALLOW);
        }
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"' OR 1=1 --"), HOWDAH_ALLOW);
        assert!(take(c).is_none());
        // a new request resets the budget
        begin(c);
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"' OR 1=1 --"), HOWDAH_LOG);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn global_off_silences_inspect() {
        let c = init("mode = \"off\"");
        begin(c);
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"' OR 1=1 --"), HOWDAH_ALLOW);
        assert!(take(c).is_none());
        unsafe { howdah_free(c) };
    }

    const CGI_POC: &[u8] = b"%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input";

    fn query(c: *mut howdah_ctx, q: &[u8]) -> i32 {
        unsafe { howdah_inspect_value(c, HOWDAH_SRC_QUERY, std::ptr::null(), 0, q.as_ptr() as _, q.len()) }
    }

    #[test]
    fn cgi_arg_blocks_by_default_in_every_global_mode() {
        // Default global mode is block; the shipped ini default is detect. The
        // other Layer 2 rules only log in both.
        for cfg in ["", "mode = \"block\"", "mode = \"detect\""] {
            let c = init(cfg);
            begin(c);
            assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"' OR 1=1 --"), HOWDAH_LOG, "{cfg}");
            unsafe { howdah_request_end(c) };
            take(c);
            begin(c);
            assert_eq!(query(c, CGI_POC), HOWDAH_BLOCK, "{cfg}");
            assert_eq!(query(c, b"-d+allow_url_include%3d1+-d+auto_prepend_file%3dphp://input"), HOWDAH_BLOCK);
            unsafe { howdah_free(c) };
        }
    }

    #[test]
    fn cgi_arg_benign_query_is_allowed_and_logs_nothing() {
        let c = init("");
        begin(c);
        for q in [&b""[..], b"q=search&page=2", b"hello+world", b"-1", b"garc%C3%ADa", b"dGVzdA%3D%3D"] {
            assert_eq!(query(c, q), HOWDAH_ALLOW, "{}", String::from_utf8_lossy(q));
        }
        assert!(take(c).is_none());
        unsafe { howdah_free(c) };
    }

    fn status(c: *mut howdah_ctx, u: Option<&[u8]>, m: Option<&[u8]>, s: Option<&[u8]>) -> i32 {
        let p = |o: Option<&[u8]>| o.map_or((std::ptr::null(), 0), |b| (b.as_ptr() as *const c_char, b.len()));
        let (up, ul) = p(u);
        let (mp, ml) = p(m);
        let (sp, sl) = p(s);
        unsafe { howdah_inspect_status(c, up, ul, mp, ml, sp, sl) }
    }

    #[test]
    fn status_injection_detects_by_default_logs_no_value() {
        let c = init("");
        begin(c);
        assert_eq!(status(c, Some(b"alice"), Some(b"GET"), Some(b"/a/index.php")), HOWDAH_ALLOW);
        assert!(take(c).is_none());
        assert_eq!(status(c, Some(b"<svg/onload=x>"), Some(b"GET"), None), HOWDAH_LOG);
        let line = take(c).expect("log line");
        assert!(line.contains("\"rule\":\"status_injection\""), "{line}");
        assert!(line.contains("auth user"), "{line}");
        assert!(!line.contains("svg"), "{line}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn status_injection_block_off_and_null() {
        let c = init("[inspect]\nstatus_injection = \"block\"");
        begin(c);
        assert_eq!(status(c, None, Some(b"G<T"), None), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
        let c = init("[inspect]\nstatus_injection = \"off\"");
        begin(c);
        assert_eq!(status(c, Some(b"<x>"), None, None), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
        assert_eq!(status(std::ptr::null_mut(), Some(b"<x>"), None, None), HOWDAH_ALLOW);
    }

    #[test]
    fn cgi_arg_log_omits_the_query() {
        let c = init("");
        begin(c);
        assert_eq!(query(c, CGI_POC), HOWDAH_BLOCK);
        let line = take(c).expect("log line");
        assert!(line.contains("\"rule\":\"cgi_arg_injection\""), "{line}");
        assert!(line.contains("\"action\":\"block\"") && line.contains("\"layer\":2"), "{line}");
        for leak in ["allow_url_include", "auto_prepend_file", "php://input", "%AD", "%3d"] {
            assert!(!line.contains(leak), "{leak} leaked: {line}");
        }
        unsafe { howdah_free(c) };
    }

    #[test]
    fn cgi_arg_observe_disable_and_master_switches() {
        let detect = init("[inspect]\ncgi_arg = \"detect\"");
        begin(detect);
        assert_eq!(query(detect, CGI_POC), HOWDAH_LOG);
        assert!(take(detect).unwrap().contains("\"action\":\"log\""));
        unsafe { howdah_free(detect) };
        for cfg in [
            "[inspect]\ncgi_arg = \"off\"",
            "[inspect]\nenabled = false",
            "mode = \"off\"",
            "mode = \"off\"\n[inspect.rule_modes]\ncgi_arg_injection = \"block\"",
        ] {
            let c = init(cfg);
            begin(c);
            assert_eq!(query(c, CGI_POC), HOWDAH_ALLOW, "{cfg}");
            assert!(take(c).is_none(), "{cfg}");
            unsafe { howdah_free(c) };
        }
        // The per-class table can also raise an observe-only key back to block.
        let c = init("[inspect]\ncgi_arg = \"detect\"\n[inspect.rule_modes]\ncgi_arg_injection = \"block\"");
        begin(c);
        assert_eq!(query(c, CGI_POC), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn cgi_arg_is_not_starved_by_the_value_budget() {
        // 2000-variable budget spent on ordinary values, then the attack query.
        let c = init("[inspect.limits]\nmax_values = 3");
        begin(c);
        for _ in 0..5 {
            inspect(c, HOWDAH_SRC_GET, "a", b"hello");
        }
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"' OR 1=1 --"), HOWDAH_ALLOW, "budget is spent");
        assert_eq!(query(c, CGI_POC), HOWDAH_BLOCK, "the query check is not budgeted");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn cgi_arg_null_ctx_and_panic_are_allow() {
        assert_eq!(unsafe { howdah_inspect_value(std::ptr::null_mut(), HOWDAH_SRC_QUERY, std::ptr::null(), 0, CGI_POC.as_ptr() as _, CGI_POC.len()) }, 0);
        let c = init("");
        begin(c);
        assert_eq!(unsafe { howdah_inspect_value(c, HOWDAH_SRC_QUERY, std::ptr::null(), 0, std::ptr::null(), 0) }, HOWDAH_ALLOW);
        // A panic inside the check is caught and fails open; the ctx stays usable.
        FORCE_PANIC.with(|f| f.set(true));
        assert_eq!(query(c, CGI_POC), HOWDAH_ALLOW);
        FORCE_PANIC.with(|f| f.set(false));
        assert!(take(c).expect("panic noted").contains("panic caught"));
        begin(c);
        assert_eq!(query(c, CGI_POC), HOWDAH_BLOCK, "ctx usable after a caught panic");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn cgi_arg_scoped_exception_by_client_and_uri() {
        // begin() sets client 1.2.3.4 and uri /up.
        let c = init("[[exceptions]]\nrule = \"inspect.cgi_arg_injection\"\nclient_cidr = \"1.2.3.0/24\"\nreason = \"scanner\"\n");
        begin(c);
        assert_eq!(query(c, CGI_POC), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
        let c = init("[[exceptions]]\nrule = \"inspect.cgi_arg_injection\"\nclient_cidr = \"9.9.9.0/24\"\nreason = \"other\"\n");
        begin(c);
        assert_eq!(query(c, CGI_POC), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn global_off_overrides_inspect_rule_modes() {
        let c = init("mode = \"off\"\n[inspect.rule_modes]\nsql_injection = \"block\"");
        begin(c);
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"' OR 1=1 --"), HOWDAH_ALLOW);
        assert!(take(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn inspect_unknown_source_and_null_are_allow() {
        assert_eq!(unsafe { howdah_inspect_value(std::ptr::null_mut(), 0, std::ptr::null(), 0, std::ptr::null(), 0) }, 0);
        let c = init("");
        begin(c);
        assert_eq!(inspect(c, 99, "q", b"' OR 1=1 --"), HOWDAH_ALLOW);
        assert_eq!(unsafe { howdah_inspect_value(c, 0, std::ptr::null(), 0, std::ptr::null(), 0) }, HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    fn sink(c: *mut howdah_ctx, id: i32, name: &str, arg: &[u8]) -> i32 {
        unsafe { howdah_sink_check(c, id, name.as_ptr() as _, name.len(), arg.as_ptr() as _, arg.len()) }
    }
    fn take_sink(c: *mut howdah_ctx) -> Option<String> {
        unsafe {
            let p = howdah_take_sink_log_line(c);
            if p.is_null() {
                return None;
            }
            let s = CStr::from_ptr(p).to_string_lossy().into_owned();
            howdah_free_str(p);
            Some(s)
        }
    }

    fn soap(c: *mut howdah_ctx, xml: &[u8], truncated: i32) -> i32 {
        unsafe { howdah_soap_check(c, xml.as_ptr() as _, xml.len(), truncated) }
    }

    #[test]
    fn soap_guard_blocks_dtd_and_bad_array_passes_benign() {
        let c = init("");
        begin(c);
        // Armed and blocking by default.
        assert_eq!(unsafe { howdah_soap_armed(c) }, 1);
        // Prolog DOCTYPE -> block, reason carries dtd + CVE, never the body bytes.
        let dtd = b"<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r/>";
        assert_eq!(soap(c, dtd, 0), HOWDAH_BLOCK);
        let line = take_sink(c).unwrap();
        assert!(line.contains("\"rule\":\"soap_request\""), "{line}");
        assert!(line.contains("\"action\":\"block\"") && line.contains("dtd"), "{line}");
        assert!(!line.contains("passwd"), "body leaked: {line}");
        assert!(line.contains("\"layer\":3"), "{line}");
        // Malformed arraySize -> block.
        let bad = b"<e:A xmlns:e=\"http://www.w3.org/2003/05/soap-encoding\" e:arraySize=\"abc\"/>";
        assert_eq!(soap(c, bad, 0), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("array dimensions"));
        // Benign SOAP envelope and a valid array -> allow, nothing logged.
        let ok = b"<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><m:Ping xmlns:m=\"urn:x\"/></s:Body></s:Envelope>";
        assert_eq!(soap(c, ok, 0), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        let okarr = b"<e:A xmlns:e=\"http://www.w3.org/2003/05/soap-encoding\" e:arraySize=\"* 3\"/>";
        assert_eq!(soap(c, okarr, 0), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
    }

    #[test]
    fn soap_guard_detect_and_off_modes() {
        let c = init("[sinks.soap]\nmode=\"detect\"");
        begin(c);
        let dtd = b"<!DOCTYPE r><r/>";
        assert_eq!(soap(c, dtd, 1), HOWDAH_LOG);
        let line = take_sink(c).unwrap();
        assert!(line.contains("\"action\":\"log\"") && line.contains("capped prefix"), "{line}");
        let c = init("[sinks.soap]\nmode=\"off\"");
        begin(c);
        assert_eq!(unsafe { howdah_soap_armed(c) }, 0);
        assert_eq!(soap(c, dtd, 0), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        // Global off silences it too.
        let c = init("mode=\"off\"");
        begin(c);
        assert_eq!(unsafe { howdah_soap_armed(c) }, 0);
        assert_eq!(soap(c, dtd, 0), HOWDAH_ALLOW);
    }

    #[test]
    fn sink_logs_under_global_block_when_sinks_detect() {
        let c = init("mode = \"block\"");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id"), HOWDAH_LOG);
        let line = take_sink(c).expect("sink line");
        assert!(line.contains("\"rule\":\"command_exec\""), "{line}");
        assert!(line.contains("\"action\":\"log\""), "{line}");
        assert!(line.contains("system"), "{line}");
        assert!(take(c).is_none(), "layer-1/2 slot untouched");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sink_blocks_only_when_sink_mode_block() {
        let c = init("[sinks.command_exec]\nmode=\"block\"");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id"), HOWDAH_BLOCK);
        let line = take_sink(c).expect("sink line");
        assert!(line.contains("\"action\":\"block\""), "{line}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn command_allow_silences() {
        let c = init("[sinks.command_exec]\nmode=\"block\"\nallow=[\"id\"]");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sink_log_omits_argument() {
        let c = init("");
        begin(c);
        sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"cat /etc/shadow");
        let line = take_sink(c).expect("sink line");
        assert!(line.contains("system") && line.contains("command_exec"), "{line}");
        assert!(!line.contains("shadow") && !line.contains("/etc/"), "{line}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn multiple_sink_hits_each_emit() {
        let c = init("[limits]\nmax_input_vars = 2\n");
        begin(c);
        for n in ["a", "b", "c"] {
            unsafe { howdah_input_var(c, n.as_ptr() as _, n.len()) };
        }
        for (i, a) in [&b"id"[..], b"ls", b"whoami"].iter().enumerate() {
            assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", a), HOWDAH_LOG, "{i}");
            assert!(take_sink(c).is_some(), "hit {i} dropped");
            assert!(take_sink(c).is_none());
        }
        let l1 = take(c).expect("layer-1 line survives sink hits");
        assert!(l1.contains("max_input_vars"), "{l1}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sink_log_reset_on_request_begin() {
        let c = init("");
        begin(c);
        sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id");
        begin(c);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn unserialize_off_by_default_is_allow() {
        let c = init("");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", b"O:8:\"stdClass\":0:{}"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn unserialize_class_logged_unless_allowed() {
        let c = init("[sinks.unserialize]\nmode=\"block\"\nallow_classes=[\"Good\"]");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", b"O:4:\"Good\":0:{}"), HOWDAH_ALLOW);
        assert_eq!(sink(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", b"a:1:{i:0;i:1;}"), HOWDAH_ALLOW);
        assert_eq!(sink(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", b"O:3:\"Bad\":0:{}"), HOWDAH_BLOCK);
        let line = take_sink(c).expect("line");
        assert!(line.contains("Bad") && line.contains("\"rule\":\"unserialize\""), "{line}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn include_eval_block_when_armed() {
        // include/eval honor block (enforced by the C opcode handler on PHP 7+);
        // the core returns Block and never logs the path/code (the arg).
        let c = init("[sinks.include]\nmode=\"block\"\nallow_paths=[\"/var/www/app\"]");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_INCLUDE, "include", b"/etc/passwd"), HOWDAH_BLOCK);
        let line = take_sink(c).expect("line");
        assert!(line.contains("\"action\":\"block\"") && line.contains("\"rule\":\"include\""), "{line}");
        assert!(!line.contains("passwd"), "{line}");
        unsafe { howdah_free(c) };
        let c = init("[sinks.eval]\nmode=\"block\"");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_EVAL, "eval", b"1"), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("\"action\":\"block\""));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn include_detect_logs_not_block() {
        let c = init("[sinks.include]\nallow_paths=[\"/var/www/app\"]");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_INCLUDE, "include", b"/etc/passwd"), HOWDAH_LOG);
        assert!(take_sink(c).unwrap().contains("\"action\":\"log\""));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn include_inert_without_allow_paths() {
        let c = init("");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_INCLUDE, "include", b"/etc/passwd"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    // ---- T4 include/open wrapper-scheme firewall ------------------------------

    fn open(c: *mut howdah_ctx, name: &str, target: &[u8], op: i32) -> i32 {
        unsafe {
            howdah_sink_check_open_at(
                c,
                name.as_ptr() as *const c_char,
                name.len(),
                target.as_ptr() as *const c_char,
                target.len(),
                op,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                0,
            )
        }
    }

    /// `open` with a calling script and line (origin attribution).
    fn open_from(c: *mut howdah_ctx, name: &str, target: &[u8], op: i32, script: &str, line: u32) -> i32 {
        unsafe {
            howdah_sink_check_open_at(
                c,
                name.as_ptr() as *const c_char,
                name.len(),
                target.as_ptr() as *const c_char,
                target.len(),
                op,
                script.as_ptr() as *const c_char,
                script.len(),
                std::ptr::null(),
                0,
                line,
            )
        }
    }

    #[test]
    fn include_wrapper_firewall_blocks_by_default() {
        // On by default (shipped detect), independent of the include sink mode.
        let c = init("mode = \"detect\"");
        begin(c);
        for target in [
            &b"php://filter/convert.base64-encode/resource=/etc/passwd"[..],
            b"php://input",
            b"data://text/plain;base64,PD9waHA=",
            b"expect://id",
            b"http://evil.example/shell.txt",
            b"ftp://evil.example/x",
        ] {
            assert_eq!(sink(c, HOWDAH_SINK_INCLUDE, "include", target), HOWDAH_BLOCK, "{:?}", String::from_utf8_lossy(target));
            let line = take_sink(c).expect("line");
            assert!(line.contains("\"rule\":\"include_wrapper\"") && line.contains("\"action\":\"block\""), "{line}");
            // The target content never appears; only a scheme label.
            assert!(!line.contains("passwd") && !line.contains("evil.example") && !line.contains("PD9waHA"), "{line}");
        }
        // A plain template / config path is never blocked.
        assert_eq!(sink(c, HOWDAH_SINK_INCLUDE, "include", b"templates/header.php"), HOWDAH_ALLOW);
        assert_eq!(sink(c, HOWDAH_SINK_INCLUDE, "include", b"/var/www/app/config.php"), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn include_poison_firewall_blocks_proc_and_session() {
        let c = init("mode = \"detect\"");
        begin(c);
        unsafe {
            let s = "/var/lib/php/sessions";
            let e = "/var/log/php_errors.log";
            howdah_set_runtime_paths(c, s.as_ptr() as *const c_char, s.len(), e.as_ptr() as *const c_char, e.len());
        }
        for target in [
            &b"/proc/self/environ"[..],
            b"/var/lib/php/sessions/sess_abc",
            b"/var/log/php_errors.log",
        ] {
            assert_eq!(sink(c, HOWDAH_SINK_INCLUDE, "include", target), HOWDAH_BLOCK, "{:?}", String::from_utf8_lossy(target));
            let line = take_sink(c).expect("line");
            assert!(line.contains("\"rule\":\"include_wrapper\"") && line.contains("poisonable"), "{line}");
        }
        unsafe { howdah_free(c) };
    }

    #[test]
    fn open_firewall_is_tight() {
        let c = init("mode = \"detect\"");
        begin(c);
        // Blocked: the dangerous wrappers.
        for t in [&b"php://filter/resource=/etc/passwd"[..], b"data://text/plain;base64,x", b"expect://id"] {
            assert_eq!(open(c, "fopen", t, HOWDAH_FILE_OP_READ), HOWDAH_BLOCK, "{:?}", String::from_utf8_lossy(t));
            let line = take_sink(c).expect("line");
            assert!(line.contains("\"rule\":\"file_open\"") && line.contains("\"action\":\"block\""), "{line}");
        }
        // Allowed: legitimate open targets (php://input is read-the-body; remote
        // is the SSRF sink's job; php://temp is benign).
        for t in [&b"php://input"[..], b"php://temp", b"https://api.example/x.json", b"/var/www/app/data.json"] {
            assert_eq!(open(c, "file_get_contents", t, HOWDAH_FILE_OP_READ), HOWDAH_ALLOW, "{:?}", String::from_utf8_lossy(t));
            assert!(take_sink(c).is_none());
        }
        unsafe { howdah_free(c) };
    }

    #[test]
    fn open_firewall_poison_proc() {
        let c = init("mode = \"detect\"");
        begin(c);
        assert_eq!(open(c, "readfile", b"/proc/self/environ", HOWDAH_FILE_OP_READ), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("\"rule\":\"file_open\""));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn firewall_off_disables_both() {
        // The hub also serves the T5 delete / secret-read guards, so those are
        // switched off too for "nothing armed".
        let c = init("[sinks.include]\nwrapper = \"off\"\npoison = \"off\"\n[behavior]\ndelete_guard = \"off\"");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_INCLUDE, "include", b"php://filter/resource=x"), HOWDAH_ALLOW);
        assert_eq!(open(c, "fopen", b"php://filter/resource=x", HOWDAH_FILE_OP_READ), HOWDAH_ALLOW);
        assert_eq!(unsafe { howdah_sink_open_armed(c) }, 0);
        unsafe { howdah_free(c) };
        // Armed by default.
        let c = init("mode = \"detect\"");
        assert_eq!(unsafe { howdah_sink_open_armed(c) }, 1);
        unsafe { howdah_free(c) };
    }

    // ---- T5 delete / secret-read / upload-write guards ------------------------

    const WP_PLUGIN: &str = "/var/www/html/wp-content/plugins/x/x.php";

    #[test]
    fn delete_guard_blocks_by_default_and_logs_origin_not_target() {
        // Shipped posture: global detect, [behavior] untouched -> the guard blocks.
        let c = init("mode = \"detect\"");
        begin(c);
        for (name, target, op) in [
            ("unlink", &b"/var/www/html/wp-config.php"[..], HOWDAH_FILE_OP_DELETE),
            ("unlink", b"/var/www/html/.env", HOWDAH_FILE_OP_DELETE),
            ("unlink", b"/var/www/html/uploads/../../../../etc/cron.d/x", HOWDAH_FILE_OP_DELETE),
            ("rmdir", b"/var/www/html/../../../../etc/ssl", HOWDAH_FILE_OP_DELETE),
            ("rename", b"/var/www/html/wp-config.php", HOWDAH_FILE_OP_MOVE_SRC),
        ] {
            assert_eq!(open_from(c, name, target, op, WP_PLUGIN, 42), HOWDAH_BLOCK, "{name} {:?}", String::from_utf8_lossy(target));
            let line = take_sink(c).expect("line");
            assert!(line.contains("\"rule\":\"file_delete\"") && line.contains("\"action\":\"block\"") && line.contains("\"layer\":4"), "{line}");
            assert!(line.contains(&format!("{name} ")) && line.contains("x.php:42"), "origin/function missing: {line}");
            assert!(!line.contains("wp-config.php\"") && !line.contains("/etc/") && !line.contains(".env"), "target leaked: {line}");
        }
        unsafe { howdah_free(c) };
    }

    #[test]
    fn delete_guard_benign_corpus_allows() {
        let c = init("mode = \"detect\"");
        begin(c);
        for t in [
            &b"/tmp/phpAbC123"[..],
            b"/var/lib/php/sessions/sess_x",
            b"/var/www/html/wp-content/cache/x.html",
            b"/var/www/html/wp-content/uploads/2026/10/a.jpg",
            b"/var/www/html/wp-content/upgrade/tmp",
            b"/var/www/app/storage/framework/views/a.php",
            b"/var/www/app/.env.example",
            b"/var/www/html/.maintenance",
            b"/var/www/shared/../releases/1/cache/x",
        ] {
            assert_eq!(open_from(c, "unlink", t, HOWDAH_FILE_OP_DELETE, WP_PLUGIN, 1), HOWDAH_ALLOW, "{:?}", String::from_utf8_lossy(t));
            assert_eq!(open_from(c, "rmdir", t, HOWDAH_FILE_OP_DELETE, WP_PLUGIN, 1), HOWDAH_ALLOW);
            assert!(take_sink(c).is_none());
        }
        // rename SOURCE: ordinary renames (including a .env.production -> .env deploy) pass.
        for t in [&b"/var/www/app/.env.production"[..], b"/var/www/html/cache/a.tmp", b"/var/www/html/uploads/a.jpg"] {
            assert_eq!(open_from(c, "rename", t, HOWDAH_FILE_OP_MOVE_SRC, WP_PLUGIN, 1), HOWDAH_ALLOW);
        }
        // The T3/T4 firewall behaviour is unchanged for the read/write ops.
        assert_eq!(open(c, "fopen", b"/var/www/html/data.json", HOWDAH_FILE_OP_READ), HOWDAH_ALLOW);
        assert_eq!(open(c, "fopen", b"/var/www/html/.env", HOWDAH_FILE_OP_READ), HOWDAH_ALLOW); // secret_read is off
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn delete_guard_modes_observe_exceptions_and_master_switches() {
        let target = b"/var/www/html/wp-config.php";
        let run = |toml: &str| {
            let c = init(toml);
            begin(c);
            let a = open_from(c, "unlink", target, HOWDAH_FILE_OP_DELETE, "/var/www/migrate/installer.php", 3);
            let l = take_sink(c);
            unsafe { howdah_free(c) };
            (a, l)
        };
        assert_eq!(run("[behavior]\ndelete_guard = \"detect\"").0, HOWDAH_LOG);
        assert_eq!(run("[behavior]\ndelete_guard = \"off\"").0, HOWDAH_ALLOW);
        // Independent of the (log-only by default) section mode.
        assert_eq!(run("[behavior]\nmode = \"detect\"").0, HOWDAH_BLOCK);
        // observe is propose-only: never a block, line marked proposed.
        let (a, l) = run("[behavior]\nobserve = true");
        assert_eq!(a, HOWDAH_LOG);
        assert!(l.unwrap().contains("proposed:"));
        // Layer-4 master switches.
        assert_eq!(run("mode = \"off\"").0, HOWDAH_ALLOW);
        assert_eq!(run("[behavior]\nenabled = false").0, HOWDAH_ALLOW);
        assert_eq!(run("[behavior]\nmode = \"off\"").0, HOWDAH_ALLOW);
        // A scoped exception on the executing script lets a migration tool through.
        let ex = "[[exceptions]]\nrule = \"behavior.file_delete\"\nscript = \"/var/www/migrate/**\"\nreason = \"migration installer\"\n";
        assert_eq!(run(ex).0, HOWDAH_ALLOW);
        // ... but not a different script.
        let c = init(ex);
        begin(c);
        assert_eq!(open_from(c, "unlink", target, HOWDAH_FILE_OP_DELETE, WP_PLUGIN, 3), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn secret_read_is_off_by_default_and_opt_in() {
        let target = b"/var/www/html/.env";
        let read = |toml: &str| {
            let c = init(toml);
            begin(c);
            let a = open_from(c, "file_get_contents", target, HOWDAH_FILE_OP_READ, WP_PLUGIN, 9);
            let l = take_sink(c);
            unsafe { howdah_free(c) };
            (a, l)
        };
        assert_eq!(read("").0, HOWDAH_ALLOW);
        assert_eq!(read("[behavior]\nmode = \"block\"").0, HOWDAH_ALLOW); // still off
        let (a, l) = read("[behavior]\nsecret_read = \"detect\"");
        assert_eq!(a, HOWDAH_LOG);
        let l = l.unwrap();
        assert!(l.contains("\"rule\":\"secret_read\"") && l.contains("\"layer\":4") && l.contains("\"action\":\"log\""), "{l}");
        assert!(l.contains("file_get_contents reads a dotenv file at /var/www/html/wp-content/plugins/x/x.php:9"), "{l}");
        assert_eq!(read("[behavior]\nsecret_read = \"block\"").0, HOWDAH_BLOCK);
        // observe downgrades even an explicit block.
        assert_eq!(read("[behavior]\nsecret_read = \"block\"\nobserve = true").0, HOWDAH_LOG);
        assert_eq!(read("mode = \"off\"\n[behavior]\nsecret_read = \"block\"").0, HOWDAH_ALLOW);
        // A write-mode open of .env is not a read.
        let c = init("[behavior]\nsecret_read = \"block\"");
        begin(c);
        assert_eq!(open(c, "fopen", target, HOWDAH_FILE_OP_WRITE), HOWDAH_ALLOW);
        // The firewall wins (and logs file_open) when both would fire.
        assert_eq!(open(c, "fopen", b"/proc/self/environ", HOWDAH_FILE_OP_READ), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("file_open"));
        unsafe { howdah_free(c) };
    }

    fn env_check(c: *mut howdah_ctx, kind: i32, func: &str, data: &[u8], script: &str, line: u32) -> i32 {
        unsafe {
            howdah_behavior_check_env_at(
                c,
                kind,
                func.as_ptr() as _,
                func.len(),
                data.as_ptr() as _,
                data.len(),
                script.as_ptr() as _,
                script.len(),
                std::ptr::null(),
                0,
                line,
            )
        }
    }
    fn putenv(c: *mut howdah_ctx, data: &[u8]) -> i32 {
        env_check(c, HOWDAH_ENV_PUTENV, "putenv", data, "/var/www/x.php", 12)
    }

    #[test]
    fn risky_env_armed_by_default_and_silenced_by_the_master_switches() {
        let armed = |toml: &str| {
            let c = init(toml);
            let r = unsafe { howdah_behavior_armed(c, HOWDAH_BEHAVIOR_RISKY_ENV) };
            unsafe { howdah_free(c) };
            r
        };
        assert_eq!(HOWDAH_BEHAVIOR_RISKY_ENV, 7);
        assert_eq!(armed(""), 1);
        assert_eq!(armed("[behavior]\nrisky_env = \"block\""), 1);
        assert_eq!(armed("[behavior]\nrisky_env = \"off\""), 0);
        assert_eq!(armed("[behavior]\nenabled = false"), 0);
        assert_eq!(armed("[behavior]\nmode = \"off\""), 0);
        assert_eq!(armed("mode = \"off\""), 0);
    }

    #[test]
    fn risky_env_detect_logs_once_per_name_per_request_without_the_value() {
        let c = init("");
        begin(c);
        assert_eq!(putenv(c, b"OUTPUT_CHARSET=UTF-7"), HOWDAH_LOG);
        let l = take_sink(c).unwrap();
        assert!(l.contains("\"rule\":\"risky_env\"") && l.contains("\"layer\":4") && l.contains("\"action\":\"log\""), "{l}");
        assert!(l.contains("\"reason\":\"putenv sets OUTPUT_CHARSET at /var/www/x.php:12\""), "{l}");
        assert!(!l.contains("UTF-7"), "{l}");
        assert_eq!(putenv(c, b"OUTPUT_CHARSET=UTF-7"), HOWDAH_LOG);
        assert!(take_sink(c).is_none());
        assert_eq!(putenv(c, b"LD_PRELOAD=/x.so"), HOWDAH_LOG);
        assert!(take_sink(c).unwrap().contains("putenv sets LD_PRELOAD at "));
        begin(c);
        assert_eq!(putenv(c, b"OUTPUT_CHARSET=UTF-7"), HOWDAH_LOG);
        assert!(take_sink(c).is_some());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn risky_env_block_refuses_every_call_and_logs_once() {
        let c = init("[behavior]\nrisky_env = \"block\"");
        begin(c);
        assert_eq!(putenv(c, b"GCONV_PATH=/tmp"), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("\"action\":\"block\""));
        for _ in 0..3 {
            assert_eq!(putenv(c, b"GCONV_PATH=/tmp"), HOWDAH_BLOCK);
            assert!(take_sink(c).is_none());
        }
        unsafe { howdah_free(c) };
    }

    #[test]
    fn risky_env_observe_only_proposes() {
        let c = init("[behavior]\nrisky_env = \"block\"\nobserve = true");
        begin(c);
        assert_eq!(putenv(c, b"LD_AUDIT=/x.so"), HOWDAH_LOG);
        let l = take_sink(c).unwrap();
        assert!(l.contains("\"reason\":\"proposed: putenv sets LD_AUDIT"), "{l}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn risky_env_exceptions_are_honoured_on_every_call() {
        let c = init("[[exceptions]]\nrule = \"behavior.risky_env\"\nscript = \"/var/www/ok/**\"\nreason = \"known tool\"\n[behavior]\nrisky_env = \"block\"");
        begin(c);
        let from = |s: &str| env_check(c, HOWDAH_ENV_PUTENV, "putenv", b"LOCPATH=/x", s, 1);
        // An excepted call does not use up the request's one line.
        assert_eq!(from("/var/www/ok/a.php"), HOWDAH_ALLOW);
        assert_eq!(from("/var/www/other.php"), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("\"action\":\"block\""));
        // ... and a call after the logged one is still excepted.
        assert_eq!(from("/var/www/ok/a.php"), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn risky_env_kinds_read_their_data_differently() {
        let c = init("[behavior]\nrisky_env = \"block\"");
        begin(c);
        let run = |kind: i32, data: &[u8]| env_check(c, kind, "proc_open", data, "", 0);
        // PROC: the data is a name only.
        assert_eq!(run(HOWDAH_ENV_PROC, b"BASH_ENV=x"), HOWDAH_ALLOW);
        assert_eq!(run(HOWDAH_ENV_PROC, b"BASH_ENV"), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("\"reason\":\"proc_open sets BASH_ENV\""));
        // COMMAND: a word inside the command text.
        assert_eq!(run(HOWDAH_ENV_COMMAND, b"env GLIBC_TUNABLES=x id"), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("proc_open sets GLIBC_TUNABLES"));
        // PUTENV: an assignment, not a removal; a non-UTF-8 value still matches.
        assert_eq!(run(HOWDAH_ENV_PUTENV, b"LD_PRELOAD"), HOWDAH_ALLOW);
        assert_eq!(run(HOWDAH_ENV_PUTENV, b"LD_PRELOAD=\xff\xfe"), HOWDAH_BLOCK);
        // An unknown kind allows.
        assert_eq!(run(99, b"LD_AUDIT=x"), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn risky_env_entrypoint_null_and_panic_safe() {
        assert_eq!(putenv(std::ptr::null_mut(), b"LD_PRELOAD=x"), HOWDAH_ALLOW);
        let c = init("[behavior]\nrisky_env = \"block\"");
        begin(c);
        assert_eq!(
            unsafe {
                howdah_behavior_check_env_at(c, HOWDAH_ENV_PUTENV, std::ptr::null(), 0, std::ptr::null(), 0, std::ptr::null(), 0, std::ptr::null(), 0, 0)
            },
            HOWDAH_ALLOW
        );
        FORCE_PANIC.with(|f| f.set(true));
        assert_eq!(putenv(c, b"LD_PRELOAD=x"), HOWDAH_ALLOW);
        FORCE_PANIC.with(|f| f.set(false));
        assert_eq!(putenv(c, b"LD_PRELOAD=x"), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn behavior_armed_facets_for_the_file_guards() {
        let armed = |toml: &str, f: i32| {
            let c = init(toml);
            let r = unsafe { howdah_behavior_armed(c, f) };
            unsafe { howdah_free(c) };
            r
        };
        // Defaults: upload-write and delete on, secret-read off, scoped write off.
        assert_eq!(armed("", HOWDAH_BEHAVIOR_UPLOAD_WRITE), 1);
        assert_eq!(armed("", HOWDAH_BEHAVIOR_DELETE), 1);
        assert_eq!(armed("", HOWDAH_BEHAVIOR_SECRET_READ), 0);
        assert_eq!(armed("", HOWDAH_BEHAVIOR_PHP_WRITE), 0);
        assert_eq!(armed("[behavior]\nsecret_read = \"detect\"", HOWDAH_BEHAVIOR_SECRET_READ), 1);
        assert_eq!(armed("[behavior]\ndelete_guard = \"off\"", HOWDAH_BEHAVIOR_DELETE), 0);
        assert_eq!(armed("[behavior]\nupload_write = \"off\"", HOWDAH_BEHAVIOR_UPLOAD_WRITE), 0);
        assert_eq!(armed("mode = \"off\"", HOWDAH_BEHAVIOR_DELETE), 0);
    }

    #[test]
    fn upload_write_guard_blocks_by_default_without_config() {
        let c = init("mode = \"detect\"");
        begin(c);
        let call = |caller: &str, target: &str, mode: i32| unsafe {
            howdah_behavior_check_php_write_at(
                c,
                caller.as_ptr() as _,
                caller.len(),
                target.as_ptr() as _,
                target.len(),
                mode,
                std::ptr::null(),
                0,
                77,
            )
        };
        let up = "/var/www/html/upload.php";
        for t in ["/var/www/html/uploads/s.php", "/var/www/html/uploads/.htaccess", "/var/www/html/uploads/.user.ini", "/x/s.phtml", "/x/s.phar", "/x/web.config"] {
            assert_eq!(call(up, t, HOWDAH_WRITE_UPLOAD), HOWDAH_BLOCK, "{t}");
            let line = take_sink(c).expect("line");
            assert!(line.contains("\"rule\":\"php_write\"") && line.contains("\"action\":\"block\"") && line.contains("upload.php:77"), "{line}");
            assert!(!line.contains("uploads") && !line.contains(".htaccess") && !line.contains("s.php\""), "target leaked: {line}");
        }
        // Benign uploads and every plain write sink (no scoped tier) are allowed.
        for t in ["/x/a.jpg", "/x/a.pdf", "/x/a.txt", "/x/a.json", "/x/a.zip", "/x/a.inc"] {
            assert_eq!(call(up, t, HOWDAH_WRITE_UPLOAD), HOWDAH_ALLOW, "{t}");
        }
        for t in ["/x/s.php", "/x/.htaccess", "/x/.user.ini"] {
            assert_eq!(call(up, t, HOWDAH_WRITE_PLAIN), HOWDAH_ALLOW, "{t}");
            assert_eq!(call(up, t, HOWDAH_WRITE_READ), HOWDAH_ALLOW, "{t}");
        }
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
        // Switchable.
        let c = init("[behavior]\nupload_write = \"off\"");
        begin(c);
        assert_eq!(
            unsafe { howdah_behavior_check_php_write(c, "/a.php".as_ptr() as _, 6, "/x/s.php".as_ptr() as _, 8, HOWDAH_WRITE_UPLOAD) },
            HOWDAH_ALLOW
        );
        unsafe { howdah_free(c) };
        let c = init("[behavior]\nupload_write = \"detect\"");
        begin(c);
        assert_eq!(
            unsafe { howdah_behavior_check_php_write(c, "/a.php".as_ptr() as _, 6, "/x/s.php".as_ptr() as _, 8, HOWDAH_WRITE_UPLOAD) },
            HOWDAH_LOG
        );
        unsafe { howdah_free(c) };
    }

    #[test]
    fn unserialize_capped_fails_closed() {
        let c = init("[sinks.unserialize]\nmode=\"block\"\nallow_classes=[\"A\"]");
        begin(c);
        let payload = "O:1:\"A\":0:{}".repeat(70);
        assert_eq!(sink(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", payload.as_bytes()), HOWDAH_BLOCK);
        assert!(take_sink(c).is_some());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn global_off_silences_sinks() {
        let c = init("mode = \"off\"\n[sinks.command_exec]\nmode=\"block\"");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sink_check_panic_fails_open() {
        let c = init("[sinks.command_exec]\nmode=\"block\"");
        begin(c);
        FORCE_PANIC.with(|f| f.set(true));
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id"), HOWDAH_ALLOW);
        FORCE_PANIC.with(|f| f.set(false));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sink_unknown_id_and_null_are_allow() {
        assert_eq!(unsafe { howdah_sink_check(std::ptr::null_mut(), 0, std::ptr::null(), 0, std::ptr::null(), 0) }, 0);
        assert!(unsafe { howdah_take_sink_log_line(std::ptr::null_mut()) }.is_null());
        let c = init("");
        begin(c);
        assert_eq!(sink(c, 99, "x", b"id"), HOWDAH_ALLOW);
        assert_eq!(sink(c, -1, "x", b"id"), HOWDAH_ALLOW);
        assert_eq!(unsafe { howdah_sink_check(c, 0, std::ptr::null(), 0, std::ptr::null(), 0) }, HOWDAH_LOG);
        unsafe { howdah_free(c) };
    }

    fn ssrf_armed(c: *mut howdah_ctx) -> i32 {
        unsafe { howdah_sink_ssrf_armed(c) }
    }
    fn rec4(a: [u8; 4]) -> [u8; 17] {
        let mut r = [0u8; 17];
        r[0] = 4;
        r[1..5].copy_from_slice(&a);
        r
    }
    fn ssrf(c: *mut howdah_ctx, host: &str, ips: &[[u8; 17]]) -> i32 {
        let flat: Vec<u8> = ips.iter().flatten().copied().collect();
        let s = "http";
        unsafe {
            howdah_sink_check_ssrf(c, s.as_ptr() as _, s.len(), host.as_ptr() as _, host.len(), 80, flat.as_ptr(), ips.len())
        }
    }

    #[test]
    fn ssrf_prepare_act_writes_host_and_port() {
        let u = b"http://user:pw@Example.COM:8080/p?q=1";
        let (mut buf, mut n, mut port) = ([0u8; 64], 0usize, 0u16);
        let r = unsafe { howdah_ssrf_prepare(u.as_ptr(), u.len(), 1, buf.as_mut_ptr(), 64, &mut n, &mut port) };
        assert_eq!(r, 1);
        assert_eq!(&buf[..n], b"example.com");
        assert_eq!(port, 8080);
        // bare host ok when scheme not required; no port -> 0
        let b = b"10.0.0.5";
        let r = unsafe { howdah_ssrf_prepare(b.as_ptr(), b.len(), 0, buf.as_mut_ptr(), 64, &mut n, &mut port) };
        assert_eq!((r, &buf[..n], port), (1, &b"10.0.0.5"[..], 0));
    }

    #[test]
    fn ssrf_prepare_redirect_location_forms() {
        let (mut buf, mut n, mut port) = ([0u8; 64], 0usize, 0u16);
        let mut go = |loc: &str| -> (i32, String) {
            let r = unsafe {
                howdah_ssrf_prepare(loc.as_ptr(), loc.len(), 2, buf.as_mut_ptr(), 64, &mut n, &mut port)
            };
            (r, String::from_utf8_lossy(&buf[..n]).into_owned())
        };
        // Absolute and scheme-relative Locations are new targets.
        assert_eq!(go("http://169.254.169.254/latest/meta-data"), (1, "169.254.169.254".into()));
        assert_eq!(go("//127.0.0.1:8080/x"), (1, "127.0.0.1".into()));
        assert_eq!(go("  //Evil.example/x").0, 1);
        // A relative reference stays on the current host: not a target.
        for rel in ["/admin", "admin", "../x", "?q=1", "#f", ""] {
            assert_eq!(go(rel).0, 0, "{rel:?}");
        }
        // Unknown schemes are the scheme knob's job, not a network target here.
        assert_eq!(go("dict://127.0.0.1:11211/x").0, 0);
    }

    #[test]
    fn ssrf_armed_mask_reflects_knobs() {
        let mask = |toml: &str| {
            let c = init(toml);
            let m = unsafe { howdah_ssrf_armed_mask(c) };
            unsafe { howdah_free(c) };
            m
        };
        // Off by default, and a global block arms nothing.
        assert_eq!(mask(""), 0);
        assert_eq!(mask("mode=\"block\""), 0);
        assert_eq!(mask("[sinks.ssrf]\nmode=\"detect\""), HOWDAH_SSRF_ARM_RANGE);
        // Each knob is independent of `mode` and of the others.
        assert_eq!(mask("[sinks.ssrf]\nrebind=\"detect\""), HOWDAH_SSRF_ARM_REBIND);
        assert_eq!(
            mask("[sinks.ssrf]\nrebind=\"block\""),
            HOWDAH_SSRF_ARM_REBIND | HOWDAH_SSRF_ARM_PIN
        );
        assert_eq!(mask("[sinks.ssrf]\nscheme=\"detect\""), HOWDAH_SSRF_ARM_SCHEME);
        assert_eq!(
            mask("[sinks.ssrf]\nscheme=\"block\""),
            HOWDAH_SSRF_ARM_SCHEME | HOWDAH_SSRF_ARM_PROTOCOLS
        );
        assert_eq!(mask("[sinks.ssrf]\nredirect=\"detect\""), HOWDAH_SSRF_ARM_REDIRECT);
        assert_eq!(mask("[sinks.ssrf]\nredirect=\"block\""), HOWDAH_SSRF_ARM_REDIRECT);
        assert_eq!(
            mask("[sinks.ssrf]\nmode=\"block\"\nrebind=\"block\"\nscheme=\"block\"\nredirect=\"block\""),
            HOWDAH_SSRF_ARM_RANGE
                | HOWDAH_SSRF_ARM_REBIND
                | HOWDAH_SSRF_ARM_PIN
                | HOWDAH_SSRF_ARM_SCHEME
                | HOWDAH_SSRF_ARM_PROTOCOLS
                | HOWDAH_SSRF_ARM_REDIRECT
        );
        // A global off and `enabled = false` silence every knob.
        let all = "[sinks.ssrf]\nmode=\"block\"\nrebind=\"block\"\nscheme=\"block\"\nredirect=\"block\"";
        assert_eq!(mask(&format!("mode=\"off\"\n{all}")), 0);
        assert_eq!(mask(&format!("[sinks]\nenabled=false\n{}", all.trim_start_matches("[sinks.ssrf]\n"))), 0);
        assert_eq!(unsafe { howdah_ssrf_armed_mask(std::ptr::null_mut()) }, 0);
    }

    fn ssrf_kind(c: *mut howdah_ctx, kind: i32, via: &str, host: &str, ips: &[[u8; 17]]) -> i32 {
        let flat: Vec<u8> = ips.iter().flatten().copied().collect();
        unsafe {
            howdah_sink_check_ssrf_kind_at(
                c,
                kind,
                via.as_ptr() as _,
                via.len(),
                host.as_ptr() as _,
                host.len(),
                80,
                flat.as_ptr(),
                ips.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            )
        }
    }

    #[test]
    fn ssrf_rebind_judges_the_connected_address() {
        let c = init("[sinks.ssrf]\nrebind=\"block\"");
        begin(c);
        // The host name looks public, but the address the connection used is loopback.
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REBIND, "curl-connect", "rebind.example", &[rec4([127, 0, 0, 1])]),
            HOWDAH_BLOCK
        );
        let line = take_sink(c).expect("line");
        assert!(line.contains("\"rule\":\"ssrf\"") && line.contains("\"action\":\"block\""), "{line}");
        assert!(
            line.contains("ssrf rebind via curl-connect: host=rebind.example port=80 ip=127.0.0.1 class=loopback"),
            "{line}"
        );
        // A public connected address is fine; so is metadata only via the knob's own class.
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REBIND, "curl-connect", "ok.example", &[rec4([93, 184, 216, 34])]),
            HOWDAH_ALLOW
        );
        assert!(take_sink(c).is_none());
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REBIND, "tcp", "x.example", &[rec4([169, 254, 169, 254])]),
            HOWDAH_BLOCK
        );
        assert!(take_sink(c).expect("line").contains("class=metadata"));
        // allow_hosts still wins (the operator vouched for the destination).
        unsafe { howdah_free(c) };
        let c = init("[sinks.ssrf]\nrebind=\"block\"\nallow_hosts=[\"internal.example\",\"10.0.0.0/8\"]");
        begin(c);
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REBIND, "tcp", "internal.example", &[rec4([127, 0, 0, 1])]),
            HOWDAH_ALLOW
        );
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REBIND, "tcp", "other.example", &[rec4([10, 1, 2, 3])]),
            HOWDAH_ALLOW
        );
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REBIND, "tcp", "other.example", &[rec4([192, 168, 1, 1])]),
            HOWDAH_BLOCK
        );
        unsafe { howdah_free(c) };
        // detect logs and allows; off is silent.
        let c = init("[sinks.ssrf]\nrebind=\"detect\"");
        begin(c);
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REBIND, "curl-connect", "h.example", &[rec4([127, 0, 0, 1])]),
            HOWDAH_LOG
        );
        assert!(take_sink(c).expect("line").contains("\"action\":\"log\""));
        unsafe { howdah_free(c) };
        let c = init("[sinks.ssrf]\nmode=\"block\"");
        begin(c);
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REBIND, "curl-connect", "h.example", &[rec4([127, 0, 0, 1])]),
            HOWDAH_ALLOW,
            "rebind is its own knob: `mode` alone does not arm it"
        );
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn ssrf_redirect_judges_the_hop_target() {
        let c = init("[sinks.ssrf]\nredirect=\"block\"");
        begin(c);
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REDIRECT, "http", "169.254.169.254", &[]),
            HOWDAH_BLOCK,
            "a literal metadata hop needs no resolved address"
        );
        let line = take_sink(c).expect("line");
        assert!(line.contains("ssrf redirect via http: host=169.254.169.254 port=80 ip=169.254.169.254 class=metadata"), "{line}");
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REDIRECT, "https", "evil.example", &[rec4([10, 0, 0, 5])]),
            HOWDAH_BLOCK
        );
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REDIRECT, "https", "cdn.example", &[rec4([93, 184, 216, 34])]),
            HOWDAH_ALLOW
        );
        // An allowlisted hop target is untouched.
        unsafe { howdah_free(c) };
        let c = init("[sinks.ssrf]\nredirect=\"detect\"\nallow_hosts=[\"localhost\"]");
        begin(c);
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REDIRECT, "http", "localhost", &[rec4([127, 0, 0, 1])]),
            HOWDAH_ALLOW
        );
        assert_eq!(
            ssrf_kind(c, HOWDAH_SSRF_KIND_REDIRECT, "http", "127.0.0.1", &[]),
            HOWDAH_LOG
        );
        unsafe { howdah_free(c) };
    }

    fn ssrf_scheme(c: *mut howdah_ctx, via: i32, url: &str) -> i32 {
        unsafe {
            howdah_sink_ssrf_scheme_at(c, via, url.as_ptr() as _, url.len(), std::ptr::null(), 0, std::ptr::null(), 0)
        }
    }

    #[test]
    fn ssrf_scheme_denies_non_http_and_logs_only_the_category() {
        let c = init("[sinks.ssrf]\nscheme=\"block\"");
        begin(c);
        for (u, label) in [
            ("gopher://127.0.0.1:6379/_SECRETCMD", "gopher"),
            ("dict://127.0.0.1:11211/SECRETCMD", "dict"),
            ("file:///etc/SECRETFILE", "file"),
            ("ldap://127.0.0.1/SECRETCMD", "ldap"),
            ("tftp://127.0.0.1/SECRETCMD", "tftp"),
        ] {
            assert_eq!(ssrf_scheme(c, HOWDAH_SSRF_VIA_CURL, u), HOWDAH_BLOCK, "{u}");
            let line = take_sink(c).expect("line");
            assert!(line.contains("\"rule\":\"ssrf\"") && line.contains("\"action\":\"block\""), "{line}");
            assert!(line.contains(&format!("ssrf scheme via curl: scheme={label}")), "{line}");
            assert!(!line.contains("SECRET") && !line.contains("127.0.0.1") && !line.contains("//"), "leaked: {line}");
        }
        for ok in ["http://127.0.0.1/", "https://example.com/x", "example.com/x", "localhost:8080"] {
            assert_eq!(ssrf_scheme(c, HOWDAH_SSRF_VIA_CURL, ok), HOWDAH_ALLOW, "{ok}");
        }
        // Stream functions: only the remote wrappers; local wrappers and phar are untouched.
        assert_eq!(ssrf_scheme(c, HOWDAH_SSRF_VIA_STREAM, "ftp://127.0.0.1/x"), HOWDAH_BLOCK);
        assert!(take_sink(c).expect("line").contains("ssrf scheme via stream: scheme=ftp"));
        for ok in ["file:///etc/hostname", "php://temp", "data://text/plain,hi", "phar:///x.phar/y", "http://h/"] {
            assert_eq!(ssrf_scheme(c, HOWDAH_SSRF_VIA_STREAM, ok), HOWDAH_ALLOW, "{ok}");
        }
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
        // detect logs, off is silent, and the range `mode` does not arm it.
        let c = init("[sinks.ssrf]\nscheme=\"detect\"");
        begin(c);
        assert_eq!(ssrf_scheme(c, HOWDAH_SSRF_VIA_CURL, "gopher://h/"), HOWDAH_LOG);
        assert!(take_sink(c).expect("line").contains("\"action\":\"log\""));
        unsafe { howdah_free(c) };
        let c = init("[sinks.ssrf]\nmode=\"block\"");
        begin(c);
        assert_eq!(ssrf_scheme(c, HOWDAH_SSRF_VIA_CURL, "gopher://h/"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
        assert_eq!(ssrf_scheme(std::ptr::null_mut(), HOWDAH_SSRF_VIA_CURL, "gopher://h/"), HOWDAH_ALLOW);
    }

    #[test]
    fn ssrf_scheme_honours_exceptions_and_fails_open_on_panic() {
        let toml = "[sinks.ssrf]\nscheme=\"block\"\n[[exceptions]]\nrule=\"ssrf\"\nscript=\"/app/trusted.php\"\nreason=\"partner ftp\"";
        let c = init(toml);
        begin(c);
        let (url, s) = ("ftp://partner.example/x", "/app/trusted.php");
        let r = |script: &str| unsafe {
            howdah_sink_ssrf_scheme_at(
                c,
                HOWDAH_SSRF_VIA_CURL,
                url.as_ptr() as _,
                url.len(),
                script.as_ptr() as _,
                script.len(),
                std::ptr::null(),
                0,
            )
        };
        assert_eq!(r(s), HOWDAH_ALLOW, "excepted script");
        assert_eq!(r("/app/other.php"), HOWDAH_BLOCK, "any other script");
        FORCE_PANIC.with(|f| f.set(true));
        assert_eq!(ssrf_scheme(c, HOWDAH_SSRF_VIA_CURL, "gopher://h/"), HOWDAH_ALLOW);
        FORCE_PANIC.with(|f| f.set(false));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn ssrf_pin_entry_ffi_roundtrip() {
        let recs = [rec4([93, 184, 216, 34]), rec4([93, 184, 216, 35])].concat();
        let url = b"https://Example.com:8443/x?y=1";
        let mut out = [0u8; 64];
        let n = unsafe { howdah_ssrf_pin_entry(url.as_ptr(), url.len(), recs.as_ptr(), 2, 1, out.as_mut_ptr(), out.len()) };
        assert_eq!(&out[..n], b"example.com:8443:93.184.216.34,93.184.216.35");
        let n = unsafe { howdah_ssrf_pin_entry(url.as_ptr(), url.len(), recs.as_ptr(), 2, 0, out.as_mut_ptr(), out.len()) };
        assert_eq!(&out[..n], b"example.com:8443:93.184.216.34");
        // Too small a buffer, a literal host, NULLs: nothing.
        assert_eq!(unsafe { howdah_ssrf_pin_entry(url.as_ptr(), url.len(), recs.as_ptr(), 2, 0, out.as_mut_ptr(), 8) }, 0);
        let lit = b"http://127.0.0.1/";
        assert_eq!(unsafe { howdah_ssrf_pin_entry(lit.as_ptr(), lit.len(), recs.as_ptr(), 2, 0, out.as_mut_ptr(), 64) }, 0);
        assert_eq!(unsafe { howdah_ssrf_pin_entry(std::ptr::null(), 0, std::ptr::null(), 0, 0, out.as_mut_ptr(), 64) }, 0);
    }

    #[test]
    fn ssrf_oversize_follows_mode() {
        let c = init("[sinks.ssrf]\nmode=\"block\"");
        begin(c);
        assert_eq!(unsafe { howdah_sink_ssrf_oversize(c) }, HOWDAH_BLOCK);
        let l = unsafe { howdah_take_sink_log_line(c) };
        assert!(!l.is_null());
        let s = unsafe { std::ffi::CStr::from_ptr(l) }.to_string_lossy().into_owned();
        assert!(s.contains("oversize host") && s.contains("ssrf"), "{s}");
        unsafe { howdah_free_str(l) };
        unsafe { howdah_free(c) };
        let c = init("[sinks.ssrf]\nmode=\"detect\"");
        begin(c);
        assert_eq!(unsafe { howdah_sink_ssrf_oversize(c) }, 1);
        unsafe { howdah_free(c) };
        let c = init("");
        begin(c);
        assert_eq!(unsafe { howdah_sink_ssrf_oversize(c) }, HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
        assert_eq!(unsafe { howdah_sink_ssrf_oversize(std::ptr::null_mut()) }, 0);
    }

    #[test]
    fn ssrf_prepare_skips() {
        let (mut buf, mut n, mut port) = ([0u8; 8], 0usize, 0u16);
        let mut run = |i: &[u8], f: i32| unsafe {
            howdah_ssrf_prepare(i.as_ptr(), i.len(), f, buf.as_mut_ptr(), 8, &mut n, &mut port)
        };
        assert_eq!(run(b"/etc/passwd", 1), 0); // local path
        assert_eq!(run(b"unix:///var/run/x.sock", 0), 0);
        assert_eq!(run(b"example.com", 1), 0); // no scheme when required
        assert_eq!(run(b"http://averyveryverylonghost.example/", 1), 2); // oversize, not skip
        let r = unsafe {
            howdah_ssrf_prepare(std::ptr::null(), 0, 1, std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut())
        };
        assert_eq!(r, 0);
    }

    #[test]
    fn phar_arm_block_no_path_in_log() {
        let c = init("[sinks.phar]\nmode=\"block\"\nallow_paths=[\"/srv/app\"]");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_PHAR, "file_get_contents", b"phar:///tmp/secret/evil.phar/x"), HOWDAH_BLOCK);
        let line = take_sink(c).expect("line");
        assert!(line.contains("\"rule\":\"phar\""), "{line}");
        assert!(line.contains("\"action\":\"block\""), "{line}");
        assert!(!line.contains("secret") && !line.contains("evil"), "{line}");
        assert_eq!(sink(c, HOWDAH_SINK_PHAR, "f", b"phar:///srv/app/a.phar"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn phar_default_off_allows() {
        let c = init("");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_PHAR, "f", b"phar:///tmp/x.phar"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn scheme_case_sink_fix_and_detect() {
        let url = b"HTTPS://h.example/secret?token=abc";
        let c = init("");
        assert_eq!(unsafe { howdah_scheme_case_mode(c) }, 2);
        assert_eq!(unsafe { howdah_sink_armed(c, HOWDAH_SINK_SCHEME_CASE) }, 1);
        assert_eq!(sink(c, HOWDAH_SINK_SCHEME_CASE, "https", url), HOWDAH_LOG);
        let line = take_sink(c).unwrap();
        assert!(line.contains("\"rule\":\"tls_scheme_case\""), "{line}");
        assert!(line.contains("lowercased"), "{line}");
        assert!(!line.contains("secret") && !line.contains("token") && !line.contains("h.example"), "{line}");
        // lowercase: nothing.
        assert_eq!(sink(c, HOWDAH_SINK_SCHEME_CASE, "https", b"https://h/"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        assert_eq!(unsafe { howdah_scheme_case_len(url.as_ptr() as _, url.len()) }, 5);
        unsafe { howdah_free(c) };
        let c = init("[sinks.scheme_case]\nmode=\"detect\"");
        assert_eq!(unsafe { howdah_scheme_case_mode(c) }, 1);
        assert_eq!(sink(c, HOWDAH_SINK_SCHEME_CASE, "https", url), HOWDAH_LOG);
        assert!(take_sink(c).unwrap().contains("not fixed"));
        unsafe { howdah_free(c) };
        let c = init("[sinks.scheme_case]\nmode=\"off\"");
        assert_eq!(unsafe { howdah_scheme_case_mode(c) }, 0);
        assert_eq!(unsafe { howdah_sink_armed(c, HOWDAH_SINK_SCHEME_CASE) }, 0);
        assert_eq!(sink(c, HOWDAH_SINK_SCHEME_CASE, "https", url), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn mysql_escape_sink_fix_detect_off() {
        let c = init("");
        assert_eq!(unsafe { howdah_mysql_escape_mode(c) }, 2);
        assert_eq!(sink(c, HOWDAH_SINK_MYSQL_ESCAPE, "escape_string", b""), HOWDAH_LOG);
        let line = take_sink(c).unwrap();
        assert!(line.contains("\"rule\":\"mysql_escape\"") && line.contains("\"action\":\"log\""), "{line}");
        assert!(line.contains("escaped correctly"), "{line}");
        unsafe { howdah_free(c) };
        // Never a block, whatever the global mode: a ban list must not feed on it.
        let c = init("mode=\"block\"\n[sinks]\nmode=\"block\"\nobserve=true");
        assert_eq!(sink(c, HOWDAH_SINK_MYSQL_ESCAPE, "escape_string", b""), HOWDAH_LOG);
        assert!(!take_sink(c).unwrap().contains("proposed"));
        unsafe { howdah_free(c) };
        let c = init("[sinks.mysql_escape]\nmode=\"detect\"");
        assert_eq!(unsafe { howdah_mysql_escape_mode(c) }, 1);
        assert_eq!(sink(c, HOWDAH_SINK_MYSQL_ESCAPE, "escape_string", b""), HOWDAH_LOG);
        assert!(take_sink(c).unwrap().contains("not fixed"));
        unsafe { howdah_free(c) };
        let c = init("[sinks.mysql_escape]\nmode=\"off\"");
        assert_eq!(unsafe { howdah_mysql_escape_mode(c) }, 0);
        assert_eq!(sink(c, HOWDAH_SINK_MYSQL_ESCAPE, "escape_string", b""), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
        let b = b"\x81'";
        assert_eq!(unsafe { howdah_gb18030_stray_lead(b.as_ptr() as _, b.len()) }, 1);
        assert_eq!(unsafe { howdah_gb18030_stray_lead(std::ptr::null(), 3) }, 0);
    }

    #[test]
    fn phar_signature_sink_block_detect_off() {
        let c = init("");
        assert_eq!(unsafe { howdah_sink_armed(c, HOWDAH_SINK_PHAR_SIG) }, 1);
        assert_eq!(sink(c, HOWDAH_SINK_PHAR_SIG, "phar", b"downgrade"), HOWDAH_BLOCK);
        let line = take_sink(c).unwrap();
        assert!(line.contains("\"rule\":\"phar_signature\"") && line.contains("signature-downgrade"), "{line}");
        assert!(!line.contains(".phar") && !line.contains("/"), "{line}");
        // indeterminate is detect-only even in block mode
        assert_eq!(sink(c, HOWDAH_SINK_PHAR_SIG, "phar", b"indeterminate"), HOWDAH_LOG);
        assert!(take_sink(c).unwrap().contains("signature-indeterminate"));
        assert_eq!(sink(c, HOWDAH_SINK_PHAR_SIG, "phar", b"other"), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
        let c = init("[sinks.phar]\nsignature=\"detect\"");
        assert_eq!(sink(c, HOWDAH_SINK_PHAR_SIG, "phar", b"downgrade"), HOWDAH_LOG);
        unsafe { howdah_free(c) };
        let c = init("[sinks.phar]\nsignature=\"off\"");
        assert_eq!(unsafe { howdah_sink_armed(c, HOWDAH_SINK_PHAR_SIG) }, 0);
        assert_eq!(sink(c, HOWDAH_SINK_PHAR_SIG, "phar", b"downgrade"), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn phar_sig_classify_ffi() {
        unsafe extern "C" fn rd(ctx: *mut c_void, off: u64, buf: *mut u8, len: usize) -> i32 {
            let d = &*(ctx as *const Vec<u8>);
            let o = off as usize;
            if o + len > d.len() {
                return 0;
            }
            std::ptr::copy_nonoverlapping(d[o..].as_ptr(), buf, len);
            1
        }
        let mut v = b"<?php __HALT_COMPILER();".to_vec();
        v.extend_from_slice(&[1u8; 16]);
        v.extend_from_slice(&0x11u32.to_le_bytes());
        v.extend_from_slice(b"GBMB");
        let p = &v as *const Vec<u8> as *mut c_void;
        assert_eq!(unsafe { howdah_phar_sig_classify(v.len() as u64, Some(rd), p) }, 0);
        let n = v.len();
        v[n - 8] = 4;
        assert_eq!(unsafe { howdah_phar_sig_classify(n as u64, Some(rd), p) }, 1);
        assert_eq!(unsafe { howdah_phar_sig_classify(n as u64, None, p) }, 2);
    }

    #[test]
    fn ssrf_armed_reflects_mode() {
        let c = init("");
        assert_eq!(ssrf_armed(c), 0);
        unsafe { howdah_free(c) };
        let c = init("[sinks.ssrf]\nmode=\"detect\"");
        assert_eq!(ssrf_armed(c), 1);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
        let c = init("mode=\"off\"\n[sinks.ssrf]\nmode=\"block\"");
        assert_eq!(ssrf_armed(c), 0);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn behavior_ffi_smoke() {
        let p = "/u/x.php";
        let exec = |c: *mut howdah_ctx| unsafe { howdah_behavior_check_exec_dir(c, p.as_ptr() as _, p.len()) };
        let c = init("[behavior]\ndeny_exec_dirs=[\"/u\"]");
        assert_eq!(exec(c), HOWDAH_LOG);
        let line = take_sink(c).unwrap();
        assert!(line.contains("upload_exec") || line.contains("UploadExec"), "{line}");
        assert!(!line.contains("x.php"));
        unsafe { howdah_free(c) };
        let c = init("[behavior]\nmode=\"block\"\ndeny_exec_dirs=[\"/u\"]");
        assert_eq!(exec(c), HOWDAH_BLOCK);
        assert!(take_sink(c).is_some());
        unsafe { howdah_free(c) };
        let c = init("[behavior]\nmode=\"block\"\ndeny_exec_dirs=[\"/u\"]");
        let o = "/safe/x.php";
        assert_eq!(unsafe { howdah_behavior_check_exec_dir(c, o.as_ptr() as _, o.len()) }, HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
        assert_eq!(unsafe { howdah_behavior_check_exec_dir(std::ptr::null_mut(), p.as_ptr() as _, p.len()) }, 0);
    }

    #[test]
    fn behavior_line_takes_script_identity_only_when_asked() {
        let p = "/u/x.php";
        let exec = |c: *mut howdah_ctx| unsafe { howdah_behavior_check_exec_dir(c, p.as_ptr() as _, p.len()) };
        let sha = [0x5au8; 32];
        let cfg = "[behavior]\ndeny_exec_dirs=[\"/u\"]";
        // Nothing pending: not wanted, and set is a no-op.
        let c = init(cfg);
        begin(c);
        unsafe {
            assert_eq!(howdah_sink_log_wants_script(c), 0);
            howdah_sink_log_set_script(c, sha.as_ptr(), 32, 7, 33);
            assert!(take_sink(c).is_none());
            assert_eq!(howdah_sink_log_wants_script(std::ptr::null_mut()), 0);
            howdah_sink_log_set_script(std::ptr::null_mut(), sha.as_ptr(), 32, 7, 33);
        }
        // A finding the glue adds nothing to is the line as it always was.
        assert_eq!(exec(c), HOWDAH_LOG);
        assert_eq!(unsafe { howdah_sink_log_wants_script(c) }, 1);
        let plain: serde_json::Value = serde_json::from_str(&take_sink(c).unwrap()).unwrap();
        assert_eq!(plain.as_object().unwrap().len(), 11, "{plain}");
        assert_eq!(unsafe { howdah_sink_log_wants_script(c) }, 0, "taking the line ends the offer");
        // With identity: the three keys, same line otherwise.
        assert_eq!(exec(c), HOWDAH_LOG);
        unsafe { howdah_sink_log_set_script(c, sha.as_ptr(), 32, 1_792_864_974, 33) };
        assert_eq!(unsafe { howdah_sink_log_wants_script(c) }, 0, "set once");
        let v: serde_json::Value = serde_json::from_str(&take_sink(c).unwrap()).unwrap();
        assert_eq!(v["script_sha256"], "5a".repeat(32));
        assert_eq!(v["script_mtime"], 1_792_864_974i64);
        assert_eq!(v["script_uid"], 33);
        assert_eq!(v["rule"], "upload_exec");
        assert_eq!(v["layer"], 4);
        for k in ["action", "reason", "rule", "request_id", "uri", "method", "client_ip", "schema", "version", "layer"] {
            assert_eq!(v[k], plain[k], "{k}");
        }
        // No digest (unreadable / oversize): mtime and uid only.
        assert_eq!(exec(c), HOWDAH_LOG);
        unsafe { howdah_sink_log_set_script(c, std::ptr::null(), 0, 5, 0) };
        let v: serde_json::Value = serde_json::from_str(&take_sink(c).unwrap()).unwrap();
        assert!(v.get("script_sha256").is_none(), "{v}");
        assert_eq!(v["script_mtime"], 5);
        assert_eq!(v["script_uid"], 0);
        // A wrong-length digest is dropped, not truncated or padded.
        assert_eq!(exec(c), HOWDAH_LOG);
        unsafe { howdah_sink_log_set_script(c, sha.as_ptr(), 20, 5, 0) };
        assert!(!take_sink(c).unwrap().contains("script_sha256"));
        // A stale offer never survives a new request or leaks onto a Layer-3 line.
        assert_eq!(exec(c), HOWDAH_LOG);
        begin(c);
        assert_eq!(unsafe { howdah_sink_log_wants_script(c) }, 0);
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id"), HOWDAH_LOG);
        assert_eq!(unsafe { howdah_sink_log_wants_script(c) }, 0, "layer 3 is not offered");
        unsafe { howdah_sink_log_set_script(c, sha.as_ptr(), 32, 7, 33) };
        assert!(!take_sink(c).unwrap().contains("script_"));
        unsafe { howdah_free(c) };
        // The knob off: never offered, the line is unchanged.
        let c = init("[behavior]\nscript_identity=false\ndeny_exec_dirs=[\"/u\"]");
        assert_eq!(exec(c), HOWDAH_LOG);
        assert_eq!(unsafe { howdah_sink_log_wants_script(c) }, 0);
        unsafe { howdah_sink_log_set_script(c, sha.as_ptr(), 32, 7, 33) };
        assert!(!take_sink(c).unwrap().contains("script_"));
        unsafe { howdah_free(c) };
        // An allowed call offers nothing.
        let c = init(cfg);
        let o = "/safe/x.php";
        assert_eq!(unsafe { howdah_behavior_check_exec_dir(c, o.as_ptr() as _, o.len()) }, HOWDAH_ALLOW);
        assert_eq!(unsafe { howdah_sink_log_wants_script(c) }, 0);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn behavior_observe_never_blocks_and_proposes() {
        let p = "/u/x.php";
        let c = init("[behavior]\nobserve=true\nmode=\"block\"\ndeny_exec_dirs=[\"/u\"]");
        assert_eq!(unsafe { howdah_behavior_check_exec_dir(c, p.as_ptr() as _, p.len()) }, HOWDAH_LOG);
        let line = take_sink(c).unwrap();
        assert!(line.contains("proposed"), "{line}");
        assert!(!line.contains("x.php"));
        unsafe { howdah_free(c) };
        let c = init("[behavior]\nobserve=true\nallow_exec_binaries=[]");
        let (caller, prog) = ("/var/www/a.php", "/usr/bin/gs");
        let r = unsafe { howdah_behavior_check_binary(c, caller.as_ptr() as _, caller.len(), prog.as_ptr() as _, prog.len()) };
        assert_eq!(r, HOWDAH_LOG);
        assert!(take_sink(c).unwrap().contains("proposed"));
        unsafe { howdah_free(c) };
        let c = init("[behavior]\nmode=\"block\"\ndeny_exec_dirs=[\"/u\"]");
        assert_eq!(unsafe { howdah_behavior_check_exec_dir(c, p.as_ptr() as _, p.len()) }, HOWDAH_BLOCK);
        assert!(!take_sink(c).unwrap().contains("proposed"));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn behavior_ffi_other_checks_and_armed() {
        let c = init(
            "[behavior]\nmode=\"block\"\ndeny_exec_dirs=[\"/u\"]\nallow_exec_binaries=[\"git\"]\nallow_egress_hosts=[\"ok.example\"]\ndeny_php_writes=true",
        );
        let (caller, prog, host, tgt) = ("/u/a.php", "/bin/nc", "evil.example", "/u/w.php");
        unsafe {
            assert_eq!(howdah_behavior_check_binary(c, caller.as_ptr() as _, caller.len(), prog.as_ptr() as _, prog.len()), HOWDAH_BLOCK);
            assert_eq!(howdah_behavior_check_egress(c, caller.as_ptr() as _, caller.len(), host.as_ptr() as _, host.len()), HOWDAH_BLOCK);
            assert_eq!(howdah_behavior_check_php_write(c, caller.as_ptr() as _, caller.len(), tgt.as_ptr() as _, tgt.len(), 1), HOWDAH_BLOCK);
            assert_eq!(howdah_behavior_check_php_write(c, caller.as_ptr() as _, caller.len(), tgt.as_ptr() as _, tgt.len(), 0), HOWDAH_ALLOW);
            for f in 0..4 {
                assert_eq!(howdah_behavior_armed(c, f), 1);
            }
            assert_eq!(howdah_behavior_egress_active(c), 1);
            assert_eq!(howdah_behavior_armed(c, 99), 0);
            assert_eq!(howdah_behavior_armed(std::ptr::null_mut(), 0), 0);
            howdah_free(c);
        }
        let c = init("");
        unsafe {
            for f in 0..4 {
                assert_eq!(howdah_behavior_armed(c, f), 0);
            }
            assert_eq!(howdah_behavior_egress_active(c), 0);
            howdah_free(c);
        }
        let c = init("mode=\"off\"\n[behavior]\ndeny_exec_dirs=[\"/u\"]");
        unsafe {
            assert_eq!(howdah_behavior_armed(c, HOWDAH_BEHAVIOR_EXEC_DIR), 0);
            howdah_free(c);
        }
    }

    #[test]
    fn behavior_ffi_panic_fails_open() {
        let c = init("[behavior]\nmode=\"block\"\ndeny_exec_dirs=[\"/u\"]");
        FORCE_PANIC.with(|f| f.set(true));
        let p = "/u/x.php";
        let r = unsafe { howdah_behavior_check_exec_dir(c, p.as_ptr() as _, p.len()) };
        FORCE_PANIC.with(|f| f.set(false));
        assert_eq!(r, HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sink_armed_per_sink() {
        let c = init("");
        unsafe {
            assert_eq!(howdah_sink_armed(c, HOWDAH_SINK_PHAR), 0);
            assert_eq!(howdah_sink_armed(c, HOWDAH_SINK_SSRF), 0);
            howdah_free(c);
        }
        let c = init("[sinks.phar]\nmode=\"detect\"");
        unsafe {
            assert_eq!(howdah_sink_armed(c, HOWDAH_SINK_PHAR), 1);
            assert_eq!(howdah_sink_armed(c, HOWDAH_SINK_SSRF), 0);
            assert_eq!(howdah_sink_armed(c, 99), 0);
            howdah_free(c);
            assert_eq!(howdah_sink_armed(std::ptr::null_mut(), HOWDAH_SINK_PHAR), 0);
        }
    }

    #[test]
    fn ssrf_armed_null_ctx_zero() {
        assert_eq!(ssrf_armed(std::ptr::null_mut()), 0);
    }

    #[test]
    fn ssrf_loopback_blocks_when_block() {
        let c = init("[sinks.ssrf]\nmode=\"block\"");
        begin(c);
        assert_eq!(ssrf(c, "evil.example", &[rec4([127, 0, 0, 1])]), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("\"action\":\"block\""));
        assert_eq!(ssrf(c, "ok.example", &[rec4([8, 8, 8, 8])]), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        let mut v6 = [0u8; 17];
        v6[0] = 6;
        v6[16] = 1;
        assert_eq!(ssrf(c, "v6.example", &[v6]), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("ip=::1"));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn ssrf_literal_only_no_resolve() {
        let c = init("[sinks.ssrf]\nmode=\"block\"");
        begin(c);
        assert_eq!(ssrf(c, "2130706433", &[]), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("class=loopback"));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn ssrf_allow_host_allows() {
        let c = init("[sinks.ssrf]\nmode=\"block\"\nallow_hosts=[\"internal.example\",\"10.0.0.0/8\"]");
        begin(c);
        assert_eq!(ssrf(c, "internal.example", &[rec4([127, 0, 0, 1])]), HOWDAH_ALLOW);
        assert_eq!(ssrf(c, "other.example", &[rec4([10, 1, 2, 3])]), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        assert_eq!(ssrf(c, "other.example", &[rec4([192, 168, 1, 1])]), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn ssrf_reason_has_class_not_url() {
        let c = init("[sinks.ssrf]\nmode=\"detect\"");
        begin(c);
        assert_eq!(ssrf(c, "user:pw@127.0.0.1/admin?token=secret", &[rec4([127, 0, 0, 1])]), HOWDAH_LOG);
        let line = take_sink(c).unwrap();
        assert!(line.contains("\"rule\":\"ssrf\""), "{line}");
        assert!(line.contains("class=loopback") && line.contains("host=127.0.0.1 port=80 ip=127.0.0.1"), "{line}");
        for bad in ["@", "user", "pw", "/admin", "?", "secret"] {
            assert!(!line.contains(bad), "leaked {bad:?}: {line}");
        }
        unsafe { howdah_free(c) };
    }

    #[test]
    fn ssrf_log_host_cut_before_userinfo_strip() {
        let c = init("[sinks.ssrf]\nmode=\"detect\"");
        begin(c);
        let cases = [
            ("evilhost/path?x=a@b.com", "host=evilhost port=80"),
            ("example.com/cb?email=a@b.com", "host=example.com port=80"),
            ("u:p@ss@host", "host=host port=80"),
            ("user:pw@127.0.0.1/admin?token=secret", "host=127.0.0.1 port=80"),
            ("[::1]:80", "host=[::1]:80 port=80"),
        ];
        for (h, want) in cases {
            assert_eq!(ssrf(c, h, &[rec4([127, 0, 0, 1])]), HOWDAH_LOG, "{h}");
            let line = take_sink(c).unwrap();
            assert!(line.contains(want), "{h}: {line}");
            for bad in ["b.com", "@", "ss@", "u:p"] {
                assert!(!line.contains(bad), "{h} leaked {bad:?}: {line}");
            }
        }
        unsafe { howdah_free(c) };
    }

    #[test]
    fn ssrf_resolve_failure_fails_open() {
        let c = init("[sinks.ssrf]\nmode=\"block\"");
        begin(c);
        assert_eq!(ssrf(c, "nonexistent.example", &[]), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn panic_in_check_fails_open() {
        let c = init("[sinks.ssrf]\nmode=\"block\"");
        begin(c);
        FORCE_PANIC.with(|f| f.set(true));
        assert_eq!(ssrf(c, "2130706433", &[]), HOWDAH_ALLOW);
        FORCE_PANIC.with(|f| f.set(false));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn null_ctx_guarded() {
        let n = std::ptr::null();
        assert_eq!(unsafe { howdah_sink_check_ssrf(std::ptr::null_mut(), n, 0, n, 0, 0, std::ptr::null(), 0) }, HOWDAH_ALLOW);
        let c = init("[sinks.ssrf]\nmode=\"block\"");
        begin(c);
        assert_eq!(unsafe { howdah_sink_check_ssrf(c, n, 0, n, 0, 0, std::ptr::null(), 5) }, HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn log_config_accessor() {
        use crate::config::LogDestination;
        assert_eq!(unsafe { howdah_log_config(std::ptr::null()) }, crate::config::LogConfig::default());
        let c = init("[log]\ndestination = \"syslog\"\nsyslog_ident = \"shop\"\nexec = \"/usr/local/bin/h\"");
        let l = unsafe { howdah_log_config(c) };
        assert_eq!(l.destination(), LogDestination::Syslog);
        assert_eq!(l.ident(), "shop");
        assert_eq!(l.exec.as_deref(), Some("/usr/local/bin/h"));
        unsafe { howdah_free(c) };
        // A config the core rejects falls back to safe defaults, [log] included.
        let c = init("[log]\nexec = \"relative\"");
        assert_eq!(unsafe { howdah_log_config(c) }, crate::config::LogConfig::default());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sink_hook_plan_follows_config() {
        assert_eq!(unsafe { howdah_sink_hook_plan(std::ptr::null_mut()) }, HOWDAH_HOOK_PLAN_NONE);
        // Shipped defaults: the include firewall is on -> the hook is needed;
        // auto picks compile (firewall + eval are compile-covered), JIT stays on.
        let c = init("");
        assert_eq!(unsafe { howdah_sink_hook_plan(c) }, HOWDAH_HOOK_PLAN_COMPILE | (HOWDAH_HOOK_WHY_INCLUDE_FIREWALL << 4));
        unsafe { howdah_free(c) };
        let c = init("[sinks]\nhook = \"compile\"");
        assert_eq!(unsafe { howdah_sink_hook_plan(c) }, HOWDAH_HOOK_PLAN_COMPILE | (HOWDAH_HOOK_WHY_CONFIGURED << 4));
        unsafe { howdah_free(c) };
        let c = init("[sinks]\nhook = \"opcode\"");
        assert_eq!(unsafe { howdah_sink_hook_plan(c) }, HOWDAH_HOOK_PLAN_OPCODE | (HOWDAH_HOOK_WHY_CONFIGURED << 4));
        unsafe { howdah_free(c) };
        // include allow_paths flips auto to opcode.
        let c = init("[sinks.include]\nallow_paths = [\"/srv/app\"]");
        assert_eq!(unsafe { howdah_sink_hook_plan(c) }, HOWDAH_HOOK_PLAN_OPCODE | (HOWDAH_HOOK_WHY_INCLUDE_ALLOW_PATHS << 4));
        unsafe { howdah_free(c) };
        // Layer 4 deny_exec_dirs flips auto to opcode even with sinks disabled.
        let c = init("[sinks]\nenabled = false\n[behavior]\ndeny_exec_dirs = [\"/var/www/uploads\"]");
        assert_eq!(unsafe { howdah_sink_hook_plan(c) }, HOWDAH_HOOK_PLAN_OPCODE | (HOWDAH_HOOK_WHY_DENY_EXEC_DIRS << 4));
        unsafe { howdah_free(c) };
        // eval off but the firewall is on by default -> still compile.
        let c = init("[sinks.eval]\nmode = \"off\"");
        assert_eq!(unsafe { howdah_sink_hook_plan(c) }, HOWDAH_HOOK_PLAN_COMPILE | (HOWDAH_HOOK_WHY_INCLUDE_FIREWALL << 4));
        unsafe { howdah_free(c) };
        // Nothing armed (firewall + eval off), or global off / disabled: NONE.
        for toml in [
            "[sinks.include]\nwrapper = \"off\"\npoison = \"off\"\n[sinks.eval]\nmode = \"off\"",
            "[sinks]\nenabled = false",
            "mode = \"off\"\n[behavior]\ndeny_exec_dirs = [\"/x\"]",
        ] {
            let c = init(toml);
            assert_eq!(unsafe { howdah_sink_hook_plan(c) }, HOWDAH_HOOK_PLAN_NONE, "{toml}");
            unsafe { howdah_free(c) };
        }
    }

    fn mail(c: *mut howdah_ctx, headers: &[u8], params: &[u8]) -> i32 {
        unsafe {
            howdah_sink_check_mail(
                c,
                headers.as_ptr() as _,
                headers.len(),
                params.as_ptr() as _,
                params.len(),
            )
        }
    }

    #[test]
    fn legacy_sinks_log_by_default_block_when_armed_and_never_log_the_argument() {
        // Shipped defaults: every legacy sink inherits detect.
        let c = init("");
        begin(c);
        assert_eq!(mail(c, b"From: a@b.c", b"-fa@b.c"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        assert_eq!(mail(c, b"From: a@b.c", b"-Oqueue=/tmp/SECRETDIR"), HOWDAH_LOG);
        let l = take_sink(c).unwrap();
        assert!(l.contains("\"rule\":\"mail_injection\"") && l.contains("\"layer\":3"), "{l}");
        assert!(!l.contains("SECRETDIR") && !l.contains("-O"), "{l}");
        assert_eq!(mail(c, b"X: 1\r\n\r\nSECRETBODY", b""), HOWDAH_LOG);
        assert!(!take_sink(c).unwrap().contains("SECRETBODY"));
        assert_eq!(sink(c, HOWDAH_SINK_PREG_EVAL, "preg_replace", b"/SECRETPAT/e"), HOWDAH_LOG);
        let l = take_sink(c).unwrap();
        assert!(l.contains("\"rule\":\"preg_eval\"") && !l.contains("SECRETPAT"), "{l}");
        assert_eq!(sink(c, HOWDAH_SINK_PREG_EVAL, "preg_replace", b"/x/i"), HOWDAH_ALLOW);
        assert_eq!(sink(c, HOWDAH_SINK_CREATE_FUNCTION, "create_function", b"return SECRETCODE;"), HOWDAH_LOG);
        let l = take_sink(c).unwrap();
        assert!(l.contains("\"rule\":\"create_function\"") && !l.contains("SECRETCODE"), "{l}");
        assert_eq!(sink(c, HOWDAH_SINK_ASSERT, "assert", b"SECRETEXPR"), HOWDAH_LOG);
        assert!(take_sink(c).unwrap().contains("\"rule\":\"assert_string\""));
        assert_eq!(sink(c, HOWDAH_SINK_CALLBACK, "array_map", b"system"), HOWDAH_LOG);
        let l = take_sink(c).unwrap();
        assert!(l.contains("\"rule\":\"dangerous_callback\"") && l.contains("'system' via array_map"), "{l}");
        assert_eq!(sink(c, HOWDAH_SINK_CALLBACK, "array_map", b"trim"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        // xml has its own flag-aware entry point (xml_check below); the
        // one-argument path never reports it.
        assert_eq!(
            sink(c, HOWDAH_SINK_XML, "simplexml_load_string", b"<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///SECRETPATH\">]><r/>"),
            HOWDAH_ALLOW
        );
        assert!(take_sink(c).is_none());
        assert_eq!(sink(c, HOWDAH_SINK_TLS, "curl_setopt", b"verifypeer"), HOWDAH_LOG);
        let l = take_sink(c).unwrap();
        assert!(l.contains("\"rule\":\"tls_verify\"") && l.contains("VERIFYPEER"), "{l}");
        assert_eq!(sink(c, HOWDAH_SINK_TLS, "curl_setopt", b"other"), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };

        // Armed: block, except tls which is detect-only (clamped to log).
        let c = init("[sinks]\nmode=\"block\"");
        begin(c);
        assert_eq!(mail(c, b"", b"-X/tmp/f"), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("\"action\":\"block\""));
        assert_eq!(sink(c, HOWDAH_SINK_PREG_EVAL, "preg_replace", b"/a/e"), HOWDAH_BLOCK);
        assert_eq!(sink(c, HOWDAH_SINK_CREATE_FUNCTION, "create_function", b"1;"), HOWDAH_BLOCK);
        assert_eq!(sink(c, HOWDAH_SINK_ASSERT, "assert", b"1"), HOWDAH_BLOCK);
        assert_eq!(sink(c, HOWDAH_SINK_CALLBACK, "call_user_func", b"\\exec"), HOWDAH_BLOCK);
        assert_eq!(sink(c, HOWDAH_SINK_TLS, "curl_setopt_array", b"verifyhost"), HOWDAH_LOG);
        let l = take_sink(c).unwrap();
        assert!(l.contains("\"action\":\"log\"") && l.contains("VERIFYHOST"), "{l}");
        unsafe { howdah_free(c) };

        // Per-sink off and global off: silent; armed flags follow.
        let c = init("[sinks.callback]\nmode=\"off\"");
        begin(c);
        assert_eq!(sink(c, HOWDAH_SINK_CALLBACK, "array_map", b"system"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe {
            assert_eq!(howdah_sink_armed(c, HOWDAH_SINK_CALLBACK), 0);
            assert_eq!(howdah_sink_armed(c, HOWDAH_SINK_MAIL), 1);
            assert_eq!(howdah_sink_armed(c, HOWDAH_SINK_TLS), 1);
            assert_eq!(howdah_sink_xml_deny_external_entities(c), 0);
            howdah_free(c);
        }
        let c = init("mode=\"off\"\n[sinks.xml]\nexternal_entities=\"deny\"");
        begin(c);
        assert_eq!(mail(c, b"", b"-X/tmp/f"), HOWDAH_ALLOW);
        unsafe {
            assert_eq!(howdah_sink_xml_deny_external_entities(c), 0);
            howdah_free(c);
        }
        let c = init("[sinks.xml]\nexternal_entities=\"deny\"");
        unsafe {
            assert_eq!(howdah_sink_xml_deny_external_entities(c), 1);
            assert_eq!(howdah_sink_xml_deny_external_entities(std::ptr::null_mut()), 0);
            assert_eq!(howdah_sink_check_mail(std::ptr::null_mut(), std::ptr::null(), 0, std::ptr::null(), 0), HOWDAH_ALLOW);
            assert_eq!(howdah_sink_check_mail(c, std::ptr::null(), 0, std::ptr::null(), 0), HOWDAH_ALLOW);
            howdah_free(c);
        }
    }

    fn xml_check(c: *mut howdah_ctx, name: &str, doc: &[u8], flags: i64, caps: i32) -> i32 {
        unsafe {
            howdah_sink_check_xml(
                c,
                name.as_ptr() as _,
                name.len(),
                doc.as_ptr() as _,
                doc.len(),
                flags,
                caps,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            )
        }
    }

    const XXE_DOC: &[u8] =
        b"<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///SECRETPATH\">]><r>&x;</r>";
    const SVG_DOC: &[u8] = b"<?xml version=\"1.0\"?><!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\"><svg/>";

    #[test]
    fn xxe_blocks_only_a_dangerous_flag_with_an_external_entity_by_default() {
        // Shipped config: no [sinks] section at all, global detect. The xxe rule
        // still enforces (like cgi_arg_injection), and only on flag AND entity.
        let c = init("");
        begin(c);
        let strip = HOWDAH_XML_CAN_STRIP;
        // dangerous flag + external entity: stripped (block), logged as block,
        // document never logged, flags named from a fixed vocabulary.
        assert_eq!(xml_check(c, "simplexml_load_string", XXE_DOC, 2, strip), HOWDAH_STRIP);
        let l = take_sink(c).unwrap();
        assert!(l.contains("\"rule\":\"xxe\"") && l.contains("\"layer\":3"), "{l}");
        assert!(l.contains("\"action\":\"block\"") && l.contains("LIBXML_NOENT"), "{l}");
        assert!(l.contains("dangerous flags removed, parse continued"), "{l}");
        assert!(!l.contains("SECRETPATH") && !l.contains("passwd"), "{l}");
        // every dangerous flag, and combinations
        for f in [4, 8, 16, 2 | 4, 14, 30, 2 | 16384, 2 | 1 << 19] {
            assert_eq!(xml_check(c, "DOMDocument::loadXML", XXE_DOC, f, strip), HOWDAH_STRIP, "flags {f}");
            assert!(take_sink(c).is_some());
        }
        // no dangerous flag: silent, whatever the document
        for f in [0, 1, 32, 64, 256, 1024, 2048, 16384, 1 << 19] {
            assert_eq!(xml_check(c, "simplexml_load_string", XXE_DOC, f, strip), HOWDAH_ALLOW, "flags {f}");
            assert!(take_sink(c).is_none());
        }
        // A bare DOCTYPE / SAML / SVG / Office-style document: never blocked
        // under any flags; a bare external DTD logs only when a flag fetches it.
        for f in [0, 2, 4, 8, 16, 30, 31] {
            for doc in [
                &b"<!DOCTYPE html><html/>"[..],
                b"<?xml version=\"1.0\"?><samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\"/>",
                b"<?xml version=\"1.0\"?><!DOCTYPE r [<!ELEMENT r ANY><!ENTITY co \"ACME\">]><r>&co;</r>",
                SVG_DOC,
            ] {
                let a = xml_check(c, "DOMDocument::loadXML", doc, f, strip);
                assert!(a == HOWDAH_ALLOW || a == HOWDAH_LOG, "flags {f}: {a}");
                let line = take_sink(c);
                assert_eq!(a == HOWDAH_LOG, line.is_some());
                if let Some(line) = line {
                    assert!(f & 12 != 0 && line.contains("external DTD") && line.contains("\"action\":\"log\""), "{line}");
                }
            }
        }
        // Without the strip capability a block refuses the call.
        assert_eq!(xml_check(c, "simplexml_load_string", XXE_DOC, 2, 0), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("call refused"));
        // libxml before 2.9 resolves entities whatever the flags: flags 0 is
        // not a pass, and the flags cannot be stripped, so the call is refused.
        let old = HOWDAH_XML_CAN_STRIP | HOWDAH_XML_ENGINE_IGNORES_FLAGS;
        assert_eq!(xml_check(c, "simplexml_load_string", XXE_DOC, 0, old), HOWDAH_BLOCK);
        let l = take_sink(c).unwrap();
        assert!(l.contains("before 2.9") && l.contains("call refused") && !l.contains("SECRETPATH"), "{l}");
        assert_eq!(xml_check(c, "simplexml_load_string", b"<r/>", 0, old), HOWDAH_ALLOW);
        // an entity bomb is the same class
        let mut bomb = String::from("<!DOCTYPE l [<!ENTITY a0 \"lol\">");
        for k in 1..=9 {
            bomb.push_str(&format!("<!ENTITY a{k} \"{}\">", format!("&a{};", k - 1).repeat(10)));
        }
        bomb.push_str("]><l>&a9;</l>");
        assert_eq!(xml_check(c, "simplexml_load_string", bomb.as_bytes(), 2, strip), HOWDAH_STRIP);
        assert!(take_sink(c).unwrap().contains("expand past 1 MiB"));
        assert_eq!(xml_check(c, "simplexml_load_string", bomb.as_bytes(), 0, strip), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };

        // Shipped howdah.mode = detect and an explicit [sinks] detect do not
        // soften it; sinks off does not either (own knob); global off does.
        let c = init("[sinks]\nmode=\"detect\"");
        begin(c);
        assert_eq!(xml_check(c, "simplexml_load_string", XXE_DOC, 2, strip), HOWDAH_STRIP);
        unsafe { howdah_free(c) };
        let c = init("mode=\"off\"");
        begin(c);
        assert_eq!(xml_check(c, "simplexml_load_string", XXE_DOC, 2, strip), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
        let c = init("[sinks]\nenabled=false");
        begin(c);
        assert_eq!(xml_check(c, "simplexml_load_string", XXE_DOC, 2, strip), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };

        // [sinks.xml] mode: detect logs and leaves the call alone; off is silent.
        let c = init("[sinks.xml]\nmode=\"detect\"");
        begin(c);
        assert_eq!(xml_check(c, "simplexml_load_string", XXE_DOC, 2, strip), HOWDAH_LOG);
        let l = take_sink(c).unwrap();
        assert!(l.contains("\"action\":\"log\"") && !l.contains("removed") && !l.contains("refused"), "{l}");
        unsafe { howdah_free(c) };
        let c = init("[sinks.xml]\nmode=\"off\"");
        begin(c);
        assert_eq!(xml_check(c, "simplexml_load_string", XXE_DOC, 2, strip), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe {
            assert_eq!(howdah_sink_armed(c, HOWDAH_SINK_XML), 0);
            howdah_free(c);
        }
        // Armed by default (so the glue installs the hooks with no config).
        let c = init("");
        unsafe {
            assert_eq!(howdah_sink_armed(c, HOWDAH_SINK_XML), 1);
            assert_eq!(
                howdah_sink_check_xml(std::ptr::null_mut(), std::ptr::null(), 0, std::ptr::null(), 0, 2, 1, std::ptr::null(), 0, std::ptr::null(), 0),
                HOWDAH_ALLOW
            );
            howdah_free(c);
        }
    }

    #[test]
    fn xml_dangerous_flags_mirror_the_scanner() {
        assert_eq!(HOWDAH_XML_DANGEROUS_FLAGS, legacy::XML_DANGEROUS_FLAGS);
        assert_eq!(HOWDAH_XML_DANGEROUS_FLAGS, 2 | 4 | 8 | 16); // NOENT|DTDLOAD|DTDATTR|DTDVALID
    }

    #[test]
    fn xxe_script_exception_silences_the_rule() {
        let c = init("[[exceptions]]\nrule = \"sinks.xxe\"\nscript = \"/srv/app/dom.php\"\nreason = \"trusted local DocBook build\"");
        begin(c);
        let at = |script: &str| unsafe {
            howdah_sink_check_xml(
                c,
                b"DOMDocument::loadXML".as_ptr() as _,
                20,
                XXE_DOC.as_ptr() as _,
                XXE_DOC.len(),
                2,
                HOWDAH_XML_CAN_STRIP,
                script.as_ptr() as _,
                script.len(),
                std::ptr::null(),
                0,
            )
        };
        assert_eq!(at("/srv/app/dom.php"), HOWDAH_ALLOW);
        assert_eq!(at("/srv/app/other.php"), HOWDAH_STRIP);
        unsafe { howdah_free(c) };
    }

    /// The ext glue routes every one-argument sink through the `_at` entry
    /// point (exceptions-aware), which has its own sink-id map: each legacy
    /// id must be known there too (the lab caught `array_map('system')`
    /// falling through to ALLOW when only the original map was extended).
    #[test]
    fn legacy_sink_ids_are_known_to_the_at_entry_point() {
        let c = init("");
        begin(c);
        let at = |id: i32, name: &str, arg: &[u8]| unsafe {
            howdah_sink_check_at(
                c,
                id,
                name.as_ptr() as _,
                name.len(),
                arg.as_ptr() as _,
                arg.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            )
        };
        for (id, name, arg, rule) in [
            (HOWDAH_SINK_PREG_EVAL, "preg_replace", &b"/a/e"[..], "preg_eval"),
            (HOWDAH_SINK_CREATE_FUNCTION, "create_function", b"1;", "create_function"),
            (HOWDAH_SINK_ASSERT, "assert", b"1", "assert_string"),
            (HOWDAH_SINK_CALLBACK, "array_map", b"system", "dangerous_callback"),
            (HOWDAH_SINK_TLS, "curl_setopt", b"verifypeer", "tls_verify"),
        ] {
            assert_eq!(at(id, name, arg), HOWDAH_LOG, "{rule} via _at");
            let l = take_sink(c).unwrap_or_else(|| panic!("{rule}: no line via _at"));
            assert!(l.contains(&format!("\"rule\":\"{rule}\"")), "{l}");
        }
        // Benign arguments stay silent through the same path.
        assert_eq!(at(HOWDAH_SINK_CALLBACK, "array_map", b"trim"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn null_args_are_safe() {
        unsafe {
            howdah_request_begin(std::ptr::null_mut(), std::ptr::null(), 0, std::ptr::null());
            assert_eq!(howdah_feed(std::ptr::null_mut(), std::ptr::null(), 5), 0);
            assert_eq!(howdah_request_end(std::ptr::null_mut()), 0);
            assert!(howdah_take_log_line(std::ptr::null_mut()).is_null());
            howdah_free_str(std::ptr::null_mut());
            howdah_free(std::ptr::null_mut());
            let c = howdah_init(std::ptr::null(), 0);
            howdah_request_begin(c, std::ptr::null(), 0, std::ptr::null());
            assert_eq!(howdah_feed(c, std::ptr::null(), 0), 0);
            howdah_free(c);
        }
    }

    // ---- scoped [[exceptions]] ------------------------------------------------

    fn sink_at(c: *mut howdah_ctx, id: i32, name: &str, arg: &[u8], script: &str, sha: Option<&[u8; 32]>) -> i32 {
        unsafe {
            howdah_sink_check_at(
                c,
                id,
                name.as_ptr() as _,
                name.len(),
                arg.as_ptr() as _,
                arg.len(),
                script.as_ptr() as _,
                script.len(),
                sha.map_or(std::ptr::null(), |h| h.as_ptr()),
                sha.map_or(0, |_| 32),
            )
        }
    }
    fn begin_from(c: *mut howdah_ctx, ip: &str, uri: &str) {
        let m = "GET";
        let meta = RequestMeta {
            client_ip: ip.as_ptr() as _,
            client_ip_len: ip.len(),
            method: m.as_ptr() as _,
            method_len: m.len(),
            uri: uri.as_ptr() as _,
            uri_len: uri.len(),
        };
        unsafe { howdah_request_begin(c, std::ptr::null(), 0, &meta) };
    }

    const EXC_SINK: &str = "mode = \"detect\"\n[sinks]\nmode = \"block\"\n\
        [[exceptions]]\nrule = \"sinks.command_exec\"\nscript = \"/var/www/cron.php\"\nreason = \"cron mailer\"\n";

    #[test]
    fn sink_exception_by_script_silences_only_that_script() {
        let c = init(EXC_SINK);
        begin(c);
        assert_eq!(unsafe { howdah_exceptions_count(c) }, 1);
        // Matching script: allowed, no line.
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id", "/var/www/cron.php", None), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        // Another script: blocked and logged.
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id", "/var/www/other.php", None), HOWDAH_BLOCK);
        let line = take_sink(c).unwrap();
        assert!(line.contains("\"rule\":\"command_exec\"") && line.contains("\"action\":\"block\""), "{line}");
        // Same script, a different sink: not covered.
        assert_eq!(sink_at(c, HOWDAH_SINK_EVAL, "eval", b"1;", "/var/www/cron.php", None), HOWDAH_BLOCK);
        assert!(take_sink(c).is_some());
        // The script-less entry point cannot match a script facet.
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id"), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sink_exception_by_hash_and_want_hash_gate() {
        let body = b"<?php system('true');";
        let d = crate::exceptions::sha256::digest(body);
        let hex = crate::exceptions::sha256::hex(&d);
        let toml = format!(
            "mode = \"detect\"\n[sinks]\nmode = \"block\"\n[[exceptions]]\nrule = \"command_exec\"\nscript_sha256 = \"{hex}\"\nreason = \"pinned\"\n"
        );
        let c = init(&toml);
        begin(c);
        let p = "/srv/x.php";
        assert_eq!(unsafe { howdah_exceptions_want_hash(c, p.as_ptr() as _, p.len()) }, 1);
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"true", p, Some(&d)), HOWDAH_ALLOW);
        let other = crate::exceptions::sha256::digest(b"<?php system('false');");
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"true", p, Some(&other)), HOWDAH_BLOCK);
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"true", p, None), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
        // No hash facet anywhere: the gate says no.
        let c = init(EXC_SINK);
        assert_eq!(unsafe { howdah_exceptions_want_hash(c, p.as_ptr() as _, p.len()) }, 0);
        unsafe { howdah_free(c) };
        assert_eq!(unsafe { howdah_exceptions_want_hash(std::ptr::null_mut(), p.as_ptr() as _, p.len()) }, 0);
    }

    #[test]
    fn sink_exception_never_widens_allowlist_or_arms_anything() {
        // Exception present but the call comes from another script: the
        // allowlist still decides; an exception never changes it.
        let c = init(EXC_SINK);
        begin(c);
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id", "/var/www/other.php", None), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
        // Sink off: an exception cannot arm it.
        let c = init("mode = \"detect\"\n[sinks]\nmode = \"off\"\n[[exceptions]]\nrule = \"sinks\"\nscript = \"/a.php\"\nreason = \"x\"\n");
        begin(c);
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id", "/b.php", None), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn exceptions_log_writes_excepted_line_for_sink() {
        let c = init(&format!("exceptions_log = true\n{EXC_SINK}"));
        begin(c);
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id", "/var/www/cron.php", None), HOWDAH_ALLOW);
        let line = take_sink(c).expect("excepted line");
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["action"], "excepted");
        assert_eq!(v["rule"], "command_exec");
        assert_eq!(v["reason"], "exception #0 (sinks.command_exec): cron mailer");
        assert!(!line.contains("\"id\""), "argument leaked: {line}");
        unsafe { howdah_free(c) };
    }

    const EXC_L2: &str = "mode = \"detect\"\n[inspect]\nmode = \"block\"\n\
        [[exceptions]]\nrule = \"inspect.sql_injection\"\nparam = \"q\"\nreason = \"editors\"\n";

    #[test]
    fn layer2_param_exception_silences_one_rule_for_one_param() {
        let c = init(EXC_L2);
        begin(c);
        let sqli = b"' OR 1=1 --";
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", sqli), HOWDAH_ALLOW);
        assert_eq!(inspect(c, HOWDAH_SRC_POST, "q", sqli), HOWDAH_ALLOW);
        assert!(take(c).is_none());
        // Another parameter: blocked.
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "other", sqli), HOWDAH_BLOCK);
        let line = take(c).unwrap();
        assert!(line.contains("sql_injection") && line.contains("\"action\":\"block\""), "{line}");
        unsafe { howdah_free(c) };
        // Same parameter, another class: still caught.
        let c = init(EXC_L2);
        begin(c);
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"../../etc/passwd"), HOWDAH_BLOCK);
        assert!(take(c).unwrap().contains("path_traversal"));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn layer2_param_prefix_uri_and_cidr_facets() {
        let toml = "mode = \"detect\"\n[inspect]\nmode = \"block\"\n\
            [[exceptions]]\nrule = \"inspect\"\nparam_prefix = \"jform[\"\nuri_prefix = \"/administrator/\"\nclient_cidr = \"10.0.0.0/8\"\nreason = \"joomla admin\"\n";
        let c = init(toml);
        let sqli = b"' OR 1=1 --";
        begin_from(c, "10.1.1.1", "/administrator/index.php");
        assert_eq!(inspect(c, HOWDAH_SRC_POST, "jform[articletext]", sqli), HOWDAH_ALLOW);
        assert_eq!(inspect(c, HOWDAH_SRC_POST, "other", sqli), HOWDAH_BLOCK);
        begin_from(c, "10.1.1.1", "/index.php");
        assert_eq!(inspect(c, HOWDAH_SRC_POST, "jform[articletext]", sqli), HOWDAH_BLOCK);
        begin_from(c, "192.0.2.1", "/administrator/index.php");
        assert_eq!(inspect(c, HOWDAH_SRC_POST, "jform[articletext]", sqli), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn layer2_excepted_line_uses_request_slot_once_and_yields_to_real_hit() {
        let c = init(&format!("exceptions_log = true\n{EXC_L2}"));
        // No multipart boundary: a plain GET request.
        begin_from(c, "1.2.3.4", "/up");
        let sqli = b"' OR 1=1 --";
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", sqli), HOWDAH_ALLOW);
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", sqli), HOWDAH_ALLOW);
        assert_eq!(unsafe { howdah_request_end(c) }, HOWDAH_ALLOW);
        let line = take(c).unwrap();
        assert!(line.contains("\"action\":\"excepted\"") && line.contains("sql_injection"), "{line}");
        assert!(take(c).is_none(), "one line per request");
        begin_from(c, "1.2.3.4", "/up");
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", sqli), HOWDAH_ALLOW);
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "other", sqli), HOWDAH_BLOCK);
        let line = take(c).unwrap();
        assert!(line.contains("\"action\":\"block\""), "real hit replaces excepted: {line}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn layer1_standard_exception_by_client_cidr() {
        let toml = "mode = \"block\"\n[limits]\nmax_input_key_bytes = 4\n\
            [[exceptions]]\nrule = \"max_input_key_bytes\"\nclient_cidr = \"127.0.0.0/8\"\nreason = \"local tooling\"\n";
        let c = init(toml);
        begin_from(c, "127.0.0.1", "/x");
        let name = b"a_very_long_key";
        assert_eq!(unsafe { howdah_input_var(c, name.as_ptr() as _, name.len()) }, HOWDAH_ALLOW);
        assert_eq!(unsafe { howdah_request_end(c) }, HOWDAH_ALLOW);
        assert!(take(c).is_none());
        begin_from(c, "203.0.113.9", "/x");
        assert_eq!(unsafe { howdah_input_var(c, name.as_ptr() as _, name.len()) }, HOWDAH_BLOCK);
        assert!(take(c).unwrap().contains("max_input_key_bytes"));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn layer1_critical_is_never_excepted_even_by_layer_selector() {
        // `limits` as a layer compiles (it covers the Standard rules) and the
        // Critical flood limit still blocks for a matching client.
        let toml = "mode = \"detect\"\n[limits]\nmax_parts = 1\n\
            [[exceptions]]\nrule = \"limits\"\nclient_cidr = \"1.2.3.0/24\"\nreason = \"x\"\n";
        let c = init(toml);
        begin(c);
        let two = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nx\r\n--B--\r\n";
        assert_eq!(feed(c, two), HOWDAH_BLOCK);
        assert!(take(c).unwrap().contains("max_parts"));
        unsafe { howdah_free(c) };
        // And a direct Critical selector never loads: safe defaults instead.
        let c = init("[[exceptions]]\nrule = \"max_parts\"\nuri_prefix = \"/\"\nreason = \"x\"");
        assert_eq!(unsafe { howdah_exceptions_count(c) }, 0);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn request_client_ip_fills_only_when_empty() {
        let c = init("mode = \"detect\"");
        begin_from(c, "", "/x");
        let ip = "127.0.0.1";
        unsafe { howdah_request_client_ip(c, ip.as_ptr() as _, ip.len()) };
        let bogus = "<script>";
        unsafe { howdah_request_client_ip(c, bogus.as_ptr() as _, bogus.len()) };
        assert_eq!(unsafe { (*c).meta.client_ip.as_str() }, "127.0.0.1");
        begin_from(c, "10.0.0.1", "/x");
        unsafe { howdah_request_client_ip(c, ip.as_ptr() as _, ip.len()) };
        assert_eq!(unsafe { (*c).meta.client_ip.as_str() }, "10.0.0.1");
        begin_from(c, "", "/x");
        unsafe { howdah_request_client_ip(c, bogus.as_ptr() as _, bogus.len()) };
        assert_eq!(unsafe { (*c).meta.client_ip.as_str() }, "");
        unsafe { howdah_request_client_ip(std::ptr::null_mut(), ip.as_ptr() as _, ip.len()) };
        unsafe { howdah_free(c) };
    }

    #[test]
    fn behavior_exception_by_script_glob_and_at_entry_points() {
        let toml = "mode = \"detect\"\n[behavior]\nmode = \"block\"\ndeny_php_writes = true\ndeny_exec_dirs = [\"/var/www/uploads\"]\n\
            [[exceptions]]\nrule = \"behavior.php_write\"\nscript = \"/var/www/app/**\"\nreason = \"template compiler\"\n";
        let c = init(toml);
        begin(c);
        let target = "/var/www/uploads/x.php";
        let call = |caller: &str| unsafe {
            howdah_behavior_check_php_write_at(
                c,
                caller.as_ptr() as _,
                caller.len(),
                target.as_ptr() as _,
                target.len(),
                1,
                std::ptr::null(),
                0,
                0,
            )
        };
        assert_eq!(call("/var/www/app/compile.php"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        assert_eq!(call("/var/www/other/x.php"), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("php_write"));
        // upload_exec is not covered by a php_write exception.
        let p = "/var/www/uploads/shell.php";
        assert_eq!(
            unsafe { howdah_behavior_check_exec_dir_at(c, p.as_ptr() as _, p.len(), std::ptr::null(), 0) },
            HOWDAH_BLOCK
        );
        // binary / egress _at variants behave like the originals with no exception.
        let prog = "xmrig";
        let caller = "/var/www/uploads/shell.php";
        assert_eq!(
            unsafe {
                howdah_behavior_check_binary_at(c, caller.as_ptr() as _, caller.len(), prog.as_ptr() as _, prog.len(), std::ptr::null(), 0)
            },
            HOWDAH_BLOCK
        );
        let host = "evil.test";
        assert_eq!(
            unsafe {
                howdah_behavior_check_egress_at(c, caller.as_ptr() as _, caller.len(), host.as_ptr() as _, host.len(), std::ptr::null(), 0)
            },
            HOWDAH_BLOCK
        );
        unsafe { howdah_free(c) };
    }

    #[test]
    fn ssrf_at_entry_points_honour_script_exception() {
        let toml = "mode = \"detect\"\n[sinks.ssrf]\nmode = \"block\"\n\
            [[exceptions]]\nrule = \"ssrf\"\nscript = \"/var/www/fetch.php\"\nreason = \"internal api\"\n";
        let c = init(toml);
        begin(c);
        let (sch, host) = ("http", "127.0.0.1");
        let call = |script: &str| unsafe {
            howdah_sink_check_ssrf_at(
                c,
                sch.as_ptr() as _,
                sch.len(),
                host.as_ptr() as _,
                host.len(),
                80,
                std::ptr::null(),
                0,
                script.as_ptr() as _,
                script.len(),
                std::ptr::null(),
                0,
            )
        };
        assert_eq!(call("/var/www/fetch.php"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        assert_eq!(call("/var/www/other.php"), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("ssrf"));
        let s = "/var/www/fetch.php";
        assert_eq!(unsafe { howdah_sink_ssrf_oversize_at(c, s.as_ptr() as _, s.len(), std::ptr::null(), 0) }, HOWDAH_ALLOW);
        let o = "/var/www/other.php";
        assert_eq!(unsafe { howdah_sink_ssrf_oversize_at(c, o.as_ptr() as _, o.len(), std::ptr::null(), 0) }, HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn no_exceptions_means_byte_identical_behaviour() {
        // The script-aware entry points with no [[exceptions]] give the same
        // verdicts and lines as the originals.
        let c = init("mode = \"detect\"\n[sinks]\nmode = \"block\"");
        begin(c);
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id", "/a.php", None), HOWDAH_BLOCK);
        let a = take_sink(c).unwrap();
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"id"), HOWDAH_BLOCK);
        let b = take_sink(c).unwrap();
        let strip = |s: &str| -> serde_json::Value {
            let mut v: serde_json::Value = serde_json::from_str(s).unwrap();
            v.as_object_mut().unwrap().remove("ts");
            v
        };
        assert_eq!(strip(&a), strip(&b));
        assert_eq!(unsafe { howdah_exceptions_count(c) }, 0);
        unsafe { howdah_free(c) };
    }

    // ---- howdah_inspect_armed: "can Layer 2 return Block for some class?" ----

    fn inspect_armed(toml: &str) -> i32 {
        let c = init(toml);
        let r = unsafe { howdah_inspect_armed(c) };
        unsafe { howdah_free(c) };
        r
    }

    #[test]
    fn inspect_armed_follows_the_inspect_mode_not_the_global_mode() {
        assert_eq!(inspect_armed(""), 0, "default: detect, log-only");
        assert_eq!(inspect_armed("mode = \"block\""), 0, "a global block never arms Layer 2");
        assert_eq!(inspect_armed("[inspect]\nmode = \"block\""), 1);
        assert_eq!(inspect_armed("mode = \"detect\"\n[inspect]\nmode = \"block\""), 1);
    }

    #[test]
    fn inspect_armed_by_one_class_override() {
        assert_eq!(inspect_armed("[inspect.rule_modes]\nsql_injection = \"block\""), 1);
        assert_eq!(inspect_armed("[inspect.rule_modes]\nsql_injection = \"detect\""), 0);
    }

    #[test]
    fn inspect_armed_is_off_when_layer_or_global_is_off() {
        assert_eq!(inspect_armed("[inspect]\nenabled = false\nmode = \"block\""), 0);
        assert_eq!(inspect_armed("mode = \"off\"\n[inspect]\nmode = \"block\""), 0);
        assert_eq!(
            inspect_armed("[inspect]\nmode = \"off\"\n[inspect.rule_modes]\nsql_injection = \"block\""),
            0,
            "an explicit inspect off is absolute; no override re-arms it"
        );
        assert_eq!(unsafe { howdah_inspect_armed(std::ptr::null_mut()) }, 0);
    }

    // ---- howdah_oom_exit: the out-of-memory backstop toggle -------------------

    #[test]
    fn oom_exit_getter() {
        let on = init(""); // defaults -> oom_exit true
        assert_eq!(unsafe { howdah_oom_exit(on) }, 1);
        let off = init("oom_exit = false\n");
        assert_eq!(unsafe { howdah_oom_exit(off) }, 0);
        assert_eq!(unsafe { howdah_oom_exit(std::ptr::null_mut()) }, 0);
        unsafe {
            howdah_free(on);
            howdah_free(off);
        }
    }

    #[test]
    fn oom_armed_honors_oom_exit_and_mode() {
        // Default (mode block, oom_exit true) -> armed.
        let a = init("");
        assert_eq!(unsafe { howdah_oom_armed(a) }, 1);
        // detect keeps it armed (Critical fail-stop).
        let d = init("mode = \"detect\"\n");
        assert_eq!(unsafe { howdah_oom_armed(d) }, 1);
        // A global off disables it, even with oom_exit on (the default).
        let off = init("mode = \"off\"\n");
        assert_eq!(unsafe { howdah_oom_armed(off) }, 0);
        assert_eq!(unsafe { howdah_oom_exit(off) }, 1, "oom_exit itself is still on");
        // oom_exit = false disables it regardless of mode.
        let no = init("mode = \"block\"\noom_exit = false\n");
        assert_eq!(unsafe { howdah_oom_armed(no) }, 0);
        assert_eq!(unsafe { howdah_oom_armed(std::ptr::null_mut()) }, 0);
        unsafe {
            howdah_free(a);
            howdah_free(d);
            howdah_free(off);
            howdah_free(no);
        }
    }

    // ---- howdah_recycle_*: the §4.7 recycle facet toggles ---------------------

    #[test]
    fn recycle_on_fatal_getter_defaults_off() {
        let def = init(""); // off by default
        assert_eq!(unsafe { howdah_recycle_on_fatal(def) }, 0);
        let on = init("recycle_on_fatal = true\n");
        assert_eq!(unsafe { howdah_recycle_on_fatal(on) }, 1);
        assert_eq!(unsafe { howdah_recycle_on_fatal(std::ptr::null_mut()) }, 0);
        unsafe {
            howdah_free(def);
            howdah_free(on);
        }
    }

    #[test]
    fn recycle_armed_honors_key_and_mode() {
        // Off by default -> not armed.
        let def = init("");
        assert_eq!(unsafe { howdah_recycle_armed(def) }, 0);
        // On, block mode -> armed.
        let on = init("recycle_on_fatal = true\n");
        assert_eq!(unsafe { howdah_recycle_armed(on) }, 1);
        // detect keeps it armed (Critical fail-stop).
        let d = init("mode = \"detect\"\nrecycle_on_fatal = true\n");
        assert_eq!(unsafe { howdah_recycle_armed(d) }, 1);
        // A global off disables it even with the key on.
        let off = init("mode = \"off\"\nrecycle_on_fatal = true\n");
        assert_eq!(unsafe { howdah_recycle_armed(off) }, 0);
        assert_eq!(unsafe { howdah_recycle_on_fatal(off) }, 1, "key itself is still on");
        assert_eq!(unsafe { howdah_recycle_armed(std::ptr::null_mut()) }, 0);
        unsafe {
            howdah_free(def);
            howdah_free(on);
            howdah_free(d);
            howdah_free(off);
        }
    }

    #[test]
    fn input_checks_names_only_what_is_on() {
        let names = |toml: &str| {
            let c = init(toml);
            let n = unsafe { howdah_input_checks(c) };
            unsafe { howdah_free(c) };
            n
        };
        let limits = ["the input-variable limits", "the request-header limits"];
        let all = [limits[0], limits[1], "[inspect]", "input_reaches_sink", "sql_injection_at_query"];
        assert_eq!(names(""), all);
        assert_eq!(names("mode = \"detect\""), all);
        assert!(names("mode = \"off\"").is_empty());
        assert_eq!(names("[inspect]\nenabled = false\n[sinks]\nenabled = false"), limits);
        assert_eq!(names("[inspect]\nmode = \"off\"\n[sinks.sql_query]\nmode = \"off\""), [limits[0], limits[1], "input_reaches_sink"]);
        // Every check that reads a value is off, one by one.
        let sinks = "[sinks]\nenabled = false";
        assert_eq!(names(&format!("[inspect]\nsqli = false\ntraversal = false\ncmdi = false\nencoding = \"off\"\n{sinks}")), limits);
        assert_eq!(names(&format!("[inspect]\nsqli = false\ntraversal = false\ncmdi = false\n{sinks}")), all[..3]);
        let no_headers = "[rules]\nmax_request_headers = \"off\"\nmax_request_header_bytes = \"off\"\n[inspect]\nenabled = false\n";
        assert_eq!(names(&format!("{no_headers}{sinks}")), limits[..1]);
        assert!(unsafe { howdah_input_checks(std::ptr::null()) }.is_empty());
    }

    // ---- input_encoding -------------------------------------------------------

    fn encoding(c: *mut howdah_ctx) -> Option<serde_json::Value> {
        unsafe {
            let p = howdah_take_encoding_log_line(c);
            if p.is_null() {
                return None;
            }
            let s = CStr::from_ptr(p).to_str().unwrap().to_owned();
            howdah_free_str(p);
            Some(serde_json::from_str(&s).unwrap())
        }
    }

    fn encoding_reason(c: *mut howdah_ctx) -> Option<String> {
        encoding(c).map(|v| v["reason"].as_str().unwrap().to_string())
    }

    fn path_encoding(c: *mut howdah_ctx, uri: &[u8]) {
        unsafe { howdah_inspect_path_encoding(c, uri.as_ptr() as _, uri.len()) }
    }

    fn default_charset(c: *mut howdah_ctx, name: &str) {
        unsafe { howdah_set_default_charset(c, name.as_ptr() as _, name.len()) }
    }

    #[test]
    fn encoding_logs_a_bad_value_and_never_blocks() {
        // Not even where everything else blocks.
        for toml in ["", "mode = \"block\"\n[inspect]\nmode = \"block\""] {
            let c = init(toml);
            begin(c);
            assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"SECRET\x81"), HOWDAH_ALLOW);
            assert_eq!(unsafe { (*c).worst }, Action::Allow);
            assert!(take(c).is_none());
            let v = encoding(c).unwrap();
            assert_eq!(v["rule"], "input_encoding");
            assert_eq!(v["action"], "log");
            assert_eq!(v["layer"], 2);
            assert_eq!(v["reason"], "GET variable 'q' is not valid utf-8");
            assert!(!v.to_string().contains("SECRET"), "{v}");
            assert!(encoding(c).is_none(), "taken once");
            unsafe { howdah_free(c) };
        }
    }

    #[test]
    fn encoding_reason_names_the_source_and_the_problem() {
        let c = init("");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "q", b"a\0b");
        assert_eq!(encoding_reason(c).unwrap(), "GET variable 'q' holds a NUL byte");
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "q", b"\xff");
        assert_eq!(encoding_reason(c).unwrap(), "POST variable 'q' is not valid utf-8");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn encoding_cuts_and_cleans_the_variable_name() {
        let c = init("");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, &"n".repeat(100), b"\xff");
        assert_eq!(encoding_reason(c).unwrap(), format!("GET variable '{}' is not valid utf-8", "n".repeat(64)));
        begin(c);
        let name = b"a\n\0\xff\"b";
        unsafe { howdah_inspect_value(c, HOWDAH_SRC_GET, name.as_ptr() as _, name.len(), b"\xff".as_ptr() as _, 1) };
        let p = unsafe { howdah_take_encoding_log_line(c) };
        let raw = unsafe { CStr::from_ptr(p) }.to_str().expect("the line is UTF-8").to_owned();
        unsafe { howdah_free_str(p) };
        assert!(!raw.contains(|ch: char| ch.is_ascii_control()), "{raw:?}");
        assert!(serde_json::from_str::<serde_json::Value>(&raw).is_ok(), "{raw}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn encoding_logs_one_line_per_request() {
        let c = init("");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "ok", "é".as_bytes());
        for name in ["first", "second", "third"] {
            inspect(c, HOWDAH_SRC_GET, name, b"\xff");
        }
        path_encoding(c, b"/a%ff");
        assert_eq!(encoding_reason(c).unwrap(), "GET variable 'first' is not valid utf-8");
        assert!(encoding(c).is_none());
        // An event nobody took does not reach the next request.
        inspect(c, HOWDAH_SRC_GET, "q", b"\xff");
        begin(c);
        assert!(encoding(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn encoding_and_sql_injection_are_both_logged() {
        let c = init("");
        begin(c);
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"\x81' OR 1=1 --"), HOWDAH_LOG);
        assert!(take(c).unwrap().contains("\"rule\":\"sql_injection\""));
        assert_eq!(encoding_reason(c).unwrap(), "GET variable 'q' is not valid utf-8");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn encoding_checks_only_get_post_and_the_path() {
        let c = init("");
        begin(c);
        for src in [HOWDAH_SRC_COOKIE, HOWDAH_SRC_HEADER, HOWDAH_SRC_QUERY, HOWDAH_SRC_PATH] {
            inspect(c, src, "x", b"\xff\0");
            assert!(encoding(c).is_none(), "source {src}");
        }
        body(c, "application/json", b"{\"a\":\"\xff\",\"b\":\"\\u0000\"}", 64);
        assert!(encoding(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn encoding_reads_the_path_decoded_and_without_its_query() {
        for (uri, want) in [
            (&b"/a%ff"[..], Some("request path is not valid utf-8")),
            (b"/a\xff", Some("request path is not valid utf-8")),
            (b"/a%00.php", Some("request path holds a NUL byte")),
            (b"/a?x=%ff", None),
            (b"/caf%C3%A9/%zz%f", None),
            (b"/%25ff", None), // decoded once
            (b"", None),
        ] {
            let c = init("");
            begin(c);
            path_encoding(c, uri);
            assert_eq!(encoding_reason(c).as_deref(), want, "{uri:x?}");
            assert_eq!(unsafe { (*c).worst }, Action::Allow);
            unsafe { howdah_free(c) };
        }
    }

    #[test]
    fn encoding_reports_a_path_only_when_it_is_invalid_in_both_charsets() {
        for (charset, uri, want) in [
            ("gb18030", &b"/%E4%B8%AD"[..], None), // UTF-8, as browsers send it
            ("gbk", b"/%E4%B8%AD", None),
            ("gb18030", b"/%E4%B8%AD/x", None),
            ("gbk", b"/%E4%B8%AD/x", None),
            ("gb18030", b"/%C4%E3", None), // the site's own charset
            ("gb18030", b"/%81'", Some("request path is not valid gb18030")),
            ("gbk", b"/%81'", Some("request path is not valid gbk")),
            ("gb18030", b"/%E4%B8%AD%00", Some("request path holds a NUL byte")),
            ("single-byte", b"/%ff", None),
            ("single-byte", b"/%ff%00", Some("request path holds a NUL byte")),
        ] {
            let c = init(&format!("[inspect]\ncharset = \"{charset}\""));
            begin(c);
            path_encoding(c, uri);
            assert_eq!(encoding_reason(c).as_deref(), want, "{charset} {uri:x?}");
            unsafe { howdah_free(c) };
        }
        // A value gets no such allowance: this one is UTF-8 whose last byte pairs
        // with the quote, which is what CVE-2026-151070 needs.
        let c = init("[inspect]\ncharset = \"gb18030\"");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "q", "中'".as_bytes());
        assert_eq!(encoding_reason(c).unwrap(), "GET variable 'q' is not valid gb18030");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn encoding_prefers_a_value_to_the_path() {
        let c = init("");
        begin(c);
        path_encoding(c, b"/a%ff");
        inspect(c, HOWDAH_SRC_GET, "q", b"\xff");
        inspect(c, HOWDAH_SRC_GET, "r", b"\xff");
        assert_eq!(encoding_reason(c).unwrap(), "GET variable 'q' is not valid utf-8");
        assert!(encoding(c).is_none());
        // An excepted value does not hide the path.
        unsafe { howdah_free(c) };
        let c = init("exceptions_log = true\n[[exceptions]]\nrule = \"inspect.input_encoding\"\nparam = \"q\"\nreason = \"r\"\n");
        begin(c);
        path_encoding(c, b"/a%ff");
        inspect(c, HOWDAH_SRC_GET, "q", b"\xff");
        assert_eq!(encoding_reason(c).unwrap(), "request path is not valid utf-8");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn encoding_path_event_shows_the_clients_path() {
        let c = init("");
        begin_at(c, "/index.php");
        path_encoding(c, b"/shop/caf%E9?token=SECRET");
        assert_eq!(encoding(c).unwrap()["uri"], "/shop/caf%E9");
        // A value event keeps the request's uri.
        begin_at(c, "/index.php");
        path_encoding(c, b"/shop/caf%E9");
        inspect(c, HOWDAH_SRC_GET, "q", b"\xff");
        assert_eq!(encoding(c).unwrap()["uri"], "/index.php");
        // Cut, and made valid UTF-8.
        begin_at(c, "/index.php");
        path_encoding(c, format!("/%ff{}", "a".repeat(4000)).as_bytes());
        assert_eq!(encoding(c).unwrap()["uri"].as_str().unwrap().len(), 512);
        begin_at(c, "/index.php");
        path_encoding(c, b"/a\xff\n");
        assert_eq!(encoding(c).unwrap()["uri"], "/a\u{fffd}\n");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn encoding_exception_is_judged_on_the_whole_path() {
        let filler = "a".repeat(520);
        for uri in [format!("/cb/{filler}%ff"), format!("/cb/{filler}/../../admin%ff"), format!("/cb/{filler}/../../admin\u{0}")] {
            let c = init("exceptions_log = true\n[[exceptions]]\nrule = \"inspect.input_encoding\"\nuri_prefix = \"/cb/\"\nreason = \"r\"\n");
            begin_at(c, "/index.php");
            path_encoding(c, uri.as_bytes());
            let v = encoding(c).expect("one event");
            assert_eq!(v["action"], "log", "{uri}");
            assert_eq!(v["uri"], uri[..512], "{uri}");
            assert!(encoding(c).is_none());
            unsafe { howdah_free(c) };
        }
    }

    #[test]
    fn encoding_single_byte_checks_only_for_nul() {
        let c = init("[inspect]\ncharset = \"single-byte\"");
        default_charset(c, "UTF-8");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "q", b"caf\xe9");
        assert!(encoding(c).is_none());
        inspect(c, HOWDAH_SRC_GET, "q", b"caf\xe9\0");
        assert_eq!(encoding_reason(c).unwrap(), "GET variable 'q' holds a NUL byte");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn encoding_keeps_the_scan_limits() {
        let c = init("[inspect.limits]\nmax_value_bytes = 4\nmax_values = 2");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "cut", "abcé".as_bytes());
        assert!(encoding(c).is_none(), "cut inside a character");
        path_encoding(c, b"/ab%C3%A9");
        assert!(encoding(c).is_none(), "path cut inside a character");
        inspect(c, HOWDAH_SRC_GET, "whole", b"abc\xc3");
        assert!(encoding(c).is_some(), "not cut: the value ends inside a character");
        inspect(c, HOWDAH_SRC_GET, "third", b"\xff");
        assert!(encoding(c).is_none(), "past max_values");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn encoding_exceptions() {
        let exc = |facet: &str| format!("[[exceptions]]\nrule = \"inspect.input_encoding\"\n{facet}\nreason = \"r\"\n");
        let c = init(&exc("param = \"q\""));
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "q", b"\xff");
        assert!(encoding(c).is_none());
        inspect(c, HOWDAH_SRC_GET, "other", b"\xff");
        assert_eq!(encoding_reason(c).unwrap(), "GET variable 'other' is not valid utf-8");
        unsafe { howdah_free(c) };
        let c = init(&exc("uri_prefix = \"/up\""));
        begin_at(c, "/up");
        inspect(c, HOWDAH_SRC_GET, "q", b"\xff");
        assert!(encoding(c).is_none());
        assert!(take(c).is_none());
        // An encoded path is never trusted to be under a prefix.
        begin_at(c, "/up%ff");
        path_encoding(c, b"/up%ff");
        assert!(encoding(c).is_some());
        unsafe { howdah_free(c) };
        // Behind a front controller the exception is judged by the client's path,
        // the one the event shows.
        let c = init(&exc("uri_prefix = \"/index.php\""));
        begin_at(c, "/index.php");
        path_encoding(c, b"/up%ff");
        assert!(encoding(c).is_some());
        unsafe { howdah_free(c) };
        let c = init(&exc("client_cidr = \"1.2.3.0/24\""));
        begin(c);
        path_encoding(c, b"/up%ff");
        assert!(encoding(c).is_none());
        unsafe { howdah_free(c) };
        // exceptions_log: the excepted line gives way to a real finding.
        let c = init(&format!("exceptions_log = true\n{}", exc("param = \"q\"")));
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "q", b"\xff");
        assert_eq!(encoding(c).unwrap()["action"], "excepted");
        inspect(c, HOWDAH_SRC_GET, "q", b"\xff");
        inspect(c, HOWDAH_SRC_GET, "other", b"\xff");
        assert_eq!(encoding(c).unwrap()["action"], "log");
        assert!(take(c).is_none(), "the shared slot stays free");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn encoding_uses_the_configured_or_default_charset() {
        let c = init("");
        default_charset(c, "ISO-8859-1");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "q", b"caf\xe9");
        assert!(encoding(c).is_none());
        inspect(c, HOWDAH_SRC_GET, "q", b"caf\xe9\0");
        assert_eq!(encoding_reason(c).unwrap(), "GET variable 'q' holds a NUL byte");
        // php.ini can differ per request (.user.ini, a pool's php_value).
        begin(c);
        default_charset(c, "GB18030");
        inspect(c, HOWDAH_SRC_GET, "q", b"\xc4\xe3");
        assert!(encoding(c).is_none());
        inspect(c, HOWDAH_SRC_GET, "q", b"\x81'");
        assert_eq!(encoding_reason(c).unwrap(), "GET variable 'q' is not valid gb18030");
        begin(c);
        default_charset(c, "");
        inspect(c, HOWDAH_SRC_GET, "q", b"\xc4\xe3");
        assert_eq!(encoding_reason(c).unwrap(), "GET variable 'q' is not valid utf-8");
        unsafe { howdah_free(c) };

        let c = init("[inspect]\ncharset = \"gbk\"");
        default_charset(c, "UTF-8");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "q", b"\xc4\xe3");
        assert!(encoding(c).is_none());
        inspect(c, HOWDAH_SRC_GET, "q", "é漢".as_bytes());
        assert_eq!(encoding_reason(c).unwrap(), "GET variable 'q' is not valid gbk");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn encoding_off_switches_and_null() {
        for (toml, on) in [
            ("", true),
            ("[inspect]\nencoding = \"off\"", false),
            ("[inspect]\nenabled = false", false),
            ("[inspect]\nmode = \"off\"", false),
            ("mode = \"off\"", false),
        ] {
            let c = init(toml);
            begin(c);
            assert_eq!(unsafe { howdah_encoding_charset(c) }.is_some(), on, "{toml}");
            inspect(c, HOWDAH_SRC_GET, "q", b"\xff");
            assert_eq!(encoding(c).is_some(), on, "{toml}");
            path_encoding(c, b"/%ff");
            assert_eq!(encoding(c).is_some(), on, "{toml}");
            unsafe { howdah_free(c) };
        }
        let null = std::ptr::null_mut();
        assert!(unsafe { howdah_encoding_charset(null) }.is_none());
        default_charset(null, "gbk");
        path_encoding(null, b"/%ff");
        assert!(encoding(null).is_none());
        let c = init("");
        begin(c);
        unsafe { howdah_inspect_path_encoding(c, std::ptr::null(), 5) };
        assert!(encoding(c).is_none());
        FORCE_PANIC.with(|f| f.set(true));
        path_encoding(c, b"/%ff");
        FORCE_PANIC.with(|f| f.set(false));
        assert!(take(c).expect("panic noted").contains("panic caught"));
        unsafe { howdah_free(c) };
    }

    // ---- [body_gate] ----------------------------------------------------------

    fn gate_check(c: *mut howdah_ctx, uri: &[u8]) -> i32 {
        unsafe { howdah_body_gate_check(c, uri.as_ptr() as _, uri.len()) }
    }

    fn gate_propose(c: *mut howdah_ctx, uri: &[u8]) -> Option<String> {
        unsafe {
            let p = howdah_body_gate_propose(c, uri.as_ptr() as _, uri.len());
            if p.is_null() {
                return None;
            }
            let s = CStr::from_ptr(p).to_string_lossy().into_owned();
            howdah_free_str(p);
            Some(s)
        }
    }

    #[test]
    fn body_gate_block_refuses_an_unlisted_path_and_logs_it() {
        let c = init("[body_gate]\nmode = \"block\"\n");
        begin(c);
        assert_eq!(gate_check(c, b"/other?token=SECRET"), 2);
        let line = take(c).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["rule"], "multipart_not_allowed");
        assert_eq!(v["action"], "block");
        assert_eq!(v["layer"], 1);
        assert_eq!(v["reason"], "multipart body refused: path is not in [body_gate] multipart_paths");
        assert!(!line.contains("SECRET"), "{line}");
        // The request stays blocked, as after any Layer 1 block.
        assert_eq!(feed(c, b""), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn body_gate_listed_paths_pass() {
        let c = init("[body_gate]\nmode = \"block\"\nmultipart_paths = ['/up/*']\n");
        begin(c);
        assert_eq!(gate_check(c, b"/up/a"), 0);
        assert_eq!(gate_check(c, b"/up/a?x=1"), 0);
        assert!(take(c).is_none());
        assert_eq!(gate_check(c, b"/up/a/b"), 2);
        assert!(take(c).is_some());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn body_gate_refuses_a_path_that_is_not_plain_even_when_all_are_listed() {
        let c = init("[body_gate]\nmode = \"block\"\nmultipart_paths = ['/**']\n");
        begin(c);
        assert_eq!(gate_check(c, b"/a/b"), 0);
        for bad in [&b"/a/../b"[..], b"/a%2fb", b"//a", b"", b"/admin.php#/upload"] {
            assert_eq!(gate_check(c, bad), 2, "{bad:x?}");
        }
        assert_eq!(unsafe { howdah_body_gate_check(c, std::ptr::null(), 0) }, 2);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn body_gate_events_show_the_path_the_client_asked_for() {
        let uri = |line: &str| {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["rule"], "multipart_not_allowed");
            v["uri"].as_str().unwrap().to_string()
        };
        let long = format!("/{}", "a".repeat(600));
        for (sent, shown) in [
            (&b"/admin/save?token=SECRET"[..], "/admin/save"),
            // As sent, so that the operator sees why it was refused.
            (b"/up%2f..%2fadmin", "/up%2f..%2fadmin"),
            (b"//up", "//up"),
            (b"/up/../x", "/up/../x"),
            (b"/admin.php#/upload", "/admin.php#/upload"),
            (b"/caf\xe9", "/caf\u{fffd}"),
            (long.as_bytes(), &long[..MAX_CLIENT_PATH]),
            // Nothing to show: the request's own path, as for every other rule.
            (b"", "/index.php"),
            (b"?token=SECRET", "/index.php"),
        ] {
            let c = init("[body_gate]\nmode = \"block\"\n");
            begin_at(c, "/index.php");
            assert_eq!(gate_check(c, sent), 2);
            let line = take(c).unwrap();
            assert_eq!(uri(&line), shown);
            assert!(!line.contains("SECRET"), "{line}");
            unsafe { howdah_free(c) };
        }
        let c = init("[body_gate]\nmode = \"observe\"\n");
        begin_at(c, "/index.php");
        assert_eq!(uri(&gate_propose(c, b"/orders/1/files?token=SECRET").unwrap()), "/orders/1/files");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn body_gate_counts_its_paths() {
        for (toml, n) in [("", 0), ("[body_gate]\nmultipart_paths = ['/up', '/files/*/add']\n", 2)] {
            let c = init(toml);
            assert_eq!(unsafe { howdah_body_gate_path_count(c) }, n, "{toml}");
            unsafe { howdah_free(c) };
        }
        assert_eq!(unsafe { howdah_body_gate_path_count(std::ptr::null_mut()) }, 0);
    }

    #[test]
    fn body_gate_mode_is_its_own_except_for_global_off() {
        for (toml, mode, verdict) in [
            ("", 0, 0),
            ("mode = \"block\"\n", 0, 0),
            ("[body_gate]\nmode = \"observe\"\n", 1, 1),
            ("mode = \"block\"\n[body_gate]\nmode = \"observe\"\n", 1, 1),
            ("mode = \"detect\"\n[body_gate]\nmode = \"block\"\n", 2, 2),
            ("mode = \"off\"\n[body_gate]\nmode = \"block\"\n", 0, 0),
        ] {
            let c = init(toml);
            begin(c);
            assert_eq!(unsafe { howdah_body_gate_mode(c) }, mode, "{toml:?}");
            assert_eq!(gate_check(c, b"/other"), verdict, "{toml:?}");
            assert_eq!(take(c).is_some(), verdict == 2, "{toml:?}");
            unsafe { howdah_free(c) };
        }
        assert_eq!(unsafe { howdah_body_gate_mode(std::ptr::null_mut()) }, 0);
        assert_eq!(gate_check(std::ptr::null_mut(), b"/other"), 0);
        assert!(gate_propose(std::ptr::null_mut(), b"/other").is_none());
    }

    #[test]
    fn body_gate_proposes_each_path_once() {
        let c = init("[body_gate]\nmode = \"observe\"\nmultipart_paths = ['/listed']\n");
        begin(c);
        let line = gate_propose(c, b"/orders/1/files?token=SECRET").unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["rule"], "multipart_not_allowed");
        assert_eq!(v["action"], "log");
        assert_eq!(v["reason"], "proposed: [body_gate] multipart_paths = ['/orders/*/files']");
        // The same entry, from a later request and another order number.
        begin(c);
        assert!(gate_propose(c, b"/orders/1/files").is_none());
        assert!(gate_propose(c, b"/orders/2/files").is_none());
        // Nothing to propose for a listed or a withheld path.
        assert!(gate_propose(c, b"/listed").is_none());
        assert!(gate_propose(c, b"/a%2fb").is_none());
        // A proposal is not a finding on the request.
        assert!(take(c).is_none());
        assert_eq!(feed(c, b""), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn body_gate_proposes_nothing_unless_observing() {
        for toml in ["", "[body_gate]\nmode = \"block\"\n", "mode = \"off\"\n[body_gate]\nmode = \"observe\"\n"] {
            let c = init(toml);
            begin(c);
            assert!(gate_propose(c, b"/other").is_none(), "{toml:?}");
            unsafe { howdah_free(c) };
        }
    }

    #[test]
    fn body_gate_stops_proposing_when_the_table_is_full() {
        use crate::sinks::propose::SEEN_SLOTS;
        let c = init("[body_gate]\nmode = \"observe\"\n");
        begin(c);
        for i in 0..SEEN_SLOTS {
            assert!(gate_propose(c, format!("/p{i}").as_bytes()).is_some(), "{i}");
        }
        // Seen entries stay quiet; the first new one says the table is full, once.
        assert!(gate_propose(c, b"/p0").is_none());
        let line = gate_propose(c, b"/one-more").unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["rule"], "multipart_not_allowed");
        assert_eq!(v["action"], "log");
        assert_eq!(
            v["reason"],
            format!("proposed: body gate path table is full ({SEEN_SLOTS} paths); no further paths are proposed by this worker")
        );
        assert!(gate_propose(c, b"/two-more").is_none());
        assert!(gate_propose(c, b"/p0").is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn lifecycle_guards_armed_honor_key_and_mode() {
        type Armed = unsafe extern "C" fn(*mut howdah_ctx) -> i32;
        for (key, armed) in [
            ("nested_request", howdah_nested_request_armed as Armed),
            ("aborted_include", howdah_aborted_include_armed as Armed),
        ] {
            for (toml, want) in [
                (String::new(), 1),
                // detect keeps them on: logging and carrying on would be the bug.
                ("mode = \"detect\"\n".to_string(), 1),
                (format!("{key} = false\n"), 0),
                ("mode = \"off\"\n".to_string(), 0),
            ] {
                let c = init(&toml);
                assert_eq!(unsafe { armed(c) }, want, "{key}: {toml:?}");
                unsafe { howdah_free(c) };
            }
            assert_eq!(unsafe { armed(std::ptr::null_mut()) }, 0);
        }
        for (toml, want) in [("", 0), ("nested_request = false\n", 0), ("mode = \"off\"\n", 1)] {
            let c = init(toml);
            assert_eq!(unsafe { howdah_mode_off(c) }, want, "{toml:?}");
            unsafe { howdah_free(c) };
        }
        assert_eq!(unsafe { howdah_mode_off(std::ptr::null_mut()) }, 0);
    }

    #[test]
    fn no_new_privs_armed_honors_key_and_mode() {
        for (toml, want) in [
            ("", 0),
            ("no_new_privs = true\n", 1),
            ("no_new_privs = true\nmode = \"block\"\n", 1),
            // The kernel has no log-only form, so detect keeps it on.
            ("no_new_privs = true\nmode = \"detect\"\n", 1),
            ("no_new_privs = true\nmode = \"off\"\n", 0),
        ] {
            let c = init(toml);
            assert_eq!(unsafe { howdah_no_new_privs_armed(c) }, want, "{toml:?}");
            // The key alone, whatever the mode.
            assert_eq!(unsafe { howdah_no_new_privs(c) }, i32::from(!toml.is_empty()), "{toml:?}");
            unsafe { howdah_free(c) };
        }
        assert_eq!(unsafe { howdah_no_new_privs_armed(std::ptr::null_mut()) }, 0);
        assert_eq!(unsafe { howdah_no_new_privs(std::ptr::null_mut()) }, 0);
    }

    #[test]
    fn recycle_observe_getter_defaults_enforce() {
        let enforce = init("recycle_on_fatal = true\n"); // observe off -> enforce
        assert_eq!(unsafe { howdah_recycle_observe(enforce) }, 0);
        let observe = init("recycle_on_fatal = true\nrecycle_observe = true\n");
        assert_eq!(unsafe { howdah_recycle_observe(observe) }, 1);
        assert_eq!(unsafe { howdah_recycle_observe(std::ptr::null_mut()) }, 0);
        unsafe {
            howdah_free(enforce);
            howdah_free(observe);
        }
    }

    // ---- howdah_scan_post: the §4.2 byte-stream scanner (gap A exact) --------

    unsafe fn scan_line(ctx: *mut howdah_ctx) -> String {
        let p = howdah_take_log_line(ctx);
        if p.is_null() {
            return String::new();
        }
        let s = std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned();
        howdah_free_str(p);
        s
    }

    fn header_flood_body() -> String {
        let mut body = String::from("--B\r\nContent-Disposition: form-data; name=\"a\"\r\n");
        for i in 0..50 {
            body.push_str(&format!("X-{i}: v\r\n"));
        }
        body.push_str("\r\nvalue\r\n--B--\r\n");
        body
    }

    #[test]
    fn scan_post_counts_every_header_from_bytes() {
        // The parsed-event path sees only PHP's one Content-Disposition; the byte
        // scanner sees all 50 header lines and trips max_part_headers (gap A).
        let ctx = init(""); // defaults: mode block, max_part_headers = 16
        let ct = b"multipart/form-data; boundary=B";
        let body = header_flood_body();
        unsafe {
            howdah_scan_post_begin(ctx, ct.as_ptr() as *const c_char, ct.len(), 0, -1);
            let a = howdah_scan_post(ctx, body.as_ptr() as *const c_char, body.len());
            assert_eq!(a, HOWDAH_BLOCK);
            assert!(scan_line(ctx).contains("max_part_headers"));
            howdah_free(ctx);
        }
    }

    #[test]
    fn scan_post_allows_a_benign_part_with_extra_headers() {
        let ctx = init("");
        let ct = b"multipart/form-data; boundary=B";
        let body = "--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: binary\r\n\r\nvalue\r\n--B--\r\n";
        unsafe {
            howdah_scan_post_begin(ctx, ct.as_ptr() as *const c_char, ct.len(), 0, -1);
            assert_eq!(howdah_scan_post(ctx, body.as_ptr() as *const c_char, body.len()), HOWDAH_ALLOW);
            howdah_free(ctx);
        }
    }

    // ---- CVE-2026-129289: fastcgi_smuggle + the drain toggle ------------------

    fn fcgi_params(name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut c = vec![name.len() as u8, value.len() as u8];
        c.extend_from_slice(name);
        c.extend_from_slice(value);
        let mut r = vec![1, 4, 0, 1, (c.len() >> 8) as u8, c.len() as u8, 0, 0];
        r.extend_from_slice(&c);
        r
    }

    /// Run `body` through the scanner (split into `step`-byte chunks) for a
    /// request of `ct`; returns (worst action code, log line).
    fn scan_all(toml: &str, ct: &str, body: &[u8], step: usize) -> (i32, String) {
        let ctx = init(toml);
        // Structured mode (empty boundary): the byte feed is the scanner's, so
        // request_end does not call a never-fed parser "truncated".
        let (ip, m, u) = ("1.2.3.4", "POST", "/up");
        let meta = RequestMeta {
            client_ip: ip.as_ptr() as _,
            client_ip_len: ip.len(),
            method: m.as_ptr() as _,
            method_len: m.len(),
            uri: u.as_ptr() as _,
            uri_len: u.len(),
        };
        unsafe { howdah_request_begin(ctx, std::ptr::null(), 0, &meta) };
        let mut last = HOWDAH_ALLOW;
        unsafe {
            howdah_scan_post_begin(ctx, ct.as_ptr() as *const c_char, ct.len(), 0, -1);
            for ch in body.chunks(step) {
                last = howdah_scan_post(ctx, ch.as_ptr() as *const c_char, ch.len());
            }
            let end = howdah_request_end(ctx);
            let line = scan_line(ctx);
            howdah_free(ctx);
            assert_eq!(last, HOWDAH_ALLOW, "a smuggle verdict must never stop the read");
            (end, line)
        }
    }

    fn mp(parts: &[(&str, Option<&str>, &[u8])], epilogue: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        for (name, file, data) in parts {
            b.extend_from_slice(b"--B\r\nContent-Disposition: form-data; name=\"");
            b.extend_from_slice(name.as_bytes());
            b.push(b'"');
            if let Some(f) = file {
                b.extend_from_slice(format!("; filename=\"{f}\"\r\nContent-Type: application/octet-stream").as_bytes());
            }
            b.extend_from_slice(b"\r\n\r\n");
            b.extend_from_slice(data);
            b.extend_from_slice(b"\r\n");
        }
        b.extend_from_slice(b"--B--\r\n");
        b.extend_from_slice(epilogue);
        b
    }
    const BLOCK: &str = "[rules]\nfastcgi_smuggle = \"block\"\n";


    #[test]
    fn fastcgi_smuggle_blocks_in_a_field_epilogue_and_raw_bodies_without_stopping_the_read() {
        let smug = fcgi_params(b"PHP_ADMIN_VALUE", b"auto_prepend_file=php://input");
        let mct = "multipart/form-data; boundary=B";
        for step in [1usize, 5, 4096] {
            let field = mp(&[("a", None, &smug)], b"");
            let (end, line) = scan_all(BLOCK, mct, &field, step);
            assert_eq!(end, HOWDAH_BLOCK, "field step {step}");
            assert!(line.contains("fastcgi_smuggle"), "{line}");
            assert!(!line.contains("auto_prepend"), "values are never logged: {line}");
            let epi = mp(&[("a", None, b"x")], &smug);
            assert_eq!(scan_all(BLOCK, mct, &epi, step).0, HOWDAH_BLOCK, "epilogue step {step}");
            // Malformed framing still scans the rest of the body.
            let mut broken = b"--B\r\ngarbage-no-disposition\r\n\r\n".to_vec();
            broken.extend_from_slice(&smug);
            assert_eq!(scan_all(BLOCK, mct, &broken, step).0, HOWDAH_BLOCK, "malformed step {step}");
            for ct in ["application/json", "application/x-www-form-urlencoded", "application/octet-stream"] {
                assert_eq!(scan_all(BLOCK, ct, &smug, step).0, HOWDAH_BLOCK, "{ct} step {step}");
            }
        }
    }

    #[test]
    fn fastcgi_smuggle_ignores_file_part_data_and_benign_bodies() {
        let smug = fcgi_params(b"SCRIPT_FILENAME", b"/etc/passwd");
        let mct = "multipart/form-data; boundary=B";
        let file = mp(&[("f", Some("x.pcap"), &smug), ("a", None, b"hi")], b"");
        for step in [1usize, 7, 4096] {
            assert_eq!(scan_all("", mct, &file, step).0, HOWDAH_ALLOW, "file step {step}");
        }
        let benign: &[&[u8]] = &[b"a=1&b=2", br#"{"k":"PHP_VALUE"}"#, b"\x01\x04 plain", b"<a>SCRIPT_FILENAME</a>"];
        for b in benign {
            assert_eq!(scan_all("", "application/json", b, 3).0, HOWDAH_ALLOW);
            assert_eq!(scan_all("", mct, &mp(&[("a", None, b)], b""), 3).0, HOWDAH_ALLOW);
        }
    }

    #[test]
    fn fastcgi_smuggle_is_addressable_under_rules() {
        let smug = fcgi_params(b"DOCUMENT_ROOT", b"/");
        let (end, line) = scan_all("[rules]\nfastcgi_smuggle = \"detect\"\n", "text/plain", &smug, 64);
        assert_eq!(end, HOWDAH_LOG);
        assert!(line.contains("fastcgi_smuggle"));
        assert_eq!(scan_all("[rules]\nfastcgi_smuggle = \"off\"\n", "text/plain", &smug, 64).0, HOWDAH_ALLOW);
        assert_eq!(scan_all("mode = \"detect\"\n", "text/plain", &smug, 64).0, HOWDAH_LOG);
    }

    #[test]
    fn drain_unread_armed_honors_key_and_mode() {
        let on = init("");
        assert_eq!(unsafe { howdah_drain_unread_armed(on) }, 1, "on by default");
        let no = init("drain_unread_body = false\n");
        assert_eq!(unsafe { howdah_drain_unread_armed(no) }, 0);
        let off = init("mode = \"off\"\n");
        assert_eq!(unsafe { howdah_drain_unread_armed(off) }, 0);
        assert_eq!(unsafe { howdah_drain_unread_armed(std::ptr::null_mut()) }, 0);
        unsafe {
            howdah_free(on);
            howdah_free(no);
            howdah_free(off);
        }
    }

    #[test]
    fn scan_post_is_resumable_across_arbitrary_chunk_splits() {
        let ctx = init("");
        let ct = b"multipart/form-data; boundary=B";
        let body = header_flood_body();
        unsafe {
            howdah_scan_post_begin(ctx, ct.as_ptr() as *const c_char, ct.len(), 0, -1);
            let mut worst = HOWDAH_ALLOW;
            for ch in body.as_bytes().chunks(7) {
                worst = worst.max(howdah_scan_post(ctx, ch.as_ptr() as *const c_char, ch.len()));
            }
            assert_eq!(worst, HOWDAH_BLOCK);
            howdah_free(ctx);
        }
    }

    #[test]
    fn scan_post_trips_post_too_large_over_effective_post_max_size() {
        // A benign single field whose read bytes exceed a low post_max_size (100)
        // → gap B PostTooLarge, even though no structural limit is near.
        let ctx = init("");
        let ct = b"multipart/form-data; boundary=B";
        let mut body = String::from("--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n");
        body.push_str(&"x".repeat(500));
        body.push_str("\r\n--B--\r\n");
        unsafe {
            howdah_scan_post_begin(ctx, ct.as_ptr() as *const c_char, ct.len(), 100, 134217728);
            let a = howdah_scan_post(ctx, body.as_ptr() as *const c_char, body.len());
            assert_eq!(a, HOWDAH_BLOCK);
            assert!(scan_line(ctx).contains("post_too_large"));
            howdah_free(ctx);
        }
        // With post_max_size unlimited (0) the same body is allowed by gap B.
        let ctx = init("");
        let mut body = String::from("--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n");
        body.push_str(&"x".repeat(500));
        body.push_str("\r\n--B--\r\n");
        unsafe {
            howdah_scan_post_begin(ctx, ct.as_ptr() as *const c_char, ct.len(), 0, 134217728);
            assert_eq!(howdah_scan_post(ctx, body.as_ptr() as *const c_char, body.len()), HOWDAH_ALLOW);
            howdah_free(ctx);
        }
    }

    #[test]
    fn scan_post_block_is_sticky_never_cleared() {
        // §4.2: once blocked, the scanner never lowers the verdict on later bytes.
        let ctx = init("");
        let ct = b"multipart/form-data; boundary=B";
        let flood = header_flood_body();
        let benign = "--B\r\nContent-Disposition: form-data; name=\"ok\"\r\n\r\nv\r\n--B--\r\n";
        unsafe {
            howdah_scan_post_begin(ctx, ct.as_ptr() as *const c_char, ct.len(), 0, -1);
            assert_eq!(howdah_scan_post(ctx, flood.as_ptr() as *const c_char, flood.len()), HOWDAH_BLOCK);
            // More (benign) bytes cannot clear the block.
            assert_eq!(howdah_scan_post(ctx, benign.as_ptr() as *const c_char, benign.len()), HOWDAH_BLOCK);
            howdah_free(ctx);
        }
    }

    #[test]
    fn scan_post_does_not_block_lf_only_body_php_accepts() {
        // M1: PHP's rfc1867 accepts LF-only line endings; the strict scanner
        // errors internally but must NOT escalate to a block (no false positive).
        let ctx = init("");
        let ct = b"multipart/form-data; boundary=B";
        let lf = "--B\nContent-Disposition: form-data; name=\"a\"\n\nv\n--B--\n";
        unsafe {
            howdah_scan_post_begin(ctx, ct.as_ptr() as *const c_char, ct.len(), 0, -1);
            assert_eq!(howdah_scan_post(ctx, lf.as_ptr() as *const c_char, lf.len()), HOWDAH_ALLOW);
            assert!(scan_line(ctx).is_empty(), "no block/malformed line for an LF-only body");
            howdah_free(ctx);
        }
    }

    #[test]
    fn scan_post_off_when_not_multipart() {
        let ctx = init("");
        let ct = b"application/x-www-form-urlencoded";
        let body = header_flood_body();
        unsafe {
            howdah_scan_post_begin(ctx, ct.as_ptr() as *const c_char, ct.len(), 0, -1);
            assert_eq!(howdah_scan_post(ctx, body.as_ptr() as *const c_char, body.len()), HOWDAH_ALLOW);
            howdah_free(ctx);
        }
    }

    #[test]
    fn scan_post_truncates_only_on_unbounded_growth_limits() {
        // Regression (1.6.0 docker smoke): the read_post scanner stops the body
        // (returns EOF) only for an UNBOUNDED-growth limit. A bounded limit the
        // scanner detects itself (max_parts here) must still record the verdict
        // (fail-closed) but NOT truncate — rfc1867 drains the bounded body and
        // `deliver_startup_refusal` sends a clean 403; truncating leaves the
        // FastCGI body unread and resets the client.
        let ct = b"multipart/form-data; boundary=B";
        unsafe {
            // Bounded: the scanner's OWN max_parts (3 parts, limit 1) blocks the
            // request but does NOT stop the body.
            let ctx = init("[limits]\nmax_parts = 1\n");
            howdah_scan_post_begin(ctx, ct.as_ptr() as *const c_char, ct.len(), 0, -1);
            let three = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\ny\r\n--B\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\nz\r\n--B--\r\n";
            assert_eq!(
                howdah_scan_post(ctx, three.as_ptr() as *const c_char, three.len()),
                HOWDAH_ALLOW,
                "the scanner's own max_parts is bounded; it must not truncate the body"
            );
            assert!(scan_line(ctx).contains("max_parts"), "but the verdict is still recorded (fail-closed)");
            howdah_free(ctx);

            // Unbounded: gap B (post_too_large) MUST stop the body.
            let ctx = init("");
            let mut big = String::from("--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n");
            big.push_str(&"x".repeat(500));
            big.push_str("\r\n--B--\r\n");
            howdah_scan_post_begin(ctx, ct.as_ptr() as *const c_char, ct.len(), 100, 134217728);
            assert_eq!(
                howdah_scan_post(ctx, big.as_ptr() as *const c_char, big.len()),
                HOWDAH_BLOCK,
                "post_too_large is unbounded; it must stop the body"
            );
            howdah_free(ctx);
        }
    }

    // ---- input-to-sink correlation (input_reaches_sink) ----

    fn sink_lines(c: *mut howdah_ctx) -> Vec<String> {
        std::iter::from_fn(|| take_sink(c)).collect()
    }

    #[test]
    fn correlation_logs_a_request_value_reaching_system() {
        let c = init("");
        begin(c);
        assert_eq!(inspect(c, HOWDAH_SRC_POST, "cmd", b"echo MARKER_12345"), HOWDAH_ALLOW);
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345"), HOWDAH_LOG);
        let lines = sink_lines(c);
        // The sink's own event first, then the correlation event.
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("\"rule\":\"command_exec\""), "{lines:?}");
        let l = &lines[1];
        assert!(l.contains("\"rule\":\"input_reaches_sink\"") && l.contains("\"action\":\"log\""), "{l}");
        assert!(l.contains("post value reached system verbatim (whole argument)"), "{l}");
        assert!(l.contains("\"layer\":3"), "{l}");
        // Never the value, the argument or the parameter name.
        assert!(!l.contains("MARKER") && !l.contains("cmd"), "{l}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn correlation_is_independent_of_the_sink_and_inspect_modes() {
        // The sink's own rule off, Layer 2 disabled: correlation still sees it.
        let c = init("[inspect]\nenabled = false\n[sinks.command_exec]\nmode = \"off\"\n[sinks.eval]\nmode = \"off\"");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "c", b"define('MARKER_1', 1);");
        assert_eq!(sink(c, HOWDAH_SINK_EVAL, "eval", b"define('MARKER_1', 1);"), HOWDAH_LOG);
        let lines = sink_lines(c);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("get value reached eval verbatim (whole argument)"), "{lines:?}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn correlation_block_mode_and_off() {
        let c = init("[sinks.input_correlation]\nmode = \"block\"");
        begin(c);
        inspect(c, HOWDAH_SRC_COOKIE, "x", b"echo MARKER_12345");
        // The sink itself is detect; the correlation verdict (block) wins.
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "exec", b"echo MARKER_12345 2>&1"), HOWDAH_BLOCK);
        let lines = sink_lines(c);
        assert!(lines.iter().any(|l| l.contains("input_reaches_sink")
            && l.contains("\"action\":\"block\"")
            && l.contains("cookie value reached exec verbatim (start of argument)")), "{lines:?}");
        unsafe { howdah_free(c) };

        for off in [
            "[sinks.input_correlation]\nmode = \"off\"\n[sinks.sql_query]\nmode = \"off\"",
            "[sinks]\nenabled = false",
            "mode = \"off\"",
        ] {
            let c = init(off);
            begin(c);
            inspect(c, HOWDAH_SRC_POST, "x", b"echo MARKER_12345");
            assert!(unsafe { (*c).inputs.is_empty() }, "{off}: nothing is remembered when off");
            sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345");
            assert!(!sink_lines(c).iter().any(|l| l.contains("input_reaches_sink")), "{off}");
            unsafe { howdah_free(c) };
        }
        // [sinks] mode = "block" does not arm blocking for the correlation.
        let c = init("[sinks]\nmode = \"block\"\n[sinks.command_exec]\nallow = [\"*\"]");
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "x", b"echo MARKER_12345");
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345"), HOWDAH_LOG);
        unsafe { howdah_free(c) };
    }

    // ---- sql_injection_at_query ----

    fn sql_at(c: *mut howdah_ctx, name: &str, q: &[u8], dialect: i32, script: &str) -> i32 {
        unsafe {
            howdah_sql_check_at(
                c,
                name.as_ptr() as _,
                name.len(),
                q.as_ptr() as _,
                q.len(),
                dialect,
                script.as_ptr() as _,
                script.len(),
                std::ptr::null(),
                0,
            )
        }
    }
    fn sql(c: *mut howdah_ctx, name: &str, q: &[u8]) -> i32 {
        sql_at(c, name, q, HOWDAH_SQL_DIALECT_MYSQL, "/srv/app/index.php")
    }
    fn sql_probe(c: *mut howdah_ctx, q: &[u8]) -> i32 {
        unsafe { howdah_sql_probe(c, q.as_ptr() as _, q.len()) }
    }

    #[test]
    fn sql_logs_a_request_value_that_changes_the_query() {
        let c = init("");
        assert_eq!(unsafe { howdah_sql_armed(c) }, 1);
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "user_id", b"1 OR 1=1");
        let q = b"SELECT secret_col FROM accounts_tbl WHERE id = 1 OR 1=1";
        assert_eq!(sql_probe(c, q), 1);
        assert_eq!(sql(c, "mysqli_query", q), HOWDAH_LOG);
        let lines = sink_lines(c);
        assert_eq!(lines.len(), 1, "{lines:?}");
        let l = &lines[0];
        assert!(l.contains("\"rule\":\"sql_injection_at_query\"") && l.contains("\"action\":\"log\""), "{l}");
        assert!(l.contains("\"layer\":3"), "{l}");
        assert!(
            l.contains("get value changes the structure of the query passed to mysqli_query (adds tokens in a numeric context)"),
            "{l}"
        );
        // Never the query, the value, the parameter name or a table name.
        for leak in ["OR 1=1", "user_id", "accounts_tbl", "secret_col", "SELECT", "WHERE"] {
            assert!(!l.contains(leak), "{leak} leaked: {l}");
        }
        // A query without the value: nothing, and the probe says so.
        let q = b"SELECT secret_col FROM accounts_tbl WHERE id = 1";
        assert_eq!(sql_probe(c, q), 0);
        assert_eq!(sql(c, "mysqli_query", q), HOWDAH_ALLOW);
        assert!(sink_lines(c).is_empty());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sql_contained_and_cast_values_are_silent() {
        let c = init("");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "s", b"SELECT name FROM users");
        inspect(c, HOWDAH_SRC_GET, "orderby", b"post_date DESC");
        inspect(c, HOWDAH_SRC_POST, "ids", b"10,20,30,40");
        inspect(c, HOWDAH_SRC_POST, "id", b"12345678 OR 1=1");
        for q in [
            &b"SELECT * FROM wp_posts WHERE post_title LIKE '%SELECT name FROM users%' ORDER BY post_date DESC"[..],
            b"SELECT * FROM wp_posts WHERE ID IN (10,20,30,40)",
            // intval() of the last value: the number is not the value.
            b"SELECT * FROM wp_posts WHERE ID = 12345678",
        ] {
            for d in [HOWDAH_SQL_DIALECT_MYSQL, HOWDAH_SQL_DIALECT_ANSI, HOWDAH_SQL_DIALECT_UNKNOWN] {
                assert_eq!(sql_at(c, "PDO::query", q, d, "/srv/app/index.php"), HOWDAH_ALLOW);
            }
        }
        assert!(sink_lines(c).is_empty());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sql_mode_is_its_own() {
        // block: the caller must not run the query.
        let c = init("[sinks.sql_query]\nmode = \"block\"");
        begin(c);
        inspect(c, HOWDAH_SRC_COOKIE, "n", b"x' OR '1'='1");
        assert_eq!(sql(c, "PDO::query", b"SELECT * FROM t WHERE n = 'x' OR '1'='1'"), HOWDAH_BLOCK);
        let lines = sink_lines(c);
        assert!(
            lines.len() == 1
                && lines[0].contains("\"action\":\"block\"")
                && lines[0].contains("cookie value changes the structure of the query passed to PDO::query (breaks out of a string literal)"),
            "{lines:?}"
        );
        unsafe { howdah_free(c) };

        // Global block and [sinks] mode = "block" do not arm blocking here.
        for toml in ["mode = \"block\"", "[sinks]\nmode = \"block\""] {
            let c = init(toml);
            begin(c);
            inspect(c, HOWDAH_SRC_GET, "id", b"1 OR 1=1");
            assert_eq!(sql(c, "mysqli_query", b"SELECT * FROM t WHERE id = 1 OR 1=1"), HOWDAH_LOG, "{toml}");
            unsafe { howdah_free(c) };
        }

        // Off, three ways. With the other table user off too, nothing is remembered.
        for off in ["[sinks.sql_query]\nmode = \"off\"", "[sinks]\nenabled = false", "mode = \"off\""] {
            let c = init(off);
            assert_eq!(unsafe { howdah_sql_armed(c) }, 0, "{off}");
            begin(c);
            inspect(c, HOWDAH_SRC_GET, "id", b"1 OR 1=1");
            assert_eq!(sql_probe(c, b"SELECT * FROM t WHERE id = 1 OR 1=1"), 0, "{off}");
            assert_eq!(sql(c, "mysqli_query", b"SELECT * FROM t WHERE id = 1 OR 1=1"), HOWDAH_ALLOW, "{off}");
            assert!(sink_lines(c).is_empty(), "{off}");
            unsafe { howdah_free(c) };
        }
        assert_eq!(unsafe { howdah_sql_armed(std::ptr::null_mut()) }, 0);
        assert_eq!(sql_probe(std::ptr::null_mut(), b"SELECT 1"), 0);
        assert_eq!(sql(std::ptr::null_mut(), "x", b"SELECT 1"), HOWDAH_ALLOW);
    }

    #[test]
    fn sql_and_correlation_share_the_table_but_not_their_modes() {
        // input_correlation off, sql_query on: the table is filled for SQL,
        // and the command sink does not report a correlation.
        let c = init("[sinks.input_correlation]\nmode = \"off\"\n[sinks.command_exec]\nallow = [\"*\"]");
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "x", b"echo MARKER_12345 OR 1=1");
        assert!(!unsafe { (*c).inputs.is_empty() });
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345 OR 1=1"), HOWDAH_ALLOW);
        assert!(sink_lines(c).is_empty());
        let argv = b"\0echo MARKER_12345 OR 1=1\0";
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_ARGV, "proc_open", argv), HOWDAH_ALLOW);
        assert!(sink_lines(c).is_empty());
        assert_eq!(sql(c, "mysqli_query", b"SELECT 1 FROM t WHERE a = echo MARKER_12345 OR 1=1"), HOWDAH_LOG);
        assert!(sink_lines(c)[0].contains("sql_injection_at_query"));
        unsafe { howdah_free(c) };

        // sql_query off, input_correlation on: the reverse.
        let c = init("[sinks.sql_query]\nmode = \"off\"\n[sinks.command_exec]\nallow = [\"*\"]");
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "x", b"echo MARKER_12345 OR 1=1");
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345 OR 1=1"), HOWDAH_LOG);
        assert!(sink_lines(c)[0].contains("input_reaches_sink"));
        assert_eq!(sql(c, "mysqli_query", b"SELECT 1 FROM t WHERE a = echo MARKER_12345 OR 1=1"), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };

        // The table's shape comes from [sinks.input_correlation] either way.
        let c = init("[sinks.input_correlation]\nmode = \"off\"\nheaders = false\nmin_value_bytes = 4");
        begin(c);
        inspect(c, HOWDAH_SRC_HEADER, "HTTP_X_ID", b"1 OR 1=1");
        assert!(unsafe { (*c).inputs.is_empty() }, "headers = false");
        inspect(c, HOWDAH_SRC_GET, "id", b"1 or 1");
        assert_eq!(sql(c, "mysqli_query", b"SELECT 1 FROM t WHERE id = 1 or 1"), HOWDAH_LOG, "min_value_bytes = 4");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sql_honours_script_exceptions() {
        let toml = "exceptions_log = true\n[[exceptions]]\nrule = \"sinks.sql_injection_at_query\"\nscript = \"/srv/app/adminer.php\"\nreason = \"database console\"";
        let c = init(toml);
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "query", b"SELECT * FROM users");
        let q = b"SELECT * FROM users";
        assert_eq!(sql_at(c, "PDO::query", q, HOWDAH_SQL_DIALECT_MYSQL, "/srv/app/adminer.php"), HOWDAH_ALLOW);
        let lines = sink_lines(c);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("sql_injection_at_query") && lines[0].contains("\"action\":\"excepted\""), "{lines:?}");
        assert_eq!(sql_at(c, "PDO::query", q, HOWDAH_SQL_DIALECT_MYSQL, "/srv/app/index.php"), HOWDAH_LOG);
        let lines = sink_lines(c);
        assert!(lines[0].contains("post value changes the structure of the query passed to PDO::query (is the whole query)"), "{lines:?}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sql_nothing_survives_the_request() {
        let c = init("");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "id", b"1 OR 1=1");
        assert_eq!(sql_probe(c, b"x = 1 OR 1=1"), 1);
        unsafe { howdah_request_forget_inputs(c) };
        assert_eq!(sql_probe(c, b"x = 1 OR 1=1"), 0);
        inspect(c, HOWDAH_SRC_GET, "id", b"1 OR 1=1");
        begin(c);
        assert_eq!(sql_probe(c, b"x = 1 OR 1=1"), 0);
        assert_eq!(sql(c, "mysqli_query", b"x = 1 OR 1=1"), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn sql_dialect_code_selects_the_reading() {
        let c = init("");
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "b", b"hello world");
        let q = br"INSERT INTO t (a, b) VALUES ('it\'s', 'hello world')";
        assert_eq!(sql_at(c, "mysqli_query", q, HOWDAH_SQL_DIALECT_MYSQL, "/x.php"), HOWDAH_ALLOW);
        assert_eq!(sql_at(c, "PDO::exec", q, HOWDAH_SQL_DIALECT_UNKNOWN, "/x.php"), HOWDAH_ALLOW);
        assert_eq!(sql_at(c, "PDO::exec", q, 99, "/x.php"), HOWDAH_ALLOW, "an unknown code is Unknown");
        assert_eq!(sql_at(c, "SQLite3::exec", q, HOWDAH_SQL_DIALECT_ANSI, "/x.php"), HOWDAH_LOG);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn correlation_benign_shapes_are_silent() {
        let c = init("[sinks.command_exec]\nallow = [\"*\"]\n[sinks.eval]\nmode = \"off\"\n[sinks.include]\nwrapper = \"off\"\npoison = \"off\"");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "q", b"annual report; draft");
        inspect(c, HOWDAH_SRC_GET, "tpl", b"dashboard");
        inspect(c, HOWDAH_SRC_GET, "lang", b"en");
        inspect(c, HOWDAH_SRC_COOKIE, "sid", b"4f9c2d1e8a7b6c5d4e3f2a1b0c9d8e7f");
        // escapeshellarg'd search term.
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "exec", b"grep -rl 'annual report; draft' /srv/docs"), HOWDAH_ALLOW);
        // Template name concatenated into a path.
        assert_eq!(sink(c, HOWDAH_SINK_INCLUDE, "include", b"/srv/app/tpl/dashboard.php"), HOWDAH_ALLOW);
        // var_export'd value inside eval'd code.
        assert_eq!(sink(c, HOWDAH_SINK_EVAL, "eval", b"$title = 'annual report; draft';"), HOWDAH_ALLOW);
        // A session id used as a file name argument.
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "exec", b"rm -f /tmp/sess_4f9c2d1e8a7b6c5d4e3f2a1b0c9d8e7f"), HOWDAH_ALLOW);
        assert!(sink_lines(c).is_empty());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn correlation_is_per_request_and_wiped() {
        let c = init("");
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "x", b"echo MARKER_12345");
        assert_eq!(unsafe { (*c).inputs.len() }, 1);
        unsafe { howdah_request_forget_inputs(c) };
        assert!(unsafe { (*c).inputs.is_empty() });
        sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345");
        assert!(!sink_lines(c).iter().any(|l| l.contains("input_reaches_sink")));
        // A new request starts empty too.
        inspect(c, HOWDAH_SRC_POST, "x", b"echo MARKER_12345");
        begin(c);
        assert!(unsafe { (*c).inputs.is_empty() });
        // Path values (REQUEST_URI) and short values are not remembered.
        inspect(c, HOWDAH_SRC_PATH, "REQUEST_URI", b"/index.php?c=echo%20MARKER");
        inspect(c, HOWDAH_SRC_GET, "p", b"1234567");
        assert!(unsafe { (*c).inputs.is_empty() });
        unsafe { howdah_request_forget_inputs(std::ptr::null_mut()) };
        unsafe { howdah_free(c) };
    }

    #[test]
    fn correlation_min_value_bytes_is_configurable() {
        let c = init("[sinks.input_correlation]\nmin_value_bytes = 6");
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "c", b"whoami");
        sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"whoami");
        assert!(sink_lines(c).iter().any(|l| l.contains("input_reaches_sink")));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn correlation_honours_script_exceptions() {
        let toml = "exceptions_log = true\n[[exceptions]]\nrule = \"sinks.input_reaches_sink\"\nscript = \"/srv/app/tools/run.php\"\nreason = \"admin console\"\n[sinks.command_exec]\nallow = [\"*\"]";
        let c = init(toml);
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "x", b"echo MARKER_12345");
        let at = |script: &str| unsafe {
            howdah_sink_check_at(
                c,
                HOWDAH_SINK_COMMAND_EXEC,
                "system".as_ptr() as _,
                6,
                "echo MARKER_12345".as_ptr() as _,
                17,
                script.as_ptr() as _,
                script.len(),
                std::ptr::null(),
                0,
            )
        };
        assert_eq!(at("/srv/app/tools/run.php"), HOWDAH_ALLOW);
        let lines = sink_lines(c);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("input_reaches_sink") && lines[0].contains("\"action\":\"excepted\""), "{lines:?}");
        assert_eq!(at("/srv/app/other.php"), HOWDAH_LOG);
        assert!(sink_lines(c).iter().any(|l| l.contains("\"action\":\"log\"")));
        unsafe { howdah_free(c) };
    }
    // ---- proc_open array command (HOWDAH_SINK_COMMAND_ARGV) ----

    fn argv_sink(c: *mut howdah_ctx, packed: &[u8]) -> i32 {
        sink(c, HOWDAH_SINK_COMMAND_ARGV, "proc_open", packed)
    }

    #[test]
    fn argv_command_is_judged_like_a_command() {
        // Default detect: every non-allowlisted command is an event.
        let c = init("");
        assert_eq!(unsafe { howdah_sink_armed(c, HOWDAH_SINK_COMMAND_ARGV) }, 1);
        assert_eq!(argv_sink(c, b"\0/bin/echo\0MARKER_ARG\0"), HOWDAH_LOG);
        let l = take_sink(c).unwrap();
        assert!(l.contains("\"rule\":\"command_exec\"") && l.contains("via proc_open"), "{l}");
        assert!(!l.contains("echo") && !l.contains("MARKER_ARG"), "the array is never logged: {l}");
        unsafe { howdah_free(c) };

        let c = init("[sinks.command_exec]\nmode = \"block\"\nallow = [\"true\", \"/usr/bin/convert *\"]");
        assert_eq!(argv_sink(c, b"\0true\0"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        assert_eq!(argv_sink(c, b"\0/usr/bin/convert\0a b.png\0o.png\0"), HOWDAH_ALLOW);
        assert_eq!(argv_sink(c, b"\0/bin/echo\0true\0"), HOWDAH_BLOCK, "argv[0] is judged, not a later element");
        assert!(take_sink(c).unwrap().contains("\"action\":\"block\""));
        assert_eq!(argv_sink(c, b"\x01true\0"), HOWDAH_BLOCK, "truncated: an exact pattern cannot allow it");
        unsafe { howdah_free(c) };

        let c = init("[sinks.command_exec]\nmode = \"off\"");
        assert_eq!(argv_sink(c, b"\0/bin/echo\0x\0"), HOWDAH_ALLOW);
        assert!(take_sink(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn argv_malformed_packing_never_panics_and_fails_open() {
        let c = init("[sinks.command_exec]\nmode = \"block\"");
        for p in [&b""[..], b"\0", b"\x01"] {
            assert_eq!(argv_sink(c, p), HOWDAH_ALLOW, "{p:?}");
        }
        // No terminator, a huge element count, embedded high bytes: judged, no panic.
        assert_eq!(argv_sink(c, b"\0true"), HOWDAH_BLOCK);
        assert_eq!(argv_sink(c, &[0u8; 5000]), HOWDAH_BLOCK);
        assert_eq!(argv_sink(c, b"\0\xff\xfe\0\x80\0"), HOWDAH_BLOCK);
        assert_eq!(unsafe { howdah_sink_check(c, HOWDAH_SINK_COMMAND_ARGV, std::ptr::null(), 0, std::ptr::null(), 0) }, HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn argv_correlation_sees_the_program_and_a_shell_command_line() {
        let toml = "[sinks.command_exec]\nallow = [\"*\"]";
        let c = init(toml);
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "tool", b"/opt/tools/runner");
        inspect(c, HOWDAH_SRC_POST, "q", b"needle; with | syntax");
        // The request chose the program.
        assert_eq!(argv_sink(c, b"\0/opt/tools/runner\0-v\0"), HOWDAH_LOG);
        let lines = sink_lines(c);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("input_reaches_sink") && lines[0].contains("get value reached proc_open verbatim (whole argument)"), "{lines:?}");
        assert!(!lines[0].contains("runner"), "{lines:?}");
        // A value as a plain argument is data: no shell reads it.
        assert_eq!(argv_sink(c, b"\0grep\0needle; with | syntax\0file.txt\0"), HOWDAH_ALLOW);
        assert!(sink_lines(c).is_empty());
        // A longer program path that merely starts with the value is not an event.
        assert_eq!(argv_sink(c, b"\0/opt/tools/runner-helper\0"), HOWDAH_ALLOW);
        // sh -c: the third element is a shell command line, judged like system()'s.
        assert_eq!(argv_sink(c, b"\0/bin/sh\0-c\0grep needle; with | syntax f\0"), HOWDAH_LOG);
        let lines = sink_lines(c);
        assert!(lines.iter().any(|l| l.contains("post value reached proc_open verbatim (inside argument)")), "{lines:?}");
        unsafe { howdah_free(c) };

        // Its own block mode refuses the call.
        let c = init(&format!("{toml}\n[sinks.input_correlation]\nmode = \"block\""));
        begin(c);
        inspect(c, HOWDAH_SRC_GET, "tool", b"/opt/tools/runner");
        assert_eq!(argv_sink(c, b"\0/opt/tools/runner\0"), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn behavior_binary_argv0_is_not_split_on_whitespace() {
        let c = init("[behavior]\nmode = \"block\"\nallow_exec_binaries = [\"convert\"]");
        let caller = "/var/www/app/i.php";
        let call = |prog: &str| unsafe {
            howdah_behavior_check_binary_argv0_at(c, caller.as_ptr() as _, caller.len(), prog.as_ptr() as _, prog.len(), std::ptr::null(), 0)
        };
        assert_eq!(call("/opt/my tools/convert"), HOWDAH_ALLOW);
        assert_eq!(call("convert evil"), HOWDAH_BLOCK);
        assert!(take_sink(c).unwrap().contains("unexpected_binary"));
        assert_eq!(call("/usr/bin/xmrig"), HOWDAH_BLOCK);
        assert_eq!(
            unsafe { howdah_behavior_check_binary_argv0_at(std::ptr::null_mut(), std::ptr::null(), 0, std::ptr::null(), 0, std::ptr::null(), 0) },
            HOWDAH_ALLOW
        );
        unsafe { howdah_free(c) };
    }

    // ---- correlation sources: JSON body, raw body, headers ----

    /// Begin a body with this Content-Type and feed it in `step`-byte chunks.
    /// Returns what `howdah_body_begin` said and the worst feed action.
    fn body(c: *mut howdah_ctx, ct: &str, data: &[u8], step: usize) -> (i32, i32) {
        let wanted = unsafe { howdah_body_begin(c, ct.as_ptr() as _, ct.len()) };
        let mut worst = HOWDAH_ALLOW;
        if wanted == 1 {
            for ch in data.chunks(step.max(1)) {
                worst = worst.max(unsafe { howdah_body_feed(c, ch.as_ptr() as _, ch.len()) });
            }
        }
        (wanted, worst)
    }

    fn corr_lines(c: *mut howdah_ctx) -> Vec<String> {
        sink_lines(c).into_iter().filter(|l| l.contains("\"rule\":\"input_reaches_sink\"")).collect()
    }

    const ALLOW_ALL: &str = "[sinks.command_exec]\nallow = [\"*\"]\n[sinks.eval]\nmode = \"off\"\n";

    #[test]
    fn correlation_json_body_value_reaching_a_sink() {
        let doc = br#"{"job":{"name":"nightly","cmd":"echo MARKER_12345"},"args":["plain","echo MARKER_START"]}"#;
        for step in [1usize, 7, 4096] {
            let c = init(ALLOW_ALL);
            begin(c);
            assert_eq!(body(c, "application/json", doc, step), (1, HOWDAH_ALLOW));
            assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345"), HOWDAH_LOG);
            let l = corr_lines(c);
            assert_eq!(l.len(), 1, "{l:?}");
            assert!(l[0].contains("json value reached system verbatim (whole argument)"), "{l:?}");
            assert!(!l[0].contains("MARKER") && !l[0].contains("nightly") && !l[0].contains("cmd"), "{l:?}");
            assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "exec", b"echo MARKER_START 2>&1"), HOWDAH_LOG);
            assert!(corr_lines(c)[0].contains("json value reached exec verbatim (start of argument)"));
            // A key is not a value; a short value is not remembered.
            assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"nightly"), HOWDAH_ALLOW);
            assert!(corr_lines(c).is_empty());
            unsafe { howdah_free(c) };
        }
    }

    #[test]
    fn correlation_json_is_sniffed_whatever_the_content_type_says() {
        let doc = br#"  {"cmd":"echo MARKER_12345"}"#;
        for ct in ["text/plain", "", "application/x-www-form-urlencoded", "application/octet-stream"] {
            let c = init(ALLOW_ALL);
            begin(c);
            assert_eq!(body(c, ct, doc, 5).0, 1, "{ct}");
            sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345");
            assert!(corr_lines(c).iter().any(|l| l.contains("json value reached system")), "{ct}");
            unsafe { howdah_free(c) };
        }
        // Not JSON-shaped and not declared JSON: no string values, only the body.
        let c = init(ALLOW_ALL);
        begin(c);
        body(c, "text/plain", br#"note "echo MARKER_12345" end"#, 5);
        sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345");
        assert!(corr_lines(c).is_empty());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn correlation_raw_body_reaching_a_sink() {
        for (ct, data) in [("text/plain", &b"echo MARKER_12345"[..]), ("application/x-www-form-urlencoded", b"echo MARKER_12345"), ("application/json", br#"["echo MARKER_12345"]"#)] {
            let c = init(ALLOW_ALL);
            begin(c);
            body(c, ct, data, 3);
            assert_eq!(sink(c, HOWDAH_SINK_EVAL, "eval", data), HOWDAH_LOG, "{ct}");
            let l = corr_lines(c);
            assert_eq!(l.len(), 1, "{ct} {l:?}");
            assert!(l[0].contains("body value reached eval verbatim (whole argument)"), "{l:?}");
            assert!(!l[0].contains("MARKER"), "{l:?}");
            unsafe { howdah_free(c) };
        }
    }

    #[test]
    fn layer2_scans_json_string_values() {
        let doc = br#"{"q":"' OR 1=1 --","note":"select your plan from the list"}"#;
        let c = init("");
        begin(c);
        assert_eq!(body(c, "application/json", doc, 9), (1, HOWDAH_LOG));
        let line = take(c).expect("log line");
        assert!(line.contains("\"rule\":\"sql_injection\"") && line.contains("\"action\":\"log\""), "{line}");
        assert!(line.contains("sql_injection pattern in json body value"), "{line}");
        assert!(line.contains("\"layer\":2"), "{line}");
        assert!(!line.contains("OR 1=1"), "{line}");
        unsafe { howdah_free(c) };

        // Block mode: the feed reports it, the body keeps flowing.
        let c = init("[inspect]\nmode = \"block\"");
        begin(c);
        assert_eq!(body(c, "application/json", doc, 9).1, HOWDAH_BLOCK);
        assert_eq!(unsafe { howdah_request_end(c) }, HOWDAH_BLOCK);
        unsafe { howdah_free(c) };

        // Benign prose and the scan budgets.
        let c = init("[inspect.limits]\nmax_values = 2");
        begin(c);
        let padded = br#"["one value","two value","' OR 1=1 --"]"#;
        assert_eq!(body(c, "application/json", padded, 64).1, HOWDAH_ALLOW, "third value is past max_values");
        unsafe { howdah_free(c) };

        // [inspect] json = false: the other sources are still scanned, JSON
        // values are not, and correlation still gets them.
        let c = init("[inspect]\njson = false\n[sinks.command_exec]\nallow = [\"*\"]");
        begin(c);
        assert_eq!(body(c, "application/json", doc, 9), (1, HOWDAH_ALLOW));
        assert!(take(c).is_none());
        assert!(!unsafe { (*c).inputs.is_empty() });
        assert_eq!(inspect(c, HOWDAH_SRC_GET, "q", b"' OR 1=1 --"), HOWDAH_LOG);
        unsafe { howdah_free(c) };
        // ... and with correlation not wanting the body either, it is not fed.
        let c = init("[inspect]\njson = false\n[sinks.input_correlation]\nbody = false");
        begin(c);
        assert_eq!(body(c, "application/json", doc, 9).0, 0);
        unsafe { howdah_free(c) };

        // [inspect] off: no scan, but correlation still gets the values.
        let c = init("[inspect]\nenabled = false\n[sinks.command_exec]\nallow = [\"*\"]");
        begin(c);
        assert_eq!(body(c, "application/json", doc, 9), (1, HOWDAH_ALLOW));
        assert!(take(c).is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn correlation_body_switch_and_off_modes() {
        let doc = br#"{"cmd":"echo MARKER_12345"}"#;
        // body = false: Layer 2 still lexes JSON, correlation remembers nothing.
        let c = init("[sinks.input_correlation]\nbody = false\n[sinks.command_exec]\nallow = [\"*\"]");
        begin(c);
        assert_eq!(body(c, "application/json", br#"{"q":"' OR 1=1 --","cmd":"echo MARKER_12345"}"#, 9), (1, HOWDAH_LOG));
        assert!(unsafe { (*c).inputs.is_empty() });
        sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345");
        assert!(corr_lines(c).is_empty());
        unsafe { howdah_free(c) };
        // Nothing wants the body: the glue is told not to feed it.
        for off in ["[sinks.input_correlation]\nbody = false\n[inspect]\nenabled = false", "mode = \"off\"\n[inspect]\nenabled = false", "[sinks]\nenabled = false\n[inspect]\nenabled = false"] {
            let c = init(off);
            begin(c);
            assert_eq!(body(c, "application/json", doc, 9).0, 0, "{off}");
            assert_eq!(unsafe { howdah_body_feed(c, doc.as_ptr() as _, doc.len()) }, HOWDAH_ALLOW);
            assert!(unsafe { (*c).inputs.is_empty() }, "{off}");
            unsafe { howdah_free(c) };
        }
        // NULL-safety.
        unsafe {
            assert_eq!(howdah_body_begin(std::ptr::null_mut(), std::ptr::null(), 0), 0);
            assert_eq!(howdah_body_feed(std::ptr::null_mut(), doc.as_ptr() as _, doc.len()), HOWDAH_ALLOW);
            let c = init("");
            begin(c);
            assert_eq!(howdah_body_begin(c, std::ptr::null(), 0), 1);
            assert_eq!(howdah_body_feed(c, std::ptr::null(), 5), HOWDAH_ALLOW);
            howdah_free(c);
        }
    }

    #[test]
    fn correlation_body_state_is_per_request_and_wiped() {
        let c = init(ALLOW_ALL);
        begin(c);
        // An unfinished string is sitting in the extractor's buffer.
        body(c, "application/json", br#"{"cmd":"echo MARKER_12345","tail":"echo MARKER_UNFINISHED"#, 11);
        assert!(!unsafe { (*c).inputs.is_empty() });
        unsafe { howdah_request_forget_inputs(c) };
        assert!(unsafe { (*c).inputs.is_empty() });
        assert!(!unsafe { (*c).json_dirty });
        sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345");
        assert!(corr_lines(c).is_empty());
        // Bytes that arrive after the wipe (a late drain) are not wanted.
        assert_eq!(unsafe { howdah_body_feed(c, b"[\"echo MARKER_12345\"]".as_ptr() as _, 21) }, HOWDAH_ALLOW);
        assert!(unsafe { (*c).inputs.is_empty() });
        // The next request does not inherit the previous body's lexer state:
        // were the open string still open, this value would be glued to it.
        begin(c);
        body(c, "application/json", br#"["echo MARKER_SECOND"]"#, 4);
        sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_SECOND");
        assert_eq!(corr_lines(c).len(), 1);
        begin(c);
        assert!(unsafe { (*c).inputs.is_empty() });
        unsafe { howdah_free(c) };
    }

    #[test]
    fn correlation_header_values() {
        let c = init(ALLOW_ALL);
        begin(c);
        assert_eq!(inspect(c, HOWDAH_SRC_HEADER, "HTTP_USER_AGENT", b"echo MARKER_12345"), HOWDAH_ALLOW);
        // Layer 2 does not scan header values, whatever they look like.
        assert_eq!(inspect(c, HOWDAH_SRC_HEADER, "HTTP_REFERER", b"' OR 1=1 -- ; cat /etc/passwd"), HOWDAH_ALLOW);
        assert!(take(c).is_none());
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "passthru", b"echo MARKER_12345"), HOWDAH_LOG);
        let l = corr_lines(c);
        assert!(l[0].contains("header value reached passthru verbatim (whole argument)"), "{l:?}");
        assert!(!l[0].contains("USER_AGENT") && !l[0].contains("MARKER"), "{l:?}");
        unsafe { howdah_free(c) };

        let c = init("[sinks.input_correlation]\nheaders = false\n[sinks.command_exec]\nallow = [\"*\"]");
        begin(c);
        inspect(c, HOWDAH_SRC_HEADER, "HTTP_USER_AGENT", b"echo MARKER_12345");
        inspect(c, HOWDAH_SRC_POST, "c", b"echo MARKER_POST1");
        assert_eq!(unsafe { (*c).inputs.len() }, 1, "headers off leaves the other sources alone");
        sink(c, HOWDAH_SINK_COMMAND_EXEC, "passthru", b"echo MARKER_12345");
        assert!(corr_lines(c).is_empty());
        unsafe { howdah_free(c) };
    }

    // ---- correlation targets: unserialize, outbound URLs ----

    #[test]
    fn correlation_unserialize_needs_object_tokens_and_the_whole_argument() {
        let obj = b"O:8:\"stdClass\":1:{s:1:\"a\";i:1;}";
        let c = init("");
        begin(c);
        inspect(c, HOWDAH_SRC_COOKIE, "prefs", obj);
        inspect(c, HOWDAH_SRC_COOKIE, "cart", b"a:2:{i:0;s:3:\"abc\";i:1;i:42;}");
        inspect(c, HOWDAH_SRC_POST, "name", b"stdClass-like text");
        // The unserialize sink itself is off by default: the only line is ours.
        assert_eq!(sink(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", obj), HOWDAH_LOG);
        let l = sink_lines(c);
        assert_eq!(l.len(), 1, "{l:?}");
        assert!(l[0].contains("\"rule\":\"input_reaches_sink\"") && l[0].contains("\"action\":\"log\""), "{l:?}");
        assert!(l[0].contains("cookie value reached unserialize verbatim (whole argument, serialized object)"), "{l:?}");
        assert!(!l[0].contains("stdClass") && !l[0].contains("prefs"), "{l:?}");
        // Scalars and arrays from the request are not an event.
        assert_eq!(sink(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", b"a:2:{i:0;s:3:\"abc\";i:1;i:42;}"), HOWDAH_ALLOW);
        // An object that did not come from the request is not an event.
        assert_eq!(sink(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", b"O:8:\"stdClass\":0:{}"), HOWDAH_ALLOW);
        // The value wrapped in something else is not the whole argument.
        let mut wrapped = b"a:1:{i:0;".to_vec();
        wrapped.extend_from_slice(obj);
        wrapped.push(b'}');
        assert_eq!(sink(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", &wrapped), HOWDAH_ALLOW);
        assert!(sink_lines(c).is_empty());
        unsafe { howdah_free(c) };

        // The sink's own rule keeps its behaviour; both lines are written.
        let c = init("[sinks.unserialize]\nmode = \"detect\"");
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "data", obj);
        assert_eq!(sink(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", obj), HOWDAH_LOG);
        let l = sink_lines(c);
        assert_eq!(l.len(), 2, "{l:?}");
        assert!(l[0].contains("\"rule\":\"unserialize\"") && l[1].contains("post value reached unserialize"), "{l:?}");
        unsafe { howdah_free(c) };

        // block refuses the call; the switch turns only this target off.
        let c = init("[sinks.input_correlation]\nmode = \"block\"");
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "data", obj);
        assert_eq!(sink(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", obj), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
        let c = init("[sinks.input_correlation]\nunserialize = false\n[sinks.command_exec]\nallow = [\"*\"]");
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "data", obj);
        inspect(c, HOWDAH_SRC_POST, "c", b"echo MARKER_12345");
        assert_eq!(sink(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", obj), HOWDAH_ALLOW);
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345"), HOWDAH_LOG);
        unsafe { howdah_free(c) };
    }

    fn url_probe(c: *mut howdah_ctx, url: &str, bare: i32) -> i32 {
        unsafe { howdah_correlate_url_probe(c, url.as_ptr() as _, url.len(), bare) }
    }
    fn url_at(c: *mut howdah_ctx, name: &str, url: &str, bare: i32, script: &str) -> i32 {
        unsafe {
            howdah_correlate_url_at(
                c,
                name.as_ptr() as _,
                name.len(),
                url.as_ptr() as _,
                url.len(),
                bare,
                script.as_ptr() as _,
                script.len(),
                std::ptr::null(),
                0,
            )
        }
    }

    #[test]
    fn correlation_outbound_url_is_detect_only() {
        let whole = "http://192.0.2.10/hook?id=1";
        for toml in ["[sinks.input_correlation]\noutbound_url = true", "[sinks.input_correlation]\noutbound_url = true\nmode = \"block\""] {
            let c = init(toml);
            begin(c);
            assert_eq!(unsafe { howdah_correlate_url_armed(c) }, 1);
            inspect(c, HOWDAH_SRC_POST, "callback", whole.as_bytes());
            inspect(c, HOWDAH_SRC_GET, "host", b"internal.example.test");
            inspect(c, HOWDAH_SRC_GET, "file", b"/var/data/report.csv");
            assert_eq!(url_probe(c, whole, 0), 1);
            // Never a block, whatever the rule's mode.
            assert_eq!(url_at(c, "file_get_contents", whole, 0, "/srv/app/hook.php"), HOWDAH_LOG, "{toml}");
            let l = sink_lines(c);
            assert_eq!(l.len(), 1, "{l:?}");
            assert!(l[0].contains("\"rule\":\"input_reaches_sink\"") && l[0].contains("\"action\":\"log\""), "{l:?}");
            assert!(l[0].contains("post value reached file_get_contents verbatim (whole URL)"), "{l:?}");
            assert!(!l[0].contains("192.0.2.10") && !l[0].contains("callback") && !l[0].contains("hook?"), "{l:?}");
            assert_eq!(url_at(c, "curl_exec", "https://internal.example.test/api/status", 1, ""), HOWDAH_LOG);
            let l = sink_lines(c);
            assert!(l[0].contains("get value reached curl_exec verbatim (URL host)"), "{l:?}");
            assert!(!l[0].contains("internal.example.test"), "{l:?}");
            assert_eq!(url_at(c, "fsockopen", "internal.example.test", 1, ""), HOWDAH_LOG);
            assert!(sink_lines(c)[0].contains("get value reached fsockopen verbatim (URL host)"));
            // A local file a request named is not an outbound call.
            assert_eq!(url_probe(c, "/var/data/report.csv", 0), 0);
            assert_eq!(url_at(c, "fopen", "/var/data/report.csv", 0, ""), HOWDAH_ALLOW);
            // A fixed URL beside unrelated request values.
            assert_eq!(url_probe(c, "https://api.example.test/v2/rates?base=EUR", 0), 0);
            assert!(sink_lines(c).is_empty());
            unsafe { howdah_free(c) };
        }
    }

    #[test]
    fn correlation_outbound_url_needs_a_network_target() {
        let c = init("[sinks.input_correlation]\noutbound_url = true");
        begin(c);
        // Values that are wrapper URLs, not network targets: the SSRF parser
        // has the last word, so reading them through a URL sink is no event.
        inspect(c, HOWDAH_SRC_GET, "f", b"php://filter/resource=index.php");
        inspect(c, HOWDAH_SRC_GET, "g", b"file:///var/data/report.csv");
        assert_eq!(url_probe(c, "php://filter/resource=index.php", 0), 0);
        assert_eq!(url_probe(c, "file:///var/data/report.csv", 0), 0);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn correlation_outbound_url_switch_and_exception() {
        let whole = "http://192.0.2.10/hook?id=1";
        // Off unless asked for: the default configuration is one of the "off" cases.
        for off in ["", "[sinks.input_correlation]\noutbound_url = false", "[sinks.input_correlation]\noutbound_url = true\nmode = \"off\"", "[sinks]\nenabled = false\n[sinks.input_correlation]\noutbound_url = true"] {
            let c = init(off);
            begin(c);
            assert_eq!(unsafe { howdah_correlate_url_armed(c) }, 0, "{off}");
            inspect(c, HOWDAH_SRC_POST, "callback", whole.as_bytes());
            assert_eq!(url_probe(c, whole, 0), 0, "{off}");
            assert_eq!(url_at(c, "file_get_contents", whole, 0, ""), HOWDAH_ALLOW, "{off}");
            assert!(sink_lines(c).is_empty());
            unsafe { howdah_free(c) };
        }
        // outbound_url = false leaves the other targets alone.
        let c = init("[sinks.input_correlation]\noutbound_url = false\n[sinks.command_exec]\nallow = [\"*\"]");
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "c", b"echo MARKER_12345");
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345"), HOWDAH_LOG);
        unsafe { howdah_free(c) };
        // The webhook sender that fetches what it is given: a scoped exception.
        let toml = "exceptions_log = true\n[sinks.input_correlation]\noutbound_url = true\n[[exceptions]]\nrule = \"sinks.input_reaches_sink\"\nscript = \"/srv/app/webhooks/send.php\"\nreason = \"webhook sender\"";
        let c = init(toml);
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "callback", whole.as_bytes());
        assert_eq!(url_at(c, "curl_exec", whole, 1, "/srv/app/webhooks/send.php"), HOWDAH_ALLOW);
        let l = sink_lines(c);
        assert!(l.len() == 1 && l[0].contains("\"action\":\"excepted\""), "{l:?}");
        assert_eq!(url_at(c, "curl_exec", whole, 1, "/srv/app/other.php"), HOWDAH_LOG);
        unsafe {
            assert_eq!(howdah_correlate_url_armed(std::ptr::null_mut()), 0);
            assert_eq!(howdah_correlate_url_probe(std::ptr::null_mut(), whole.as_ptr() as _, whole.len(), 0), 0);
            assert_eq!(howdah_correlate_url_probe(c, std::ptr::null(), 4, 0), 0);
            howdah_free(c);
        }
    }

    // ---- [sinks] observe: observe-and-propose for Layer 3 ---------------------

    fn jl(line: &str) -> serde_json::Value {
        serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"))
    }
    fn obs_line(c: *mut howdah_ctx) -> serde_json::Value {
        let lines = sink_lines(c);
        assert_eq!(lines.len(), 1, "{lines:?}");
        jl(&lines[0])
    }

    #[test]
    fn observe_is_off_by_default_and_then_nothing_changes() {
        let c = init("");
        assert_eq!(unsafe { howdah_sinks_observe(c) }, 0);
        begin(c);
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "exec", b"/usr/bin/convert a b", "/srv/app/x.php", None), HOWDAH_LOG);
        let v = obs_line(c);
        assert_eq!(v["reason"], "non-allowlisted command via exec");
        assert!(v.get("script").is_none(), "{v}");
        // An empty include allowlist stays inert.
        assert_eq!(sink_at(c, HOWDAH_SINK_INCLUDE, "include", b"/srv/app/lib/a.php", "/srv/app/x.php", None), HOWDAH_ALLOW);
        assert!(sink_lines(c).is_empty());
        unsafe { howdah_free(c) };
        // Block still blocks.
        let c = init("[sinks]\nmode = \"block\"");
        begin(c);
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "exec", b"id", "/srv/app/x.php", None), HOWDAH_BLOCK);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_getter_follows_the_layer_switches() {
        for (toml, want) in [
            ("[sinks]\nobserve = true", 1),
            ("[sinks]\nobserve = false", 0),
            ("[sinks]\nobserve = true\nenabled = false", 0),
            ("mode = \"off\"\n[sinks]\nobserve = true", 0),
        ] {
            let c = init(toml);
            assert_eq!(unsafe { howdah_sinks_observe(c) }, want, "{toml}");
            unsafe { howdah_free(c) };
        }
        assert_eq!(unsafe { howdah_sinks_observe(std::ptr::null_mut()) }, 0);
        // Not a mode value, not a Layer 2 key, not a string.
        assert!(Config::from_toml("[sinks]\nobserve = \"true\"").is_err());
        assert!(Config::from_toml("[sinks]\nobserve = 1").is_err());
        assert!(Config::from_toml("[inspect]\nobserve = true").is_err());
        assert!(Config::from_toml("[sinks.command_exec]\nobserve = true").is_err());
        assert!(!Config::from_toml("").unwrap().sinks.observe);
    }

    #[test]
    fn observe_command_exec_proposes_the_program_and_never_blocks() {
        let c = init("[sinks]\nobserve = true\nmode = \"block\"");
        begin(c);
        let cmd = b"/usr/bin/convert in.png -comment HUNTER2SECRET out.png";
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "exec", cmd, "/srv/app/cron.php", None), HOWDAH_LOG);
        let v = obs_line(c);
        assert_eq!(v["action"], "log");
        assert_eq!(v["rule"], "command_exec");
        assert_eq!(
            v["reason"],
            "proposed: non-allowlisted command via exec; [sinks.command_exec] allow = ['/usr/bin/convert *'] would cover it"
        );
        assert_eq!(v["script"], "/srv/app/cron.php");
        let raw = v.to_string();
        for leak in ["HUNTER2", "in.png", "-comment", "out.png"] {
            assert!(!raw.contains(leak), "{leak} in {raw}");
        }
        unsafe { howdah_free(c) };
        // The proposed entry, pasted into the config, covers the call.
        let c = init("[sinks]\nobserve = true\nmode = \"block\"\n[sinks.command_exec]\nallow = ['/usr/bin/convert *']");
        begin(c);
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "exec", cmd, "/srv/app/cron.php", None), HOWDAH_ALLOW);
        assert!(sink_lines(c).is_empty());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_command_exec_withholds_a_program_that_is_not_plain() {
        let c = init("[sinks]\nobserve = true");
        begin(c);
        for cmd in [&b"DB_PASSWORD=HUNTER2SECRET /usr/bin/backup"[..], b"$(HUNTER2SECRET)", b"'HUNTER2SECRET' x"] {
            assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "system", cmd, "/srv/app/b.php", None), HOWDAH_LOG);
            let v = obs_line(c);
            assert_eq!(
                v["reason"],
                "proposed: non-allowlisted command via system; [[exceptions]] rule = 'sinks.command_exec' with script = this line's script would cover it"
            );
            assert!(!v.to_string().contains("HUNTER2"), "{v}");
        }
        // No script known (the plain entry point): the other facets are named.
        assert_eq!(sink(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"a|b"), HOWDAH_LOG);
        let v = obs_line(c);
        assert!(v["reason"].as_str().unwrap().ends_with("with a uri_prefix or client_cidr would cover it"), "{v}");
        assert!(v.get("script").is_none());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_proc_open_array_proposes_argv0() {
        let c = init("[sinks]\nobserve = true\nmode = \"block\"");
        begin(c);
        let packed = b"\0/usr/bin/gs\0-sOutputFile=HUNTER2SECRET\0";
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_ARGV, "proc_open", packed, "/srv/app/pdf.php", None), HOWDAH_LOG);
        let v = obs_line(c);
        assert_eq!(
            v["reason"],
            "proposed: non-allowlisted command via proc_open; [sinks.command_exec] allow = ['/usr/bin/gs *'] would cover it"
        );
        assert!(!v.to_string().contains("HUNTER2"));
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_include_with_an_empty_list_proposes_each_directory_once() {
        let c = init("[sinks]\nobserve = true");
        begin(c);
        let at = "/srv/app/index.php";
        assert_eq!(sink_at(c, HOWDAH_SINK_INCLUDE, "require_once", b"/srv/app/lib/sess_HUNTER2SECRET.php", at, None), HOWDAH_LOG);
        let v = obs_line(c);
        assert_eq!(v["rule"], "include");
        assert_eq!(v["action"], "log");
        assert_eq!(
            v["reason"],
            "proposed: include via require_once with an empty allow_paths; [sinks.include] allow_paths = ['/srv/app/lib'] would cover it"
        );
        assert_eq!(v["script"], at);
        assert!(!v.to_string().contains("HUNTER2"));
        // Same directory again, any file: silent. A new directory: one line.
        for f in [&b"/srv/app/lib/b.php"[..], b"/srv/app/lib/./c.php", b"/srv/app/x/../lib/d.php"] {
            assert_eq!(sink_at(c, HOWDAH_SINK_INCLUDE, "include", f, at, None), HOWDAH_ALLOW);
            assert!(sink_lines(c).is_empty());
        }
        assert_eq!(sink_at(c, HOWDAH_SINK_INCLUDE, "include", b"/srv/app/tpl/a.php", at, None), HOWDAH_LOG);
        assert!(obs_line(c)["reason"].as_str().unwrap().contains("['/srv/app/tpl']"));
        // A target no list entry can cover is noted once, with the exception.
        assert_eq!(sink_at(c, HOWDAH_SINK_INCLUDE, "include", b"relative/HUNTER2SECRET.php", at, None), HOWDAH_LOG);
        let v = obs_line(c);
        assert!(v["reason"].as_str().unwrap().contains("[[exceptions]] rule = 'sinks.include'"), "{v}");
        assert!(!v.to_string().contains("HUNTER2"));
        assert_eq!(sink_at(c, HOWDAH_SINK_INCLUDE, "include", b"other/rel.php", at, None), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_include_table_is_bounded_and_says_so_once() {
        use crate::sinks::propose::SEEN_SLOTS;
        let c = init("[sinks]\nobserve = true");
        begin(c);
        let mut lines = 0;
        for i in 0..SEEN_SLOTS * 3 {
            let t = format!("/srv/d{i}/a.php");
            sink_at(c, HOWDAH_SINK_INCLUDE, "include", t.as_bytes(), "/srv/app/i.php", None);
            lines += sink_lines(c).len();
        }
        // One per remembered directory, plus the one "table is full" line.
        assert_eq!(lines, SEEN_SLOTS + 1);
        assert_eq!(sink_at(c, HOWDAH_SINK_INCLUDE, "include", b"/srv/new/a.php", "/srv/app/i.php", None), HOWDAH_ALLOW);
        assert!(sink_lines(c).is_empty());
        unsafe { howdah_free(c) };
        let c = init("[sinks]\nobserve = true");
        begin(c);
        let mut last = String::new();
        for i in 0..=SEEN_SLOTS {
            let t = format!("/srv/d{i}/a.php");
            sink_at(c, HOWDAH_SINK_INCLUDE, "include", t.as_bytes(), "/srv/app/i.php", None);
            if let Some(l) = take_sink(c) {
                last = l;
            }
        }
        let v = jl(&last);
        assert_eq!(v["action"], "log");
        assert!(v["reason"].as_str().unwrap().starts_with("proposed: include directory table is full (256 directories)"), "{v}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_include_with_a_list_is_a_finding_every_time_and_never_blocks() {
        let c = init("[sinks]\nobserve = true\n[sinks.include]\nmode = \"block\"\nallow_paths = [\"/srv/app\"]");
        begin(c);
        assert_eq!(sink_at(c, HOWDAH_SINK_INCLUDE, "include", b"/srv/app/lib/a.php", "/srv/app/i.php", None), HOWDAH_ALLOW);
        for _ in 0..3 {
            assert_eq!(sink_at(c, HOWDAH_SINK_INCLUDE, "include", b"/opt/shared/a.php", "/srv/app/i.php", None), HOWDAH_LOG);
            assert_eq!(
                obs_line(c)["reason"],
                "proposed: include path outside allowlist via include; [sinks.include] allow_paths = ['/opt/shared'] would cover it"
            );
        }
        unsafe { howdah_free(c) };
        // Without observe the same config blocks, with the reason it always had.
        let c = init("[sinks.include]\nmode = \"block\"\nallow_paths = [\"/srv/app\"]");
        begin(c);
        assert_eq!(sink_at(c, HOWDAH_SINK_INCLUDE, "include", b"/opt/shared/a.php", "/srv/app/i.php", None), HOWDAH_BLOCK);
        assert_eq!(obs_line(c)["reason"], "include path outside allowlist via include");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_leaves_the_enforced_guards_enforcing() {
        let c = init("[sinks]\nobserve = true");
        begin(c);
        // The include wrapper firewall: still a block, its own reason, plus script.
        assert_eq!(
            sink_at(c, HOWDAH_SINK_INCLUDE, "include", b"php://filter/resource=x", "/srv/app/i.php", None),
            HOWDAH_BLOCK
        );
        let v = obs_line(c);
        assert_eq!(v["rule"], "include_wrapper");
        assert_eq!(v["action"], "block");
        assert!(!v["reason"].as_str().unwrap().contains("proposed"), "{v}");
        assert_eq!(v["script"], "/srv/app/i.php");
        // xxe: still strips (a block line).
        assert_eq!(xml_check(c, "simplexml_load_string", XXE_DOC, 2, HOWDAH_XML_CAN_STRIP), HOWDAH_STRIP);
        let v = obs_line(c);
        assert_eq!(v["action"], "block");
        assert!(!v["reason"].as_str().unwrap().contains("proposed"), "{v}");
        // phar signature downgrade: still a block.
        assert_eq!(sink_at(c, HOWDAH_SINK_PHAR_SIG, "phar", b"downgrade", "/srv/app/i.php", None), HOWDAH_BLOCK);
        let v = obs_line(c);
        assert_eq!(v["action"], "block");
        assert!(!v["reason"].as_str().unwrap().contains("proposed"), "{v}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_does_not_arm_a_sink_that_is_off() {
        let c = init("[sinks]\nobserve = true");
        begin(c);
        assert_eq!(sink_at(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", b"O:3:\"Foo\":0:{}", "/srv/a.php", None), HOWDAH_ALLOW);
        assert_eq!(sink_at(c, HOWDAH_SINK_PHAR, "file_exists", b"phar:///srv/a.phar", "/srv/a.php", None), HOWDAH_ALLOW);
        assert_eq!(ssrf(c, "internal.example", &[rec4([127, 0, 0, 1])]), HOWDAH_ALLOW);
        assert!(sink_lines(c).is_empty());
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_unserialize_proposes_class_names_only() {
        let c = init("[sinks]\nobserve = true\n[sinks.unserialize]\nmode = \"block\"\nallow_classes = [\"Known\"]");
        begin(c);
        let p = b"a:3:{i:0;O:5:\"Known\":0:{}i:1;O:8:\"App\\Cart\":1:{s:7:\"zzfield\";s:13:\"HUNTER2SECRET\";}i:2;O:4:\"Item\":0:{}}";
        assert_eq!(sink_at(c, HOWDAH_SINK_UNSERIALIZE, "unserialize", p, "/srv/app/cart.php", None), HOWDAH_LOG);
        let v = obs_line(c);
        assert_eq!(
            v["reason"],
            "proposed: unserialize via unserialize: class 'App\\Cart' not allowlisted; [sinks.unserialize] allow_classes = ['App\\Cart', 'Item'] would cover it"
        );
        let raw = v.to_string();
        assert!(!raw.contains("HUNTER2") && !raw.contains("zzfield"), "{raw}");
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_phar_and_ssrf_propose_directory_and_host() {
        let c = init("[sinks]\nobserve = true\n[sinks.phar]\nmode = \"block\"\n[sinks.ssrf]\nmode = \"block\"");
        begin(c);
        assert_eq!(
            sink_at(c, HOWDAH_SINK_PHAR, "file_exists", b"phar:///srv/app/vendor/tool.phar/src/HUNTER2SECRET.php", "/srv/app/a.php", None),
            HOWDAH_LOG
        );
        let v = obs_line(c);
        assert_eq!(
            v["reason"],
            "proposed: phar stream access outside allowlist via file_exists; [sinks.phar] allow_paths = ['/srv/app/vendor'] would cover it"
        );
        assert!(!v.to_string().contains("HUNTER2") && !v.to_string().contains("tool.phar"));
        assert_eq!(ssrf(c, "internal.example", &[rec4([127, 0, 0, 1])]), HOWDAH_LOG);
        let v = obs_line(c);
        let r = v["reason"].as_str().unwrap();
        assert!(r.starts_with("proposed: ssrf via http: host=internal.example port=80 ip=127.0.0.1 class=loopback; "), "{r}");
        assert!(r.ends_with("[sinks.ssrf] allow_hosts = ['internal.example'] would cover it"), "{r}");
        unsafe { howdah_free(c) };
        // And that entry does cover it.
        let c = init("[sinks]\nobserve = true\n[sinks.ssrf]\nmode = \"block\"\nallow_hosts = ['internal.example']");
        begin(c);
        assert_eq!(ssrf(c, "internal.example", &[rec4([127, 0, 0, 1])]), HOWDAH_ALLOW);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_rules_without_a_list_propose_the_scoped_exception() {
        let c = init("[sinks]\nobserve = true\nmode = \"block\"");
        begin(c);
        assert_eq!(sink_at(c, HOWDAH_SINK_EVAL, "eval", b"echo 'HUNTER2SECRET';", "/srv/app/tpl.php", None), HOWDAH_LOG);
        let v = obs_line(c);
        assert_eq!(
            v["reason"],
            "proposed: dynamic code evaluation via eval; [[exceptions]] rule = 'sinks.eval' with script = this line's script would cover it"
        );
        assert_eq!(v["script"], "/srv/app/tpl.php");
        assert!(!v.to_string().contains("HUNTER2"));
        unsafe { howdah_free(c) };
        // The exception it names is accepted by the config and silences the rule.
        let c = init("[sinks]\nobserve = true\n[[exceptions]]\nrule = 'sinks.eval'\nscript = '/srv/app/tpl.php'\nreason = 'template engine'");
        begin(c);
        assert_eq!(sink_at(c, HOWDAH_SINK_EVAL, "eval", b"echo 1;", "/srv/app/tpl.php", None), HOWDAH_ALLOW);
        assert_eq!(sink_at(c, HOWDAH_SINK_EVAL, "eval", b"echo 1;", "/srv/app/other.php", None), HOWDAH_LOG);
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_correlation_and_sql_rules_never_block_and_propose() {
        let c = init("[sinks]\nobserve = true\n[sinks.input_correlation]\nmode = \"block\"\n[sinks.sql_query]\nmode = \"block\"\n[sinks.command_exec]\nallow = [\"*\"]");
        begin(c);
        inspect(c, HOWDAH_SRC_POST, "c", b"echo MARKER_12345");
        assert_eq!(sink_at(c, HOWDAH_SINK_COMMAND_EXEC, "system", b"echo MARKER_12345", "/srv/app/run.php", None), HOWDAH_LOG);
        let v = obs_line(c);
        assert_eq!(v["rule"], "input_reaches_sink");
        assert_eq!(
            v["reason"],
            "proposed: post value reached system verbatim (whole argument); [[exceptions]] rule = 'sinks.input_reaches_sink' with script = this line's script would cover it"
        );
        assert!(!v.to_string().contains("MARKER_12345"));
        inspect(c, HOWDAH_SRC_GET, "user_id", b"1 OR 1=1");
        assert_eq!(sql(c, "mysqli_query", b"SELECT secret_col FROM accounts_tbl WHERE id = 1 OR 1=1"), HOWDAH_LOG);
        let v = obs_line(c);
        assert_eq!(v["rule"], "sql_injection_at_query");
        let r = v["reason"].as_str().unwrap();
        assert!(r.starts_with("proposed: get value changes the structure of the query passed to mysqli_query"), "{r}");
        assert!(r.ends_with("[[exceptions]] rule = 'sinks.sql_injection_at_query' with script = this line's script would cover it"), "{r}");
        assert_eq!(v["script"], "/srv/app/index.php");
        for leak in ["OR 1=1", "user_id", "accounts_tbl", "secret_col"] {
            assert!(!v.to_string().contains(leak), "{leak}");
        }
        unsafe { howdah_free(c) };
    }

    #[test]
    fn observe_mail_never_blocks_and_proposes_nothing_it_cannot_honour() {
        let c = init("[sinks]\nobserve = true\n[sinks.mail]\nmode = \"block\"");
        begin(c);
        assert_eq!(mail(c, b"", b"-X/var/www/html/HUNTER2SECRET.php"), HOWDAH_LOG);
        let v = obs_line(c);
        assert_eq!(v["rule"], "mail_injection");
        let r = v["reason"].as_str().unwrap();
        assert!(r.starts_with("proposed: ") && !r.contains("would cover it") && !r.contains("HUNTER2"), "{r}");
        unsafe { howdah_free(c) };
    }

    /// A proposal is `action: "log"`. No proposal line can be read as a block
    /// by a consumer that matches the text `"action":"block"`, whatever the
    /// script is called.
    #[test]
    fn observe_lines_are_never_blocks_even_with_a_hostile_script_name() {
        let c = init("[sinks]\nobserve = true\nmode = \"block\"");
        begin(c);
        let hostile = "/up/\"action\":\"block\",\"x\":\"\n\u{1b}[2J.php";
        for (id, name, arg) in [
            (HOWDAH_SINK_COMMAND_EXEC, "system", &b"id"[..]),
            (HOWDAH_SINK_EVAL, "eval", b"1;"),
            (HOWDAH_SINK_INCLUDE, "include", b"/srv/x/a.php"),
        ] {
            assert_eq!(sink_at(c, id, name, arg, hostile, None), HOWDAH_LOG);
            for l in sink_lines(c) {
                assert!(!l.contains("\"action\":\"block\"") && !l.contains('\n') && !l.contains('\u{1b}'), "{l}");
                let v = jl(&l);
                assert_eq!(v["action"], "log");
                assert!(v["reason"].as_str().unwrap().starts_with("proposed: "));
                assert_eq!(v["script"], hostile);
            }
        }
        unsafe { howdah_free(c) };
    }
}
