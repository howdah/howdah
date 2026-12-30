//! Privacy-preserving JSON event log: one JSON line per security event.
//!
//! `EventRecord` deliberately has no field for request bodies, cookies or
//! Authorization headers, so they cannot be logged by construction.
//!
//! The line format is a versioned contract (see `docs/log-schema.md` and
//! `docs/howdah-event.schema.json`). Schema 2 is the eight 1.x fields
//! unchanged plus `schema`, `layer` and `version`, all derived from the build
//! and the rule id, never from the request. Adding a field does not bump
//! `schema`; removing, renaming or retyping one does.

use crate::limits::RuleId;
use crate::rules::Action;

/// Version of the event line format. 1 was the unversioned 1.0 to 1.4.0 line.
pub const SCHEMA_VERSION: u32 = 2;

/// Every key of a schema-2 event line, in documentation order.
pub const EVENT_FIELDS: [&str; 11] = [
    "schema", "version", "ts", "request_id", "layer", "rule", "action", "client_ip", "method", "uri",
    "reason",
];

/// Keys that only some lines carry, in documentation order: the
/// script-identity fields of a Layer 4 finding (see [`ScriptIdentity`]) and
/// `script`, the executing script's path on a Layer 3 line written with
/// `[sinks] observe = true`. Every one is optional, so a line without them is
/// still a complete schema-2 line.
pub const OPTIONAL_EVENT_FIELDS: [&str; 4] = ["script_sha256", "script_mtime", "script_uid", "script"];

/// Longest `script` path written; a longer one is left out (a cut path is
/// not a path an exception could be written from).
pub const MAX_SCRIPT_FIELD: usize = 1024;

/// Identity of the script file a Layer 4 finding is attributed to, taken from
/// one `stat` (and, for the digest, one bounded read) of that file at the
/// moment the event is written. It describes the file on disk at that moment,
/// which is not necessarily the bytes PHP compiled (opcache, or a file replaced
/// mid-request). Never file contents, only these three facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptIdentity {
    /// SHA-256 of the file's bytes; `None` when it could not be read or is
    /// larger than the glue's hashing cap.
    pub sha256: Option<[u8; 32]>,
    /// Modification time, Unix epoch seconds.
    pub mtime: i64,
    /// Owner user id.
    pub uid: u32,
}

/// The protection layer a rule belongs to: 1 = request-shape limits
/// (multipart, input shape, request headers, and the self-test marker),
/// 2 = input inspection, 3 = sink hardening, 4 = after-breach behaviour.
/// Exhaustive on purpose: a new `RuleId` variant does not compile until it is
/// given a layer.
pub fn rule_layer(r: RuleId) -> u8 {
    match r {
        RuleId::MaxParts
        | RuleId::MaxFiles
        | RuleId::MaxPartHeaders
        | RuleId::MaxPartHeaderBytes
        | RuleId::MaxFieldNameLen
        | RuleId::MaxFilenameLen
        | RuleId::ParseMemoryBudget
        | RuleId::MalformedMultipart
        | RuleId::UploadProgressAbuse
        | RuleId::FastcgiSmuggle
        | RuleId::SelfTest
        | RuleId::MaxInputVars
        | RuleId::MaxInputNestingDepth
        | RuleId::MaxInputKeyBytes
        | RuleId::MaxRequestHeaders
        | RuleId::MaxRequestHeaderBytes
        | RuleId::OutOfMemory
        | RuleId::StartupFatal
        | RuleId::FatalRecycle
        | RuleId::NestedRequest
        | RuleId::AbortedInclude
        | RuleId::MultipartNotAllowed
        | RuleId::PostTooLarge
        | RuleId::NestingBudget
        | RuleId::ParseMemoryEstimate => 1,
        RuleId::SqlInjection
        | RuleId::PathTraversal
        | RuleId::CommandInjection
        | RuleId::CgiArgInjection
        | RuleId::StatusInjection
        | RuleId::InputEncoding => 2,
        RuleId::CommandExec
        | RuleId::Include
        | RuleId::Eval
        | RuleId::Unserialize
        | RuleId::Phar
        | RuleId::Ssrf
        | RuleId::IncludeWrapper
        | RuleId::FileOpen
        | RuleId::MailInjection
        | RuleId::PregEval
        | RuleId::CreateFunction
        | RuleId::AssertString
        | RuleId::DangerousCallback
        | RuleId::Xxe
        | RuleId::TlsVerify
        | RuleId::TlsSchemeCase
        | RuleId::MysqlEscape
        | RuleId::PharSignature
        | RuleId::SoapRequest
        | RuleId::InputReachesSink
        | RuleId::SqlInjectionAtQuery => 3,
        RuleId::UploadExec | RuleId::UnexpectedBinary | RuleId::UnexpectedEgress
        | RuleId::PhpWrite
        | RuleId::FileDelete
        | RuleId::SecretRead
        | RuleId::RiskyEnv => 4,
    }
}

/// One security event. Exactly these fields (plus the derived `schema`,
/// `layer` and `version`) are ever logged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRecord {
    /// UTC timestamp, Unix epoch milliseconds, as a decimal string. The FFI
    /// layer stamps it from the system clock at the moment the record is built
    /// (the core has no clock of its own otherwise).
    pub ts: String,
    pub request_id: String,
    pub rule: RuleId,
    pub action: Action,
    pub client_ip: String,
    pub method: String,
    pub uri: String,
    pub reason: String,
}

fn rule_name(r: RuleId) -> &'static str {
    match r {
        RuleId::MaxParts => "max_parts",
        RuleId::MaxFiles => "max_files",
        RuleId::MaxPartHeaders => "max_part_headers",
        RuleId::MaxPartHeaderBytes => "max_part_header_bytes",
        RuleId::MaxFieldNameLen => "max_field_name_len",
        RuleId::MaxFilenameLen => "max_filename_len",
        RuleId::ParseMemoryBudget => "parse_memory_budget",
        RuleId::MalformedMultipart => "malformed_multipart",
        RuleId::UploadProgressAbuse => "upload_progress_abuse",
        RuleId::FastcgiSmuggle => "fastcgi_smuggle",
        RuleId::SelfTest => "self_test",
        RuleId::MaxInputVars => "max_input_vars",
        RuleId::MaxInputNestingDepth => "max_input_nesting_depth",
        RuleId::MaxInputKeyBytes => "max_input_key_bytes",
        RuleId::MaxRequestHeaders => "max_request_headers",
        RuleId::MaxRequestHeaderBytes => "max_request_header_bytes",
        RuleId::SqlInjection => "sql_injection",
        RuleId::PathTraversal => "path_traversal",
        RuleId::CommandInjection => "command_injection",
        RuleId::CgiArgInjection => "cgi_arg_injection",
        RuleId::StatusInjection => "status_injection",
        RuleId::CommandExec => "command_exec",
        RuleId::Include => "include",
        RuleId::Eval => "eval",
        RuleId::Phar => "phar",
        RuleId::Ssrf => "ssrf",
        RuleId::IncludeWrapper => "include_wrapper",
        RuleId::FileOpen => "file_open",
        RuleId::Unserialize => "unserialize",
        RuleId::UploadExec => "upload_exec",
        RuleId::UnexpectedBinary => "unexpected_binary",
        RuleId::UnexpectedEgress => "unexpected_egress",
        RuleId::PhpWrite => "php_write",
        RuleId::FileDelete => "file_delete",
        RuleId::SecretRead => "secret_read",
        RuleId::RiskyEnv => "risky_env",
        RuleId::MailInjection => "mail_injection",
        RuleId::PregEval => "preg_eval",
        RuleId::CreateFunction => "create_function",
        RuleId::AssertString => "assert_string",
        RuleId::DangerousCallback => "dangerous_callback",
        RuleId::Xxe => "xxe",
        RuleId::TlsVerify => "tls_verify",
        RuleId::TlsSchemeCase => "tls_scheme_case",
        RuleId::MysqlEscape => "mysql_escape",
        RuleId::PharSignature => "phar_signature",
        RuleId::SoapRequest => "soap_request",
        RuleId::InputReachesSink => "input_reaches_sink",
        RuleId::SqlInjectionAtQuery => "sql_injection_at_query",
        RuleId::OutOfMemory => "out_of_memory",
        RuleId::StartupFatal => "startup_fatal",
        RuleId::FatalRecycle => "fatal_recycle",
        RuleId::NestedRequest => "nested_request",
        RuleId::AbortedInclude => "aborted_include",
        RuleId::MultipartNotAllowed => "multipart_not_allowed",
        RuleId::InputEncoding => "input_encoding",
        RuleId::PostTooLarge => "post_too_large",
        RuleId::NestingBudget => "nesting_budget",
        RuleId::ParseMemoryEstimate => "parse_memory_estimate",
    }
}

fn action_name(a: Action) -> &'static str {
    match a {
        Action::Allow => "allow",
        Action::Log => "log",
        Action::Block => "block",
        Action::Excepted => "excepted",
    }
}

/// Serialize a record as a single line of JSON (no trailing newline).
/// serde_json escapes control characters, so the output never contains a
/// raw newline. Keys come out in alphabetical order (serde_json's default
/// map); consumers must not depend on key order.
pub fn log_line(rec: &EventRecord) -> String {
    log_line_with_script(rec, None)
}

/// [`log_line`] plus the optional script-identity fields
/// ([`OPTIONAL_EVENT_FIELDS`]). With `None` the output is exactly `log_line`'s.
/// `script_sha256` is 64 lowercase hex characters; `script_mtime` and
/// `script_uid` are JSON integers.
pub fn log_line_with_script(rec: &EventRecord, script: Option<&ScriptIdentity>) -> String {
    log_line_with(rec, script, None)
}

/// [`log_line_with_script`] plus the optional `script` field: the executing
/// script as PHP reports it (the string an `[[exceptions]]` `script` facet
/// is matched against). Left out when `path` is `None`, empty or longer than
/// [`MAX_SCRIPT_FIELD`]. A path of code on the server, never file contents.
pub fn log_line_with(rec: &EventRecord, script: Option<&ScriptIdentity>, path: Option<&str>) -> String {
    let mut v = serde_json::json!({
        "schema": SCHEMA_VERSION,
        "version": env!("CARGO_PKG_VERSION"),
        "layer": rule_layer(rec.rule),
        "ts": rec.ts.clone(),
        "request_id": rec.request_id,
        "rule": rule_name(rec.rule),
        "action": action_name(rec.action),
        "client_ip": rec.client_ip,
        "method": rec.method,
        "uri": rec.uri,
        "reason": rec.reason,
    });
    if let (Some(id), Some(map)) = (script, v.as_object_mut()) {
        if let Some(sha) = &id.sha256 {
            let mut hex = String::with_capacity(64);
            for b in sha {
                hex.push(char::from_digit((b >> 4) as u32, 16).unwrap_or('0'));
                hex.push(char::from_digit((b & 0xf) as u32, 16).unwrap_or('0'));
            }
            map.insert("script_sha256".to_string(), hex.into());
        }
        map.insert("script_mtime".to_string(), id.mtime.into());
        map.insert("script_uid".to_string(), id.uid.into());
    }
    if let (Some(p), Some(map)) = (path, v.as_object_mut()) {
        if !p.is_empty() && p.len() <= MAX_SCRIPT_FIELD {
            map.insert("script".to_string(), p.into());
        }
    }
    // Serializing a Value with string keys cannot fail; fall back to `{}`.
    serde_json::to_string(&v).unwrap_or_else(|_| "{}".to_string())
}

/// A fixed-capacity, allocation-free line writer, for building one event line on
/// the stack where the allocator must not be called: the out-of-memory backstop
/// (a genuine system OOM cannot allocate) and the recycle facet (a
/// `max_execution_time` fatal on PHP <= 7.0 reaches `zend_error_cb` from the
/// SIGPROF handler, where `malloc` is not async-signal-safe). Silently refuses
/// to overflow; the caller checks `ok`.
struct LineBuf<'a> {
    out: &'a mut [u8],
    pos: usize,
    ok: bool,
}

impl<'a> LineBuf<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        LineBuf { out, pos: 0, ok: true }
    }
    fn raw(&mut self, b: &[u8]) {
        if self.ok && self.pos + b.len() <= self.out.len() {
            self.out[self.pos..self.pos + b.len()].copy_from_slice(b);
            self.pos += b.len();
        } else {
            self.ok = false;
        }
    }
    /// A JSON string value from untrusted bytes: only printable ASCII is kept,
    /// so the line is valid UTF-8 whatever the client sent.
    fn printable(&mut self, s: &[u8]) {
        for &b in s {
            match b {
                b'"' => self.raw(b"\\\""),
                b'\\' => self.raw(b"\\\\"),
                0x20..=0x7e => self.raw(&[b]),
                _ => {}
            }
        }
    }
    /// A JSON string value's bytes: `"` and `\` are backslash-escaped and
    /// control bytes (< 0x20) are dropped, so the result is always valid JSON.
    fn json(&mut self, s: &str) {
        for &b in s.as_bytes() {
            match b {
                b'"' => self.raw(b"\\\""),
                b'\\' => self.raw(b"\\\\"),
                0..=0x1f => {}
                _ => self.raw(&[b]),
            }
        }
    }
    fn uint(&mut self, mut n: u64) {
        if n == 0 {
            self.raw(b"0");
            return;
        }
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        while n > 0 {
            i -= 1;
            tmp[i] = b'0' + (n % 10) as u8;
            n /= 10;
        }
        self.raw(&tmp[i..]);
    }
}

/// The request an event line names, as raw bytes copied from the SAPI. Not
/// `&str`: a method or path can hold any byte, and [`write_event_line`] cannot
/// allocate to clean it up first.
#[derive(Debug, Clone, Copy, Default)]
pub struct LineMeta<'a> {
    pub client_ip: &'a [u8],
    pub method: &'a [u8],
    pub uri: &'a [u8],
}

/// Write one schema-2 event line — byte-for-byte what [`log_line`] produces —
/// into `out` with NO allocation, for the OOM / signal-context paths. Returns
/// the byte length, or 0 if it does not fit (the caller then writes nothing).
/// `ts`, `request_id` and `reason` are JSON-escaped here, and so is `meta`,
/// which is empty (`default()`) when the caller has no request to name. Keys
/// are emitted in the sorted order `serde_json` uses.
pub fn write_event_line(
    out: &mut [u8],
    rule: RuleId,
    action: Action,
    ts: &str,
    request_id: &str,
    reason: &str,
    meta: &LineMeta,
) -> usize {
    let mut b = LineBuf::new(out);
    b.raw(b"{\"action\":\"");
    b.json(action_name(action));
    b.raw(b"\",\"client_ip\":\"");
    b.printable(meta.client_ip);
    b.raw(b"\",\"layer\":");
    b.uint(rule_layer(rule) as u64);
    b.raw(b",\"method\":\"");
    b.printable(meta.method);
    b.raw(b"\",\"reason\":\"");
    b.json(reason);
    b.raw(b"\",\"request_id\":\"");
    b.json(request_id);
    b.raw(b"\",\"rule\":\"");
    b.json(rule_name(rule));
    b.raw(b"\",\"schema\":");
    b.uint(SCHEMA_VERSION as u64);
    b.raw(b",\"ts\":\"");
    b.json(ts);
    b.raw(b"\",\"uri\":\"");
    b.printable(meta.uri);
    b.raw(b"\",\"version\":\"");
    b.json(env!("CARGO_PKG_VERSION"));
    b.raw(b"\"}");
    if b.ok {
        b.pos
    } else {
        0
    }
}

/// Generate a request id: a process-wide monotonic counter (unique within the
/// process) followed by 16 hex chars of a keyed hash (makes ids unguessable
/// across restarts). Alphanumeric only, so it is safe in URLs and headers.
///
/// The hash also takes the process id and the clock. php-fpm and Apache
/// prefork fork their workers from a parent that already loaded Howdah, so
/// every worker starts with the same counter and the same hash keys; without
/// the pid and time, workers handed out the same ids (seen in the lab, three
/// FPM workers, one id), and a recycled pid would repeat them later.
pub fn new_request_id() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(n);
    // wasm32-unknown-unknown has no pid and no clock (both panic there); the
    // browser demo never forks.
    #[cfg(not(target_arch = "wasm32"))]
    {
        h.write_u32(std::process::id());
        if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            h.write_u128(d.as_nanos());
        }
    }
    format!("{:x}{:016x}", n, h.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn rec() -> EventRecord {
        EventRecord {
            ts: "1700000000000".to_string(),
            request_id: new_request_id(),
            rule: RuleId::MaxParts,
            action: Action::Block,
            client_ip: "203.0.113.7".into(),
            method: "POST".into(),
            uri: "/upload.php?a=1\n\"x\"".into(),
            reason: "too many\nparts".into(),
        }
    }

    #[test]
    fn write_event_line_matches_log_line() {
        // The no-alloc builder must be byte-for-byte what serde produces, for a
        // clean (control-free) OOM/recycle reason — the realistic shape.
        for (rule, action, reason) in [
            (RuleId::OutOfMemory, Action::Block, "worker ended on PHP out-of-memory at /var/www/x.php:42"),
            (RuleId::FatalRecycle, Action::Block, "worker recycled after a poisoning-class fatal (CVE-2026-109619)"),
            (RuleId::StartupFatal, Action::Log, "would recycle the worker"),
        ] {
            let r = EventRecord {
                ts: "1792864974141".to_string(),
                request_id: "o42".to_string(),
                rule,
                action,
                client_ip: String::new(),
                method: String::new(),
                uri: String::new(),
                reason: reason.to_string(),
            };
            let want = log_line(&r);
            let mut buf = [0u8; 1024];
            let n = write_event_line(&mut buf, rule, action, &r.ts, &r.request_id, reason, &LineMeta::default());
            assert_eq!(std::str::from_utf8(&buf[..n]).unwrap(), want, "{rule:?}");
        }
        // Escaping: a quote and backslash survive as valid JSON; control dropped.
        let mut buf = [0u8; 256];
        let n = write_event_line(&mut buf, RuleId::OutOfMemory, Action::Block, "1", "id", "a\"b\\c\x01d", &LineMeta::default());
        let v: serde_json::Value = serde_json::from_str(std::str::from_utf8(&buf[..n]).unwrap()).unwrap();
        assert_eq!(v["reason"], "a\"b\\cd");
        // Overflow: a buffer too small writes nothing (0), never a partial line.
        let mut small = [0u8; 8];
        assert_eq!(write_event_line(&mut small, RuleId::OutOfMemory, Action::Block, "1", "i", "r", &LineMeta::default()), 0);
    }

    #[test]
    fn write_event_line_carries_the_outer_request() {
        let m = LineMeta { client_ip: b"203.0.113.7", method: b"POST", uri: b"/a\"b\\c\xff\n" };
        let mut buf = [0u8; 2048];
        let n = write_event_line(&mut buf, RuleId::NestedRequest, Action::Block, "1", "o1", "r", &m);
        let v: serde_json::Value = serde_json::from_slice(&buf[..n]).unwrap();
        assert_eq!(v["client_ip"], "203.0.113.7");
        assert_eq!(v["method"], "POST");
        assert_eq!(v["uri"], "/a\"b\\c"); // bytes outside 0x20..=0x7e are dropped
        assert_eq!(v["rule"], "nested_request");
        assert_eq!(v["layer"], 1);
    }

    fn l4_rec() -> EventRecord {
        let mut r = rec();
        r.rule = RuleId::UnexpectedBinary;
        r.action = Action::Log;
        r
    }

    #[test]
    fn script_identity_adds_exactly_the_optional_fields() {
        let r = l4_rec();
        let id = ScriptIdentity { sha256: Some([0xab; 32]), mtime: 1_792_864_974, uid: 33 };
        let line = log_line_with_script(&r, Some(&id));
        assert!(!line.contains('\n'));
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        let keys: HashSet<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        // Every optional key but `script`, which is a Layer 3 observe field.
        let want: HashSet<&str> =
            EVENT_FIELDS.iter().chain(OPTIONAL_EVENT_FIELDS.iter()).copied().filter(|k| *k != "script").collect();
        assert_eq!(keys, want);
        assert_eq!(v["script_sha256"], "ab".repeat(32));
        assert_eq!(v["script_mtime"], 1_792_864_974i64);
        assert!(v["script_mtime"].is_i64());
        assert_eq!(v["script_uid"], 33);
        assert!(v["script_uid"].is_u64());
        // Everything else is untouched: dropping the optional keys gives the
        // plain line back.
        let mut plain = v.clone();
        for k in OPTIONAL_EVENT_FIELDS {
            plain.as_object_mut().unwrap().remove(k);
        }
        assert_eq!(plain, serde_json::from_str::<serde_json::Value>(&log_line(&r)).unwrap());
    }

    #[test]
    fn script_path_is_one_optional_field() {
        let mut r = rec();
        r.rule = RuleId::CommandExec;
        r.action = Action::Log;
        let v: serde_json::Value =
            serde_json::from_str(&log_line_with(&r, None, Some("/var/www/html/cron.php"))).unwrap();
        assert_eq!(v["script"], "/var/www/html/cron.php");
        let mut plain = v.clone();
        plain.as_object_mut().unwrap().remove("script");
        assert_eq!(plain, serde_json::from_str::<serde_json::Value>(&log_line(&r)).unwrap());
        // Absent, empty or over-long: the plain line, byte for byte.
        assert_eq!(log_line_with(&r, None, None), log_line(&r));
        assert_eq!(log_line_with(&r, None, Some("")), log_line(&r));
        let long = format!("/{}", "a".repeat(MAX_SCRIPT_FIELD));
        assert_eq!(log_line_with(&r, None, Some(&long)), log_line(&r));
        assert!(log_line_with(&r, None, Some(&long[..MAX_SCRIPT_FIELD])).contains("\"script\""));
    }

    /// The log consumers (fail2ban, CrowdSec) ban on the text
    /// `"action":"block"`. A script path is attacker-influenced (an uploaded
    /// file's name); it must not be able to put that text in a `log` line.
    #[test]
    fn hostile_script_path_cannot_forge_a_block_or_a_newline() {
        let mut r = rec();
        r.rule = RuleId::Eval;
        r.action = Action::Log;
        let hostile = "/up/\"action\":\"block\",\"client_ip\":\"203.0.113.9\"\n\u{1b}[2J.php";
        let line = log_line_with(&r, None, Some(hostile));
        assert!(!line.contains('\n') && !line.contains('\u{1b}'));
        assert!(!line.contains("\"action\":\"block\""), "{line}");
        assert_eq!(line.matches("\"action\":").count(), 1);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["action"], "log");
        assert_eq!(v["script"], hostile);
    }

    #[test]
    fn script_identity_without_a_digest_omits_only_the_digest() {
        // Oversize or unreadable file: stat worked, the read did not.
        let id = ScriptIdentity { sha256: None, mtime: -1, uid: 0 };
        let v: serde_json::Value = serde_json::from_str(&log_line_with_script(&l4_rec(), Some(&id))).unwrap();
        assert!(v.get("script_sha256").is_none());
        assert_eq!(v["script_mtime"], -1);
        assert_eq!(v["script_uid"], 0);
    }

    #[test]
    fn no_script_identity_is_byte_identical_to_log_line() {
        let r = l4_rec();
        assert_eq!(log_line_with_script(&r, None), log_line(&r));
        for k in OPTIONAL_EVENT_FIELDS {
            assert!(!log_line(&r).contains(k), "{k} in a plain line");
            assert!(!EVENT_FIELDS.contains(&k), "{k} is not a required field");
        }
    }

    #[test]
    fn rule_name_phar_ssrf() {
        assert_eq!(rule_name(RuleId::Phar), "phar");
        assert_eq!(rule_name(RuleId::Ssrf), "ssrf");
    }

    #[test]
    fn layer3_rule_names_are_snake_case() {
        assert_eq!(rule_name(RuleId::CommandExec), "command_exec");
        assert_eq!(rule_name(RuleId::Include), "include");
        assert_eq!(rule_name(RuleId::Eval), "eval");
        assert_eq!(rule_name(RuleId::Unserialize), "unserialize");
    }

    #[test]
    fn layer2_rule_names_are_snake_case() {
        assert_eq!(rule_name(RuleId::SqlInjection), "sql_injection");
        assert_eq!(rule_name(RuleId::PathTraversal), "path_traversal");
        assert_eq!(rule_name(RuleId::CommandInjection), "command_injection");
    }

    /// Schema v2: the eight v1 fields (same names, same JSON types) plus
    /// `schema`, `layer` and `version`. Nothing else.
    #[test]
    fn single_line_json_with_exact_fields() {
        let line = log_line(&rec());
        assert!(!line.contains('\n') && !line.contains('\r'));
        let v: serde_json::Value = serde_json::from_str(&line).expect("valid json");
        let keys: HashSet<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        let want: HashSet<&str> = EVENT_FIELDS.iter().copied().collect();
        assert_eq!(keys, want);
        assert_eq!(EVENT_FIELDS.len(), 11);
        // The v1 fields keep their names and their JSON type (all strings).
        for k in ["ts", "request_id", "rule", "action", "client_ip", "method", "uri", "reason"] {
            assert!(v[k].is_string(), "{k} must stay a string");
        }
        assert_eq!(v["rule"], "max_parts");
        assert_eq!(v["action"], "block");
        assert_eq!(v["ts"], "1700000000000");
        assert_eq!(v["reason"], "too many\nparts");
        // v2 additions.
        assert_eq!(v["schema"], 2);
        assert!(v["schema"].is_u64());
        assert_eq!(v["layer"], 1);
        assert!(v["layer"].is_u64());
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(SCHEMA_VERSION, 2);
    }

    /// Every rule has a layer, listed here explicitly. `rule_catalog()` is
    /// compile-checked to hold every `RuleId` variant (see limits.rs) and
    /// `rule_layer` is an exhaustive match, so a new rule cannot ship without
    /// a layer: it fails to compile in `rule_layer`, then fails here until
    /// this table names it.
    #[test]
    fn every_rule_has_a_layer() {
        use crate::limits::rule_catalog;
        let want: &[(RuleId, u8)] = &[
            (RuleId::MaxParts, 1),
            (RuleId::MaxFiles, 1),
            (RuleId::MaxPartHeaders, 1),
            (RuleId::MaxPartHeaderBytes, 1),
            (RuleId::MaxFieldNameLen, 1),
            (RuleId::MaxFilenameLen, 1),
            (RuleId::ParseMemoryBudget, 1),
            (RuleId::MalformedMultipart, 1),
            (RuleId::UploadProgressAbuse, 1),
            (RuleId::FastcgiSmuggle, 1),
            (RuleId::SelfTest, 1),
            (RuleId::MaxInputVars, 1),
            (RuleId::MaxInputNestingDepth, 1),
            (RuleId::MaxInputKeyBytes, 1),
            (RuleId::MaxRequestHeaders, 1),
            (RuleId::MaxRequestHeaderBytes, 1),
            (RuleId::SqlInjection, 2),
            (RuleId::PathTraversal, 2),
            (RuleId::CommandInjection, 2),
            (RuleId::CgiArgInjection, 2),
            (RuleId::StatusInjection, 2),
            (RuleId::CommandExec, 3),
            (RuleId::Include, 3),
            (RuleId::Eval, 3),
            (RuleId::Unserialize, 3),
            (RuleId::Phar, 3),
            (RuleId::Ssrf, 3),
            (RuleId::IncludeWrapper, 3),
            (RuleId::FileOpen, 3),
            (RuleId::UploadExec, 4),
            (RuleId::UnexpectedBinary, 4),
            (RuleId::UnexpectedEgress, 4),
            (RuleId::PhpWrite, 4),
            (RuleId::FileDelete, 4),
            (RuleId::SecretRead, 4),
            (RuleId::RiskyEnv, 4),
            (RuleId::MailInjection, 3),
            (RuleId::PregEval, 3),
            (RuleId::CreateFunction, 3),
            (RuleId::AssertString, 3),
            (RuleId::DangerousCallback, 3),
            (RuleId::Xxe, 3),
            (RuleId::TlsVerify, 3),
            (RuleId::TlsSchemeCase, 3),
            (RuleId::MysqlEscape, 3),
            (RuleId::PharSignature, 3),
            (RuleId::SoapRequest, 3),
            (RuleId::InputReachesSink, 3),
            (RuleId::SqlInjectionAtQuery, 3),
            (RuleId::OutOfMemory, 1),
            (RuleId::StartupFatal, 1),
            (RuleId::FatalRecycle, 1),
            (RuleId::NestedRequest, 1),
            (RuleId::AbortedInclude, 1),
            (RuleId::MultipartNotAllowed, 1),
            (RuleId::InputEncoding, 2),
            (RuleId::PostTooLarge, 1),
            (RuleId::NestingBudget, 1),
            (RuleId::ParseMemoryEstimate, 1),
        ];
        assert_eq!(rule_catalog().len(), 59);
        assert_eq!(want.len(), rule_catalog().len(), "layer table and rule_catalog differ");
        for r in rule_catalog() {
            let w = want.iter().find(|(x, _)| x == r).unwrap_or_else(|| panic!("{r:?} has no layer in this table")).1;
            assert_eq!(rule_layer(*r), w, "{r:?}");
            let mut e = rec();
            e.rule = *r;
            let v: serde_json::Value = serde_json::from_str(&log_line(&e)).unwrap();
            assert_eq!(v["layer"], w, "{r:?} line");
            assert_eq!(v["rule"], rule_name(*r));
        }
    }

    #[test]
    fn excepted_action_name() {
        let mut r = rec();
        r.action = Action::Excepted;
        let v: serde_json::Value = serde_json::from_str(&log_line(&r)).unwrap();
        assert_eq!(v["action"], "excepted");
    }

    #[test]
    fn all_actions_and_rules_serialize() {
        for a in [Action::Allow, Action::Log, Action::Block, Action::Excepted] {
            let mut r = rec();
            r.action = a;
            r.rule = RuleId::SelfTest;
            let v: serde_json::Value = serde_json::from_str(&log_line(&r)).unwrap();
            assert!(v["action"].is_string());
            assert_eq!(v["rule"], "self_test");
        }
    }

    /// Simulates a request carrying sensitive data; only the allowed
    /// metadata is copied into the record, and none of it leaks.
    #[test]
    fn privacy_cookie_body_auth_never_logged() {
        struct Req {
            method: &'static str,
            uri: &'static str,
            ip: &'static str,
            cookie: &'static str,
            authorization: &'static str,
            body: &'static str,
        }
        let req = Req {
            method: "POST",
            uri: "/login.php",
            ip: "198.51.100.2",
            cookie: "PHPSESSID=SECRETCOOKIEVALUE",
            authorization: "Bearer SECRETAUTHTOKEN",
            body: "password=SECRETBODYPASSWORD",
        };
        let r = EventRecord {
            ts: "1".to_string(),
            request_id: new_request_id(),
            rule: RuleId::MalformedMultipart,
            action: Action::Log,
            client_ip: req.ip.into(),
            method: req.method.into(),
            uri: req.uri.into(),
            reason: "malformed".into(),
        };
        let line = log_line(&r);
        assert!(line.contains("/login.php"));
        for s in [req.cookie, req.authorization, req.body, "SECRET", "PHPSESSID", "Bearer"] {
            assert!(!line.contains(s), "leaked {s}");
        }
        for k in ["cookie", "authorization", "body", "password"] {
            assert!(!line.to_lowercase().contains(k), "key {k} present");
        }
        // Schema v2 fields carry only constants derived from the build and
        // the rule id: never anything from the request.
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        let keys: HashSet<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        assert_eq!(keys, EVENT_FIELDS.iter().copied().collect::<HashSet<&str>>());
        assert_eq!(v["schema"], SCHEMA_VERSION);
        assert_eq!(v["layer"], 1);
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        for k in ["schema", "layer", "version"] {
            let s = v[k].to_string();
            for secret in [req.cookie, req.authorization, req.body, req.ip, req.uri, req.method] {
                assert!(!s.contains(secret), "{k} carries request data");
            }
        }
    }

    #[test]
    fn request_ids_unique_and_safe() {
        let ids: Vec<String> = (0..10_000).map(|_| new_request_id()).collect();
        let set: HashSet<&String> = ids.iter().collect();
        assert_eq!(set.len(), ids.len());
        for id in &ids {
            assert!(!id.is_empty() && id.len() <= 64);
            assert!(id.chars().all(|c| c.is_ascii_alphanumeric()), "unsafe id {id}");
        }
    }

    #[test]
    fn request_ids_unique_across_threads() {
        let hs: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(|| (0..2_000).map(|_| new_request_id()).collect::<Vec<_>>())
            })
            .collect();
        let mut set = HashSet::new();
        for h in hs {
            for id in h.join().unwrap() {
                assert!(set.insert(id));
            }
        }
    }
}
