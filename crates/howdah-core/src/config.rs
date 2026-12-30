//! Configuration loading. Never panics on bad input; `safe_defaults` is always usable.
use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::charset::Charset;
use crate::exceptions::ExceptionEntry;
use crate::inspect::{InspectClass, InspectLimits};
use crate::limits::{Limits, RuleId};
use crate::sinks::SinkId;

/// Global enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Off,
    Detect,
    Block,
}

/// What to enforce when the config file does not parse (`on_invalid_config`).
/// `Block` (the default) is the long-standing fail-toward-protection fallback.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OnInvalidConfig {
    #[default]
    Block,
    Off,
}

/// Logging settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    /// Log file path; `None` means the host default.
    pub path: Option<String>,
    /// Where event lines go. `None` = `file` (the 1.x behaviour: the
    /// `howdah.log` ini path, else `path`, else stderr).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<LogDestination>,
    /// Syslog facility for `destination = "syslog"`; `None` = `local0`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syslog_facility: Option<SyslogFacility>,
    /// Syslog identifier (tag); `None` = `howdah`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syslog_ident: Option<String>,
    /// Absolute path of a program run once per event with the JSON line on
    /// stdin. `None` (the default) = no hook.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec: Option<String>,
    /// Most hook spawns per second per PHP process; `None` = 10.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_rate_limit: Option<u32>,
}

/// `[log] destination`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogDestination {
    /// Append to a file (the `howdah.log` ini path, else `[log] path`); stderr
    /// when neither is set or the file cannot be written.
    File,
    /// Send each line to the local syslog socket (`/dev/log`).
    Syslog,
    /// Write each line to stderr, prefixed `howdah-event `.
    Stderr,
}

/// `[log] syslog_facility`. Only the facilities a userland program may use
/// (no `kern`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SyslogFacility {
    User,
    Mail,
    Daemon,
    Auth,
    Syslog,
    Lpr,
    News,
    Uucp,
    Cron,
    Authpriv,
    Ftp,
    Local0,
    Local1,
    Local2,
    Local3,
    Local4,
    Local5,
    Local6,
    Local7,
}

impl SyslogFacility {
    /// The facility number (RFC 5424 §6.2.1; glibc `LOG_*` >> 3).
    pub fn code(self) -> u8 {
        match self {
            SyslogFacility::User => 1,
            SyslogFacility::Mail => 2,
            SyslogFacility::Daemon => 3,
            SyslogFacility::Auth => 4,
            SyslogFacility::Syslog => 5,
            SyslogFacility::Lpr => 6,
            SyslogFacility::News => 7,
            SyslogFacility::Uucp => 8,
            SyslogFacility::Cron => 9,
            SyslogFacility::Authpriv => 10,
            SyslogFacility::Ftp => 11,
            SyslogFacility::Local0 => 16,
            SyslogFacility::Local1 => 17,
            SyslogFacility::Local2 => 18,
            SyslogFacility::Local3 => 19,
            SyslogFacility::Local4 => 20,
            SyslogFacility::Local5 => 21,
            SyslogFacility::Local6 => 22,
            SyslogFacility::Local7 => 23,
        }
    }

    /// The config spelling (`local0`, `daemon`, ...).
    pub fn name(self) -> &'static str {
        match self {
            SyslogFacility::User => "user",
            SyslogFacility::Mail => "mail",
            SyslogFacility::Daemon => "daemon",
            SyslogFacility::Auth => "auth",
            SyslogFacility::Syslog => "syslog",
            SyslogFacility::Lpr => "lpr",
            SyslogFacility::News => "news",
            SyslogFacility::Uucp => "uucp",
            SyslogFacility::Cron => "cron",
            SyslogFacility::Authpriv => "authpriv",
            SyslogFacility::Ftp => "ftp",
            SyslogFacility::Local0 => "local0",
            SyslogFacility::Local1 => "local1",
            SyslogFacility::Local2 => "local2",
            SyslogFacility::Local3 => "local3",
            SyslogFacility::Local4 => "local4",
            SyslogFacility::Local5 => "local5",
            SyslogFacility::Local6 => "local6",
            SyslogFacility::Local7 => "local7",
        }
    }
}

/// Default `[log] exec_rate_limit` (hook spawns per second per process).
pub const DEFAULT_EXEC_RATE_LIMIT: u32 = 10;
/// Highest accepted `[log] exec_rate_limit`.
pub const MAX_EXEC_RATE_LIMIT: u32 = 100;

impl LogConfig {
    /// Effective destination (`file` when unset).
    pub fn destination(&self) -> LogDestination {
        self.destination.unwrap_or(LogDestination::File)
    }

    /// Effective syslog facility (`local0` when unset).
    pub fn facility(&self) -> SyslogFacility {
        self.syslog_facility.unwrap_or(SyslogFacility::Local0)
    }

    /// Effective syslog identifier (`howdah` when unset).
    pub fn ident(&self) -> &str {
        self.syslog_ident.as_deref().unwrap_or("howdah")
    }

    /// Effective hook rate limit (10 per second when unset).
    pub fn exec_rate_limit(&self) -> u32 {
        self.exec_rate_limit.unwrap_or(DEFAULT_EXEC_RATE_LIMIT)
    }

    /// Reject values the log writer could not use safely. Errors name the key.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(id) = &self.syslog_ident {
            let ok = !id.is_empty()
                && id.len() <= 32
                && id.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b':' | b'[' | b']'));
            if !ok {
                return Err(format!(
                    "log.syslog_ident {id:?}: must be 1-32 printable ASCII characters with no spaces, ':', '[' or ']'"
                ));
            }
        }
        if let Some(p) = &self.exec {
            if !p.starts_with('/') || p.len() > 4096 || p.chars().any(|c| c.is_control()) {
                return Err(format!(
                    "log.exec {p:?}: must be an absolute path (starting with '/') with no control characters"
                ));
            }
        }
        if let Some(n) = self.exec_rate_limit {
            if n == 0 || n > MAX_EXEC_RATE_LIMIT {
                return Err(format!(
                    "log.exec_rate_limit {n}: must be between 1 and {MAX_EXEC_RATE_LIMIT} (spawns per second per PHP process); remove log.exec to turn the hook off"
                ));
            }
        }
        Ok(())
    }
}

const ENCODING_LOG_ONLY: &str = "input_encoding is log only in 1.10; [inspect] encoding takes \"detect\" or \"off\"";

/// `[inspect] encoding`. There is no `block`: the check has no false-positive
/// record yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", rename_all = "lowercase")]
pub enum EncodingMode {
    Detect,
    Off,
}

impl TryFrom<String> for EncodingMode {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        match s.as_str() {
            "detect" => Ok(EncodingMode::Detect),
            "off" => Ok(EncodingMode::Off),
            "block" => Err(ENCODING_LOG_ONLY.to_string()),
            _ => Err(format!("unknown encoding mode {s:?}, expected \"detect\" or \"off\"")),
        }
    }
}

/// `[inspect] charset`: what `encoding` checks values against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CharsetSetting {
    /// PHP's `default_charset`.
    Auto,
    #[serde(rename = "utf-8")]
    Utf8,
    Gb18030,
    Gbk,
    /// Only the NUL check: for a site in ISO-8859-1 or the like whose
    /// `default_charset` is still PHP's own UTF-8.
    #[serde(rename = "single-byte")]
    SingleByte,
}

impl CharsetSetting {
    /// The charset to check, given PHP's `default_charset`.
    pub fn resolve(self, default_charset: &[u8]) -> Charset {
        match self {
            CharsetSetting::Auto => Charset::from_name(default_charset),
            CharsetSetting::Utf8 => Charset::Utf8,
            CharsetSetting::Gb18030 => Charset::Gb18030,
            CharsetSetting::Gbk => Charset::Gbk,
            CharsetSetting::SingleByte => Charset::Other,
        }
    }
}

/// Layer-2 input inspection settings. Its `mode` is independent of the global
/// mode: a global `block` never arms content scanning.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct InspectConfig {
    pub enabled: bool,
    pub mode: Mode,
    pub sqli: bool,
    pub traversal: bool,
    pub cmdi: bool,
    /// Scan the string values of a JSON request body like any other value
    /// (source `json`). `false` leaves JSON bodies to the input-to-sink
    /// correlation alone and saves the scan (the larger part of what a JSON
    /// body costs).
    pub json: bool,
    /// The php-cgi argument-injection rule (CVE-2012-1823, CVE-2024-4577), which
    /// unlike the three classes above is ENFORCED by default: `block` refuses the
    /// request before the script runs, `detect` only logs it, `off` disables it.
    /// Independent of `mode` and of the global mode (a global `detect` still
    /// blocks it), like a Critical rule; a `[inspect.rule_modes] cgi_arg_injection`
    /// entry overrides it. `enabled = false` and a global `off` still silence it.
    pub cgi_arg: Mode,
    /// FPM status-page HTML injection (CVE-2026-129292). DETECT by default: php-fpm
    /// stores the scoreboard entry before any extension runs, so `block` can refuse
    /// the request but can NOT un-plant the entry. A `[inspect.rule_modes]
    /// status_injection` entry overrides it.
    pub status_injection: Mode,
    /// Report GET and POST values and the request path that are not valid text
    /// in `charset` or hold a NUL byte (`input_encoding`). Log only.
    pub encoding: EncodingMode,
    pub charset: CharsetSetting,
    pub limits: InspectLimits,
    /// Per-class mode overrides.
    pub rule_modes: BTreeMap<RuleId, Mode>,
}

impl Default for InspectConfig {
    fn default() -> Self {
        InspectConfig {
            enabled: true,
            mode: Mode::Detect,
            sqli: true,
            traversal: true,
            cmdi: true,
            json: true,
            cgi_arg: Mode::Block,
            status_injection: Mode::Detect,
            encoding: EncodingMode::Detect,
            charset: CharsetSetting::Auto,
            limits: InspectLimits::defaults(),
            rule_modes: BTreeMap::new(),
        }
    }
}

impl InspectConfig {
    /// Off if the global mode is off or inspection is disabled; otherwise the
    /// inspect section's own mode (the global `block` is deliberately ignored).
    pub fn effective_mode(&self, global: Mode) -> Mode {
        if global == Mode::Off || !self.enabled {
            Mode::Off
        } else {
            self.mode
        }
    }

    pub fn class_enabled(&self, c: InspectClass) -> bool {
        match c {
            InspectClass::SqlInjection => self.sqli,
            InspectClass::PathTraversal => self.traversal,
            InspectClass::CommandInjection => self.cmdi,
        }
    }

    /// Effective mode of the php-cgi argument-injection rule. Off if the global
    /// mode is off or Layer 2 is disabled; otherwise a `[inspect.rule_modes]
    /// cgi_arg_injection` entry, else `cgi_arg` (default `block`). The global
    /// `detect`/`block` is deliberately ignored, as for the other Layer 2 rules.
    pub fn cgi_arg_mode(&self, global: Mode) -> Mode {
        if global == Mode::Off || !self.enabled {
            Mode::Off
        } else {
            self.rule_modes.get(&RuleId::CgiArgInjection).copied().unwrap_or(self.cgi_arg)
        }
    }

    /// Effective mode of the FPM status-page injection rule (CVE-2026-129292).
    /// Off if the global mode is off or Layer 2 is disabled; otherwise a
    /// `[inspect.rule_modes] status_injection` entry, else `status_injection`
    /// (default `detect`: blocking cannot un-plant the scoreboard entry).
    pub fn status_injection_mode(&self, global: Mode) -> Mode {
        if global == Mode::Off || !self.enabled {
            Mode::Off
        } else {
            self.rule_modes.get(&RuleId::StatusInjection).copied().unwrap_or(self.status_injection)
        }
    }

    /// Whether `input_encoding` runs: `encoding` is on and Layer 2 is not off.
    pub fn encoding_on(&self, global: Mode) -> bool {
        self.encoding == EncodingMode::Detect && self.effective_mode(global) != Mode::Off
    }
}

/// Layer-3 command-execution sink settings. `mode: None` inherits `SinkConfig.mode`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct CommandExecConfig {
    pub mode: Option<Mode>,
    /// Anchored literal commands; a trailing `*` makes a prefix glob.
    pub allow: Vec<String>,
}

/// Layer-3 include/require sink settings.
///
/// `mode`/`allow_paths` are the legacy allowlist check (a `block` path outside
/// `allow_paths`; inert with no allowlist, inherits `sinks.mode`). `wrapper`
/// and `poison` are the T4 include/open firewall: each is ENFORCED by default
/// (`block`) and INDEPENDENT of `sinks.mode` and of the global mode (like the
/// `xxe`/`cgi_arg` rules), so the firewall is on out of the box. A global `off`
/// or `[sinks] enabled = false` still silences them. The same two knobs govern
/// the file-open sinks (fopen/file_get_contents/readfile), see `wrapper` below.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct IncludeConfig {
    pub mode: Option<Mode>,
    pub allow_paths: Vec<String>,
    /// Non-`file` stream-wrapper firewall (`php://filter`/`input`/*, `data:`,
    /// `expect://`, remote `http(s)`/`ftp(s)`). `block` refuses the
    /// include/open, `detect` logs, `off` disables. Default `block`.
    pub wrapper: Mode,
    /// Poisonable-local-target firewall (`/proc/self/environ` and other
    /// `/proc/*`, the runtime session dir, PHP's `error_log`). `block` refuses,
    /// `detect` logs, `off` disables. Default `block`.
    pub poison: Mode,
}

impl Default for IncludeConfig {
    fn default() -> Self {
        IncludeConfig {
            mode: None,
            allow_paths: Vec::new(),
            wrapper: Mode::Block,
            poison: Mode::Block,
        }
    }
}

/// Layer-3 eval sink settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct EvalConfig {
    pub mode: Option<Mode>,
}

/// Layer-3 unserialize sink settings. Off by default.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct UnserializeConfig {
    pub mode: Option<Mode>,
    pub allow_classes: Vec<String>,
}

impl Default for UnserializeConfig {
    fn default() -> Self {
        UnserializeConfig { mode: Some(Mode::Off), allow_classes: Vec::new() }
    }
}

/// Layer-3 phar-deserialization sink settings. Off by default.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct PharConfig {
    pub mode: Option<Mode>,
    pub allow_paths: Vec<String>,
    /// Refuse a phar whose declared signature type is a keyless digest while a
    /// sibling `<archive>.pubkey` is pinned (CVE-2026-128090). `block` (default),
    /// `detect` or `off`. Independent of `mode` (the deserialization guard) and of
    /// `sinks.mode`; a global `off` or `[sinks] enabled = false` still silences it.
    pub signature: Mode,
}

impl Default for PharConfig {
    fn default() -> Self {
        PharConfig { mode: Some(Mode::Off), allow_paths: Vec::new(), signature: Mode::Block }
    }
}

/// Layer-3 SSRF sink settings. Off by default.
///
/// `mode`/`allow_hosts` are the original check-time range guard. `rebind`,
/// `scheme` and `redirect` are the T6 hardening additions, each an independent
/// opt-in (default `off`, like the facet itself) with its own `detect`/`block`:
///
/// * `rebind`: resolve-at-connect. Make the address the connection really uses
///   match the address that was validated (pin it with `CURLOPT_RESOLVE` where
///   PHP and libcurl allow it, then verify the connected peer).
/// * `scheme`: refuse egress schemes other than `http`/`https` (curl:
///   `gopher`, `dict`, `file`, `ldap`, `tftp`, ...; the stream functions: the
///   remote wrappers such as `ftp`).
/// * `redirect`: do not follow a curl `3xx` to an internal target.
///
/// Each is silenced by a global `off` or `[sinks] enabled = false` and is
/// independent of `mode`, `sinks.mode` and the global `detect`/`block`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct SsrfConfig {
    pub mode: Option<Mode>,
    /// Exact hostnames, literal IPs, or CIDRs.
    pub allow_hosts: Vec<String>,
    /// Resolve-at-connect (anti-DNS-rebinding). Default `off`.
    pub rebind: Mode,
    /// Egress scheme denial. Default `off`.
    pub scheme: Mode,
    /// curl internal-redirect guard. Default `off`.
    pub redirect: Mode,
}

impl Default for SsrfConfig {
    fn default() -> Self {
        SsrfConfig {
            mode: Some(Mode::Off),
            allow_hosts: Vec::new(),
            rebind: Mode::Off,
            scheme: Mode::Off,
            redirect: Mode::Off,
        }
    }
}

/// `[sinks] hook`: which mechanism guards `include`/`require`/`eval` on
/// PHP 7.0+. (PHP 5.x always uses the compile pointers; it has no usable
/// opcode-operand access and no JIT.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SinkHook {
    /// The default: `compile` when only `eval` needs the hook (the compile
    /// pointers cover every eval, so the opcode handler would buy nothing and
    /// only cost the JIT), `opcode` when `include` has `allow_paths` or Layer
    /// 4 `deny_exec_dirs` is set (the cases where an include served from a
    /// warm opcache matters).
    Auto,
    /// A `ZEND_INCLUDE_OR_EVAL` user opcode handler: sees every include and
    /// eval, including files served from a warm opcache. PHP's OPcache JIT
    /// refuses to run alongside any user opcode handler, so JIT is off.
    Opcode,
    /// The `zend_compile_file` / `zend_compile_string` pointer swap: invisible
    /// to the JIT check, sees every eval, but an include served from a warm
    /// opcache is not compiled again and so is not re-inspected.
    Compile,
}

/// Why the include/eval hook plan chose its mechanism (phpinfo row).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookReason {
    /// `[sinks] hook` named the mechanism explicitly.
    Configured,
    /// `auto`: only the `eval` sink needs the hook.
    EvalOnly,
    /// `auto`: the `include` sink is on with `allow_paths`.
    IncludeAllowPaths,
    /// `auto`: Layer 4 `deny_exec_dirs` is set.
    DenyExecDirs,
    /// `auto`: the include/open wrapper-scheme firewall is on (the default).
    IncludeFirewall,
}

impl HookReason {
    /// The phpinfo wording.
    pub fn label(self) -> &'static str {
        match self {
            HookReason::Configured => "configured",
            HookReason::EvalOnly => "auto: eval only",
            HookReason::IncludeAllowPaths => "auto: include allow_paths set",
            HookReason::DenyExecDirs => "auto: deny_exec_dirs set",
            HookReason::IncludeFirewall => "auto: include firewall on",
        }
    }
}

/// Layer-3 sink hardening settings. Its `mode` is independent of the global
/// mode: a global `block` never arms a sink.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct SinkConfig {
    pub enabled: bool,
    pub mode: Mode,
    /// Observe-and-propose (default `false`). When on, the log-first sinks
    /// never block and write their findings as `proposed: ` lines naming the
    /// allowlist entry or exception that would cover the call; every Layer 3
    /// line gains the executing `script`. The guards that block by default
    /// (`xml`, `soap`, the include/open firewall, `phar.signature`,
    /// `scheme_case`) keep their own modes. See [`SinkConfig::observes`].
    pub observe: bool,
    pub command_exec: CommandExecConfig,
    pub include: IncludeConfig,
    pub eval: EvalConfig,
    pub unserialize: UnserializeConfig,
    pub phar: PharConfig,
    pub ssrf: SsrfConfig,
    /// Include/eval hook mechanism on PHP 7.0+; `None` = `auto`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook: Option<SinkHook>,
    /// Legacy-era sinks (1.5). Each `mode: None` inherits `sinks.mode`.
    pub mail: LegacySinkConfig,
    pub preg_eval: LegacySinkConfig,
    pub create_function: LegacySinkConfig,
    pub assert: LegacySinkConfig,
    pub callback: LegacySinkConfig,
    pub xml: XmlConfig,
    /// Detect-only in this release: a `block` here or inherited is logged,
    /// not enforced.
    pub tls: LegacySinkConfig,
    /// Mixed-case TLS URL scheme normalization (default `fix`).
    pub scheme_case: SchemeCaseConfig,
    /// gb18030 escaping correction for mysqlnd (default `fix`).
    pub mysql_escape: MysqlEscapeConfig,
    /// SOAP request guard (default `block`): refuse a prolog DTD/DOCTYPE or a
    /// malformed SOAP-ENC `arraySize` before `ext/soap` parses it.
    pub soap: SoapConfig,
    /// Input-to-sink correlation (`input_reaches_sink`, default `detect`).
    pub input_correlation: CorrelationConfig,
    /// SQL injection judged at the final query (`sql_injection_at_query`,
    /// default `detect`).
    pub sql_query: SqlQueryConfig,
}

/// `[sinks.sql_query]`: the `sql_injection_at_query` rule. A remembered
/// request value that is in the text of a database query verbatim and changes
/// the query's structure is logged (`detect`, the default) or the query call
/// is refused before it reaches the database (`block`). Like
/// `[sinks.input_correlation]`, its `mode` is its own: it does not inherit
/// `sinks.mode` or the global `detect`/`block`. A global `off` or `[sinks]
/// enabled = false` still silences it. Which request values are remembered
/// (`min_value_bytes`, `headers`, `body`) is configured under
/// `[sinks.input_correlation]`: the two rules share one table. See
/// `crate::sqllex`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct SqlQueryConfig {
    pub mode: Mode,
}

impl Default for SqlQueryConfig {
    fn default() -> Self {
        SqlQueryConfig { mode: Mode::Detect }
    }
}

/// `[sinks.input_correlation]`: the `input_reaches_sink` rule. A request
/// value of at least `min_value_bytes` bytes that reaches a command, code or
/// include sink verbatim is logged (`detect`, the default) or the call is
/// refused (`block`). Its `mode` is its own: it does not inherit
/// `sinks.mode` (so `[sinks] mode = "block"` does not arm blocking here) and
/// is independent of each sink's own mode. A global `off` or `[sinks] enabled
/// = false` still silences it. The four switches turn single sources and
/// targets off without touching the rest. See `crate::correlate`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct CorrelationConfig {
    pub mode: Mode,
    /// Request values shorter than this are not remembered
    /// (`CORR_MIN_VALUE_BYTES_FLOOR`..=`CORR_MAX_VALUE_BYTES`, default 8).
    pub min_value_bytes: usize,
    /// Remember request header values (default on).
    pub headers: bool,
    /// Remember the request body: JSON string values, and the raw body of a
    /// request that is not multipart as one value (default on).
    pub body: bool,
    /// Correlate at `unserialize`: a value that is the whole argument and
    /// holds serialized object tokens (default on).
    pub unserialize: bool,
    /// Correlate at outbound calls: a value that is the whole URL or its
    /// host. Only ever logs, whatever `mode` says. Default OFF: an
    /// application that fetches URLs it is given does this on every use.
    pub outbound_url: bool,
}

impl Default for CorrelationConfig {
    fn default() -> Self {
        CorrelationConfig {
            mode: Mode::Detect,
            min_value_bytes: crate::correlate::CORR_DEFAULT_MIN_VALUE_BYTES,
            headers: true,
            body: true,
            unserialize: true,
            outbound_url: false,
        }
    }
}

/// Settings of one legacy-era sink: a mode that inherits `sinks.mode`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct LegacySinkConfig {
    pub mode: Option<Mode>,
}

/// `[sinks.xml] external_entities`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum XmlExternalEntities {
    /// Leave libxml's behaviour alone (the default).
    Allow,
    /// Turn libxml's external entity loader off for every request
    /// (`libxml_disable_entity_loader(true)`); see docs/config.md for the
    /// side effect on loading documents by path.
    Deny,
}

/// Layer-3 XML sink settings: the `xxe` rule's mode plus the libxml-level
/// toggle.
///
/// Unlike the other legacy sinks the `xxe` rule is ENFORCED by default: `mode`
/// defaults to `block` and does not inherit `sinks.mode` (like `[inspect]
/// cgi_arg`). It only ever fires when a dangerous libxml parse flag
/// (`LIBXML_NOENT`, `DTDLOAD`, `DTDATTR`, `DTDVALID`) coincides with an
/// external entity or an entity bomb in the XML string being parsed, so a
/// bare DOCTYPE (SAML, SVG, Office XML) never triggers it. `block` removes the
/// dangerous flags and lets the parse continue where the engine honours that
/// (otherwise it refuses the call), `detect` only logs, `off` disables it. A
/// global `off` and `[sinks] enabled = false` still silence it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct XmlConfig {
    pub mode: Mode,
    /// `None` = `allow`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_entities: Option<XmlExternalEntities>,
}

impl Default for XmlConfig {
    fn default() -> Self {
        XmlConfig { mode: Mode::Block, external_entities: None }
    }
}

impl XmlConfig {
    /// True iff `external_entities = "deny"` is set.
    pub fn deny_external_entities(&self) -> bool {
        self.external_entities == Some(XmlExternalEntities::Deny)
    }
}

/// What to do with a mixed-case `HTTPS://` / `FTPS://` URL (CVE-2026-128064).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SchemeCaseMode {
    /// Lowercase the scheme before PHP opens the URL so TLS is used, and log.
    Fix,
    /// Log only. PHP still sends the request in plaintext: detect does NOT protect.
    Detect,
    Off,
}

/// `[sinks.scheme_case]`. Independent of `sinks.mode` (default `fix`); a global
/// `off` or `[sinks] enabled = false` still silences it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct SchemeCaseConfig {
    pub mode: SchemeCaseMode,
}

impl Default for SchemeCaseConfig {
    fn default() -> Self {
        SchemeCaseConfig { mode: SchemeCaseMode::Fix }
    }
}

/// `[sinks.mysql_escape]` (CVE-2026-151070): what to do when mysqlnd would leave
/// a broken `gb18030` lead byte unescaped. Own mode, independent of
/// `sinks.mode`; a global `off` or `[sinks] enabled = false` still silences it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MysqlEscapeMode {
    /// Escape the byte the way patched PHP does, and log.
    Fix,
    /// Log only. PHP's own output is used: detect does NOT protect.
    Detect,
    Off,
}

/// See [`MysqlEscapeMode`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct MysqlEscapeConfig {
    pub mode: MysqlEscapeMode,
}

impl Default for MysqlEscapeConfig {
    fn default() -> Self {
        MysqlEscapeConfig { mode: MysqlEscapeMode::Fix }
    }
}

/// `[sinks.soap]`: the SOAP request guard (CVE-2026-129506 DTD use-after-free,
/// CVE-2026-15353 malformed `arraySize` heap over-read). Enforced by default
/// (`mode` defaults to `block`) and independent of `sinks.mode` (like
/// `[sinks.xml]`): a request whose body opens with a prolog DTD/DOCTYPE or
/// carries a malformed SOAP-ENC `arraySize` is refused before `ext/soap`
/// parses it. A global `off` or `[sinks] enabled = false` still silences it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct SoapConfig {
    pub mode: Mode,
}

impl Default for SoapConfig {
    fn default() -> Self {
        SoapConfig { mode: Mode::Block }
    }
}

impl Default for SinkConfig {
    fn default() -> Self {
        SinkConfig {
            enabled: true,
            mode: Mode::Detect,
            observe: false,
            command_exec: CommandExecConfig::default(),
            include: IncludeConfig::default(),
            eval: EvalConfig::default(),
            unserialize: UnserializeConfig::default(),
            phar: PharConfig::default(),
            ssrf: SsrfConfig::default(),
            hook: None,
            mail: LegacySinkConfig::default(),
            preg_eval: LegacySinkConfig::default(),
            create_function: LegacySinkConfig::default(),
            assert: LegacySinkConfig::default(),
            callback: LegacySinkConfig::default(),
            xml: XmlConfig::default(),
            tls: LegacySinkConfig::default(),
            scheme_case: SchemeCaseConfig::default(),
            mysql_escape: MysqlEscapeConfig::default(),
            soap: SoapConfig::default(),
            input_correlation: CorrelationConfig::default(),
            sql_query: SqlQueryConfig::default(),
        }
    }
}

impl SinkConfig {
    /// Configured include/eval hook setting (`auto` when unset).
    pub fn hook(&self) -> SinkHook {
        self.hook.unwrap_or(SinkHook::Auto)
    }

    /// Effective mode of the include/open wrapper-scheme firewall. Off if the
    /// global mode is off or sinks are disabled; otherwise `[sinks.include]
    /// wrapper` (default `block`). Independent of `sinks.mode` and the global
    /// `detect`/`block`, like the `xxe`/`cgi_arg` rules.
    pub fn include_wrapper_mode(&self, global: Mode) -> Mode {
        if global == Mode::Off || !self.enabled {
            Mode::Off
        } else {
            self.include.wrapper
        }
    }

    /// Effective mode of the poisonable-local-target firewall. Same gating as
    /// [`SinkConfig::include_wrapper_mode`]; `[sinks.include] poison` (default
    /// `block`).
    pub fn include_poison_mode(&self, global: Mode) -> Mode {
        if global == Mode::Off || !self.enabled {
            Mode::Off
        } else {
            self.include.poison
        }
    }

    /// Effective mode of an SSRF hardening knob (`rebind`/`scheme`/`redirect`):
    /// Off if the global mode is off or sinks are disabled, else the knob's own
    /// mode. Independent of `[sinks.ssrf] mode`, `sinks.mode` and the global
    /// `detect`/`block`.
    fn ssrf_knob_mode(&self, own: Mode, global: Mode) -> Mode {
        if global == Mode::Off || !self.enabled {
            Mode::Off
        } else {
            own
        }
    }

    /// Effective mode of the SSRF resolve-at-connect (anti-rebinding) guard.
    pub fn ssrf_rebind_mode(&self, global: Mode) -> Mode {
        self.ssrf_knob_mode(self.ssrf.rebind, global)
    }

    /// Effective mode of the SSRF egress-scheme denial.
    pub fn ssrf_scheme_mode(&self, global: Mode) -> Mode {
        self.ssrf_knob_mode(self.ssrf.scheme, global)
    }

    /// Effective mode of the SSRF curl internal-redirect guard.
    pub fn ssrf_redirect_mode(&self, global: Mode) -> Mode {
        self.ssrf_knob_mode(self.ssrf.redirect, global)
    }

    /// True iff the include firewall (wrapper or poison) is armed. On by
    /// default; the compile-swap covers it (warm-opcache caveat documented), so
    /// it does NOT by itself force the opcode mechanism (unlike `allow_paths`).
    fn include_firewall_armed(&self, global: Mode) -> bool {
        self.include_wrapper_mode(global) != Mode::Off || self.include_poison_mode(global) != Mode::Off
    }

    /// True iff the `include` allowlist check is armed: the sink is on AND has
    /// an allowlist (with an empty `allow_paths` it never produces an event)
    /// or `observe` is on (an empty list is then what proposals are built
    /// from, and they must be built under the hook that arming will use).
    /// This is the case where a warm-opcache include matters, so `auto` picks
    /// the opcode mechanism for it.
    fn include_allowlist_armed(&self, global: Mode) -> bool {
        self.effective_mode(SinkId::Include, global) != Mode::Off
            && (!self.include.allow_paths.is_empty() || self.observe)
    }

    /// True iff `[sinks] observe` is in force: set, and Layer 3 not switched
    /// off (a global `off` or `enabled = false` silences observe like every
    /// sink).
    pub fn observes(&self, global: Mode) -> bool {
        self.observe && self.enabled && global != Mode::Off
    }

    /// True iff the include/eval hook has to be installed at all for the
    /// Layer-3 sinks: `eval` is on, the `include` allowlist is armed, or the
    /// include firewall (wrapper/poison, on by default) is armed. Layer 4's
    /// `deny_exec_dirs` is the other consumer; the FFI combines both.
    pub fn include_eval_hook_needed(&self, global: Mode) -> bool {
        self.effective_mode(SinkId::Eval, global) != Mode::Off
            || self.include_allowlist_armed(global)
            || self.include_firewall_armed(global)
    }

    /// The startup plan for the include/eval hook: `None` when nothing needs
    /// it (install nothing; JIT stays on), else the mechanism to install
    /// (`Opcode` or `Compile`, never `Auto`) and why. `deny_exec_dirs_armed`
    /// is Layer 4's verdict (its `require`d-file check runs in this hook).
    /// `auto` resolves to `compile` when only `eval` needs the hook and to
    /// `opcode` when `include` has `allow_paths` or `deny_exec_dirs` is set.
    pub fn include_eval_hook_plan(
        &self,
        global: Mode,
        deny_exec_dirs_armed: bool,
    ) -> Option<(SinkHook, HookReason)> {
        let allowlist = self.include_allowlist_armed(global);
        let firewall = self.include_firewall_armed(global);
        let eval = self.effective_mode(SinkId::Eval, global) != Mode::Off;
        if !allowlist && !firewall && !eval && !deny_exec_dirs_armed {
            return None;
        }
        Some(match self.hook() {
            SinkHook::Opcode => (SinkHook::Opcode, HookReason::Configured),
            SinkHook::Compile => (SinkHook::Compile, HookReason::Configured),
            // Opcode (JIT off) only where a warm-opcache include matters: the
            // include allowlist, or Layer 4's deny_exec_dirs.
            SinkHook::Auto if deny_exec_dirs_armed => (SinkHook::Opcode, HookReason::DenyExecDirs),
            SinkHook::Auto if allowlist => (SinkHook::Opcode, HookReason::IncludeAllowPaths),
            // The wrapper/poison firewall and eval are both fully covered by the
            // compile swap (attack includes are dynamic cache-misses; eval is
            // never cached), so auto keeps the JIT on with compile.
            SinkHook::Auto if firewall => (SinkHook::Compile, HookReason::IncludeFirewall),
            SinkHook::Auto => (SinkHook::Compile, HookReason::EvalOnly),
        })
    }

    /// Off if the global mode is off or sinks are disabled; otherwise the
    /// per-sink mode if set, else the section mode (global `block` is ignored).
    pub fn effective_mode(&self, sink: SinkId, global: Mode) -> Mode {
        if global == Mode::Off || !self.enabled {
            return Mode::Off;
        }
        let sub = match sink {
            SinkId::CommandExec => self.command_exec.mode,
            SinkId::Include => self.include.mode,
            SinkId::Eval => self.eval.mode,
            SinkId::Unserialize => self.unserialize.mode,
            SinkId::Phar => self.phar.mode,
            // Own key, independent of `phar.mode` and `sinks.mode`.
            SinkId::PharSig => Some(self.phar.signature),
            SinkId::Ssrf => self.ssrf.mode,
            SinkId::Mail => self.mail.mode,
            SinkId::PregEval => self.preg_eval.mode,
            SinkId::CreateFunction => self.create_function.mode,
            SinkId::Assert => self.assert.mode,
            SinkId::Callback => self.callback.mode,
            // Enforced by default and independent of `sinks.mode` (see `XmlConfig`).
            SinkId::Xml => Some(self.xml.mode),
            SinkId::Tls => self.tls.mode,
            // Own mode enum, independent of sinks.mode: any non-off value is
            // "armed" (reported as Detect; the fix/detect split is `scheme_case_mode`).
            SinkId::SchemeCase => Some(match self.scheme_case.mode {
                SchemeCaseMode::Off => Mode::Off,
                _ => Mode::Detect,
            }),
            SinkId::MysqlEscape => Some(match self.mysql_escape.mode {
                MysqlEscapeMode::Off => Mode::Off,
                _ => Mode::Detect,
            }),
        };
        sub.unwrap_or(self.mode)
    }

    /// Resolved `[sinks.scheme_case]` mode: off if the global mode is off or
    /// sinks are disabled.
    pub fn scheme_case_mode(&self, global: Mode) -> SchemeCaseMode {
        if global == Mode::Off || !self.enabled {
            SchemeCaseMode::Off
        } else {
            self.scheme_case.mode
        }
    }

    /// Resolved `[sinks.mysql_escape]` mode: off if the global mode is off or
    /// sinks are disabled.
    pub fn mysql_escape_mode(&self, global: Mode) -> MysqlEscapeMode {
        if global == Mode::Off || !self.enabled {
            MysqlEscapeMode::Off
        } else {
            self.mysql_escape.mode
        }
    }

    /// Effective `[sinks.soap]` mode: off if the global mode is off or sinks are
    /// disabled, else the SOAP guard's own mode (default `block`). Independent
    /// of `sinks.mode` and the global `detect`/`block`, like the `xxe` rule.
    pub fn soap_mode(&self, global: Mode) -> Mode {
        if global == Mode::Off || !self.enabled {
            Mode::Off
        } else {
            self.soap.mode
        }
    }

    /// Effective `[sinks.input_correlation]` mode: off if the global mode is off
    /// or sinks are disabled, else its own mode (default `detect`). Independent
    /// of `sinks.mode` and the global `detect`/`block`.
    pub fn input_correlation_mode(&self, global: Mode) -> Mode {
        if global == Mode::Off || !self.enabled {
            Mode::Off
        } else {
            self.input_correlation.mode
        }
    }

    /// Effective `[sinks.sql_query]` mode: off if the global mode is off or
    /// sinks are disabled, else its own mode (default `detect`). Independent
    /// of `sinks.mode` and the global `detect`/`block`.
    pub fn sql_query_mode(&self, global: Mode) -> Mode {
        if global == Mode::Off || !self.enabled {
            Mode::Off
        } else {
            self.sql_query.mode
        }
    }

    /// True iff the `[sinks.xml] external_entities = "deny"` toggle is in
    /// force: set, and Layer 3 not switched off (global off or `enabled =
    /// false` disarm it like every other sink; `sinks.mode` does not matter,
    /// the toggle is an explicit opt-in deny).
    pub fn xml_deny_external_entities(&self, global: Mode) -> bool {
        global != Mode::Off && self.enabled && self.xml.deny_external_entities()
    }
}

/// Layer-4 post-breach behavior settings. Its `mode` is independent of the
/// global mode: a global `block` never arms behavior enforcement.
///
/// Three file guards sit beside the scoped facets and carry their own mode, so
/// they do NOT inherit the (log-only by default) section `mode`:
///
/// * `delete_guard` (default `block`): `unlink`/`rmdir`/`rename`-away of
///   `wp-config.php`, `.env`, private keys, or a `..` traversal into a system
///   directory. Delete-to-takeover.
/// * `upload_write` (default `block`): `move_uploaded_file` into an executable
///   (`.php`, `.phtml`, `.phar`, ...) or handler-config (`.htaccess`,
///   `.user.ini`, `web.config`) file name. The durable upload bypass.
/// * `secret_read` (default `off`, opt-in): a read of `.env`, `wp-config.php`,
///   private keys or system account files. Higher false-positive rate (apps read
///   their own config), so it ships off; `detect` observes, `block` refuses.
///
/// A fourth guard, `risky_env` (default `detect`), has its own mode in the same
/// way: a PHP call that sets `LD_PRELOAD`, `GCONV_PATH` and the like (see
/// `crate::behavior::env::RISKY_ENV`).
///
/// Each is silenced by a global `off`, `enabled = false` or the section
/// `mode = "off"` (see [`BehaviorConfig::delete_guard_mode`]), and the
/// `observe` flag downgrades a guard `block` to a proposal like every Layer-4 facet.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct BehaviorConfig {
    pub enabled: bool,
    pub mode: Mode,
    pub observe: bool,
    /// Absolute directories in which executing files is denied.
    pub deny_exec_dirs: Vec<String>,
    pub allow_exec_binaries: Vec<String>,
    /// Exact hostnames, literal IPs, or CIDRs.
    pub allow_egress_hosts: Vec<String>,
    pub deny_php_writes: bool,
    /// `delete_guard`: `block` (default) | `detect` | `off`.
    pub delete_guard: Mode,
    /// `upload_write`: `block` (default) | `detect` | `off`.
    pub upload_write: Mode,
    /// `secret_read`: `off` (default) | `detect` | `block`.
    pub secret_read: Mode,
    /// `risky_env`: `detect` (default) | `block` | `off`.
    pub risky_env: Mode,
    /// `script_identity` (default `true`): add the acting script file's
    /// SHA-256, mtime and owner uid to each Layer 4 event line. Only ever
    /// computed when a line is being written; `false` writes the lines as
    /// before, with no extra `stat` or read.
    pub script_identity: bool,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        BehaviorConfig {
            enabled: true,
            mode: Mode::Detect,
            observe: false,
            deny_exec_dirs: Vec::new(),
            allow_exec_binaries: Vec::new(),
            allow_egress_hosts: Vec::new(),
            deny_php_writes: false,
            delete_guard: Mode::Block,
            upload_write: Mode::Block,
            secret_read: Mode::Off,
            risky_env: Mode::Detect,
            script_identity: true,
        }
    }
}

impl BehaviorConfig {
    /// A guard's effective mode: Off whenever Layer 4 as a whole is off (global
    /// `off`, `enabled = false` or the section `mode = "off"`), else the guard's
    /// own mode. Independent of the global `detect`/`block` and of the section's
    /// `detect`/`block` (the guards are enforced by default, like `xxe`).
    fn guard_mode(&self, own: Mode, global: Mode) -> Mode {
        if self.effective_mode(global) == Mode::Off {
            Mode::Off
        } else {
            own
        }
    }

    /// Effective mode of the delete guard (`file_delete`).
    pub fn delete_guard_mode(&self, global: Mode) -> Mode {
        self.guard_mode(self.delete_guard, global)
    }

    /// Effective mode of the upload-write guard (`php_write`, upload tier).
    pub fn upload_write_mode(&self, global: Mode) -> Mode {
        self.guard_mode(self.upload_write, global)
    }

    /// Effective mode of the secret-read guard (`secret_read`).
    pub fn secret_read_mode(&self, global: Mode) -> Mode {
        self.guard_mode(self.secret_read, global)
    }

    /// Effective mode of the risky-environment guard (`risky_env`).
    pub fn risky_env_mode(&self, global: Mode) -> Mode {
        self.guard_mode(self.risky_env, global)
    }

    /// Off if the global mode is off or behavior is disabled; otherwise the
    /// section's own mode (the global `block` is deliberately ignored).
    pub fn effective_mode(&self, global: Mode) -> Mode {
        if global == Mode::Off || !self.enabled {
            Mode::Off
        } else {
            self.mode
        }
    }
}

/// `[body_gate] mode`: what happens to a multipart body sent to a path that is
/// not listed. `off` parses it as usual, `observe` also proposes the path for
/// the list, `block` refuses it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GateMode {
    #[default]
    Off,
    Observe,
    Block,
}

/// `[body_gate]`: which request paths may send a multipart body. Its `mode` is
/// independent of the global mode, except that a global `off` disables it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct BodyGateConfig {
    pub mode: GateMode,
    /// Absolute path globs (`exceptions::glob`). Empty under `block` refuses
    /// every multipart body.
    pub multipart_paths: Vec<String>,
}

/// Parsed Howdah configuration.
///
/// Serializes to the same shape as the TOML file (`rule_modes` as `rules`),
/// which is what the wasm validator hands the config editor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Config {
    pub mode: Mode,
    pub limits: Limits,
    pub log: LogConfig,
    /// Per-rule mode overrides.
    #[serde(rename = "rules")]
    pub rule_modes: BTreeMap<RuleId, Mode>,
    pub inspect: InspectConfig,
    pub sinks: SinkConfig,
    pub behavior: BehaviorConfig,
    /// Fallback when this file does not parse; see [`Config::load`].
    pub on_invalid_config: OnInvalidConfig,
    /// Scoped `[[exceptions]]`, validated (see `exceptions::Exceptions`).
    pub exceptions: Vec<ExceptionEntry>,
    /// Log matched exceptions as `action: "excepted"` events.
    pub exceptions_log: bool,
    /// End the PHP worker on an out-of-memory (or a fatal during request
    /// startup) before any code runs on the half-built request state — the
    /// PHP2Shell backstop (§4.6). On by default; web SAPIs only, and off on
    /// engines that carry upstream's fix (decided by the glue at startup).
    pub oom_exit: bool,
    /// Recycle the PHP worker AFTER a poisoning-class bailout fatal during the
    /// script — an uncaught `Error`, a parse/compile error, a failed `require`,
    /// `max_execution_time` — so the worker never serves a second request on the
    /// state CVE-2026-109619 leaves behind (§4.7). The producing request still
    /// delivers its own 500. **Off by default** (an operator opt-in for
    /// unpatched, long-lived-worker deployments). Web SAPIs only (decided by the
    /// glue at startup). Unlike `oom_exit` it is NOT disabled on patched engines:
    /// 8.3.36 / 8.4.27 / 8.5.12 still have the session-shutdown UAF CVE-2026-129481.
    pub recycle_on_fatal: bool,
    /// When `recycle_on_fatal` is on, only LOG a "would-recycle" event instead
    /// of recycling, so an operator can size their uncaught-fatal rate before
    /// enforcing. Off by default (enforce). No effect unless the facet is armed.
    pub recycle_observe: bool,
    /// Drain the request body PHP leaves unread (CVE-2026-129289) before the next
    /// request on a FastCGI connection can parse it. On by default; a global
    /// `mode = "off"` also disables it. Not a rule: it completes what PHP should
    /// have done, so it has no `[rules]` entry and adds nothing to the catalog.
    pub drain_unread_body: bool,
    /// End the mod_php worker when a PHP request starts inside another one
    /// (CVE-2026-151113). On by default; a global `mode = "off"` disables it,
    /// `detect` does not. The glue applies the SAPI gate.
    pub nested_request: bool,
    /// End the mod_php worker when a script included with `virtual()` was
    /// aborted (CVE-2026-150630, PHP 8.0+). On by default, with the same gates.
    pub aborted_include: bool,
    /// Set the kernel's no_new_privs flag, so that no program PHP starts can gain
    /// rights from a setuid or setgid bit or a file capability. Off by default; a
    /// global `mode = "off"` disables it, `detect` does not. The glue applies the
    /// SAPI gate. It cannot be undone in a running process.
    pub no_new_privs: bool,
    /// Refuse multipart bodies on paths the operator did not list.
    pub body_gate: BodyGateConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawConfig {
    mode: Mode,
    limits: Limits,
    log: LogConfig,
    rules: BTreeMap<RuleId, Mode>,
    inspect: InspectConfig,
    sinks: SinkConfig,
    behavior: BehaviorConfig,
    on_invalid_config: OnInvalidConfig,
    exceptions: Vec<ExceptionEntry>,
    exceptions_log: bool,
    oom_exit: bool,
    recycle_on_fatal: bool,
    recycle_observe: bool,
    drain_unread_body: bool,
    nested_request: bool,
    aborted_include: bool,
    no_new_privs: bool,
    body_gate: BodyGateConfig,
}

impl Default for RawConfig {
    fn default() -> Self {
        let c = Config::safe_defaults();
        RawConfig {
            mode: c.mode,
            limits: c.limits,
            log: c.log,
            rules: BTreeMap::new(),
            inspect: c.inspect,
            sinks: c.sinks,
            behavior: c.behavior,
            on_invalid_config: c.on_invalid_config,
            exceptions: c.exceptions,
            exceptions_log: c.exceptions_log,
            oom_exit: c.oom_exit,
            recycle_on_fatal: c.recycle_on_fatal,
            recycle_observe: c.recycle_observe,
            drain_unread_body: c.drain_unread_body,
            nested_request: c.nested_request,
            aborted_include: c.aborted_include,
            no_new_privs: c.no_new_privs,
            body_gate: c.body_gate,
        }
    }
}

/// Error from loading configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid howdah config: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Parse a TOML document. Unknown keys are rejected; absent keys take safe defaults.
    pub fn from_toml(s: &str) -> Result<Config, ConfigError> {
        let raw: RawConfig = toml::from_str(s).map_err(|e| ConfigError(e.to_string()))?;
        raw.limits.validate().map_err(ConfigError)?;
        raw.inspect.limits.validate().map_err(ConfigError)?;
        if raw.inspect.rule_modes.contains_key(&RuleId::InputEncoding) {
            return Err(ConfigError(format!("inspect.rule_modes.input_encoding: {ENCODING_LOG_ONLY}")));
        }
        raw.log.validate().map_err(ConfigError)?;
        for p in &raw.sinks.command_exec.allow {
            if let Some(i) = p.find('*') {
                if i != p.len() - 1 {
                    return Err(ConfigError(format!(
                        "sinks.command_exec.allow pattern {p:?}: '*' is only allowed as the final character"
                    )));
                }
            }
        }
        {
            use crate::correlate::{CORR_MAX_VALUE_BYTES, CORR_MIN_VALUE_BYTES_FLOOR};
            let n = raw.sinks.input_correlation.min_value_bytes;
            if !(CORR_MIN_VALUE_BYTES_FLOOR..=CORR_MAX_VALUE_BYTES).contains(&n) {
                return Err(ConfigError(format!(
                    "sinks.input_correlation.min_value_bytes {n}: must be between {CORR_MIN_VALUE_BYTES_FLOOR} and {CORR_MAX_VALUE_BYTES}"
                )));
            }
        }
        for h in &raw.sinks.ssrf.allow_hosts {
            if !crate::sinks::ssrf::valid_allow_entry(h) {
                return Err(ConfigError(format!(
                    "sinks.ssrf.allow_hosts entry {h:?}: must be an exact hostname, an IP address, or a CIDR with an in-range prefix length (no wildcards or whitespace)"
                )));
            }
        }
        for d in &raw.behavior.deny_exec_dirs {
            if d.trim().is_empty() || !d.starts_with('/') {
                return Err(ConfigError(format!(
                    "behavior.deny_exec_dirs entry {d:?}: must be a non-blank absolute path"
                )));
            }
        }
        for b in &raw.behavior.allow_exec_binaries {
            if b.trim().is_empty() || b.chars().any(char::is_whitespace) {
                return Err(ConfigError(format!(
                    "behavior.allow_exec_binaries entry {b:?}: must be non-blank with no whitespace"
                )));
            }
        }
        for h in &raw.behavior.allow_egress_hosts {
            if !crate::sinks::ssrf::valid_allow_entry(h) {
                return Err(ConfigError(format!(
                    "behavior.allow_egress_hosts entry {h:?}: must be an exact hostname, an IP address, or a CIDR with an in-range prefix length (no wildcards or whitespace)"
                )));
            }
        }
        for p in &raw.body_gate.multipart_paths {
            crate::exceptions::glob::Glob::parse(p)
                .map_err(|e| ConfigError(format!("body_gate.multipart_paths entry: {e}")))?;
            if !crate::body_gate::is_plain(p) {
                return Err(ConfigError(format!(
                    "body_gate.multipart_paths entry {p:?}: no request can match it (no '%', backslash, '#', '//', control characters, or '.' and '..' segments)"
                )));
            }
        }
        if raw.rules.contains_key(&RuleId::MultipartNotAllowed) {
            return Err(ConfigError(
                "rules.multipart_not_allowed: the body gate is set with [body_gate] mode, not under [rules]".to_string(),
            ));
        }
        crate::exceptions::Exceptions::validate(&raw.exceptions).map_err(ConfigError)?;
        // `fastcgi_smuggle` defaults to detect (log only): the always-on body drain
        // is the enforcement; a false block of an upload is the costlier error.
        // `[rules] fastcgi_smuggle = "block"` opts in. Global `off` stays absolute.
        let mut rule_modes = raw.rules;
        if raw.mode != Mode::Off {
            rule_modes.entry(RuleId::FastcgiSmuggle).or_insert(Mode::Detect);
        }
        Ok(Config {
            mode: raw.mode,
            limits: raw.limits,
            log: raw.log,
            rule_modes,
            inspect: raw.inspect,
            sinks: raw.sinks,
            behavior: raw.behavior,
            on_invalid_config: raw.on_invalid_config,
            exceptions: raw.exceptions,
            exceptions_log: raw.exceptions_log,
            oom_exit: raw.oom_exit,
            recycle_on_fatal: raw.recycle_on_fatal,
            recycle_observe: raw.recycle_observe,
            drain_unread_body: raw.drain_unread_body,
            nested_request: raw.nested_request,
            aborted_include: raw.aborted_include,
            no_new_privs: raw.no_new_privs,
            body_gate: raw.body_gate,
        })
    }

    /// Counts of `[[exceptions]]` entries that compile and that are rejected,
    /// from the raw file text (for `php --ri howdah`). `None` when the text is
    /// not TOML. See `exceptions::report`.
    pub fn exceptions_report(s: &str) -> Option<(usize, usize)> {
        crate::exceptions::report(s)
    }

    /// Read `on_invalid_config` from the raw text of a file that failed to
    /// parse. The parser is all-or-nothing, so this is a tiny line scan: only
    /// top-level lines (before the first `[table]` header) are looked at, the
    /// value must be a quoted `"off"`, and anything else (no such line,
    /// another value, a bare word) yields the default, `Block`.
    pub fn scan_on_invalid_config(s: &str) -> OnInvalidConfig {
        for line in s.lines() {
            let l = line.trim();
            if l.starts_with('[') {
                break;
            }
            let Some(rest) = l.strip_prefix("on_invalid_config") else { continue };
            let Some(v) = rest.trim_start().strip_prefix('=') else { continue };
            let v = v.trim();
            for q in ["\"off\"", "'off'"] {
                if let Some(tail) = v.strip_prefix(q) {
                    let t = tail.trim();
                    if t.is_empty() || t.starts_with('#') {
                        return OnInvalidConfig::Off;
                    }
                }
            }
            return OnInvalidConfig::Block;
        }
        OnInvalidConfig::Block
    }

    /// Load a config file's bytes. On success `error` is `None`. On any parse
    /// or validation failure (including non-UTF-8) `config` is the fallback
    /// (`safe_defaults()` with the mode taken from the pre-parse of
    /// `on_invalid_config`) and `error` carries the message so the caller can
    /// report it loudly.
    pub fn load(bytes: &[u8]) -> LoadOutcome {
        let text = match std::str::from_utf8(bytes) {
            Ok(t) => t,
            Err(e) => {
                return LoadOutcome::fallback(OnInvalidConfig::Block, ConfigError(format!("not valid UTF-8: {e}")))
            }
        };
        match Config::from_toml(text) {
            Ok(config) => LoadOutcome { config, error: None },
            Err(e) => LoadOutcome::fallback(Config::scan_on_invalid_config(text), e),
        }
    }

    /// A usable config: blocking, with critical limits active.
    pub fn safe_defaults() -> Config {
        Config {
            mode: Mode::Block,
            limits: Limits::default(),
            log: LogConfig::default(),
            rule_modes: BTreeMap::from([(RuleId::FastcgiSmuggle, Mode::Detect)]),
            inspect: InspectConfig::default(),
            sinks: SinkConfig::default(),
            behavior: BehaviorConfig::default(),
            on_invalid_config: OnInvalidConfig::Block,
            exceptions: Vec::new(),
            exceptions_log: false,
            oom_exit: true,
            recycle_on_fatal: false,
            recycle_observe: false,
            drain_unread_body: true,
            nested_request: true,
            aborted_include: true,
            no_new_privs: false,
            body_gate: BodyGateConfig::default(),
        }
    }
}

/// Result of [`Config::load`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadOutcome {
    pub config: Config,
    pub error: Option<ConfigError>,
}

impl LoadOutcome {
    fn fallback(on_invalid: OnInvalidConfig, error: ConfigError) -> LoadOutcome {
        let mut config = Config::safe_defaults();
        config.mode = match on_invalid {
            OnInvalidConfig::Block => Mode::Block,
            OnInvalidConfig::Off => Mode::Off,
        };
        config.on_invalid_config = on_invalid;
        LoadOutcome { config, error: Some(error) }
    }
}

impl ConfigError {
    /// The bare parser message, without the "invalid howdah config:" prefix.
    pub fn message(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::RuleId;

    const SAMPLE: &str = r#"
mode = "detect"

[limits]
max_parts = 50
max_part_header_bytes = 1024

[log]
path = "/var/log/howdah.log"

[rules]
self_test = "off"
"#;

    #[test]
    fn behavior_defaults_off_safe() {
        let c = Config::from_toml("mode=\"detect\"").unwrap();
        assert!(c.behavior.enabled);
        assert_eq!(c.behavior.mode, Mode::Detect);
        assert!(!c.behavior.observe);
        assert!(c.behavior.deny_exec_dirs.is_empty());
        assert!(!c.behavior.deny_php_writes);
        // The T5 file guards: delete + upload-write enforced, secret-read off.
        assert_eq!(c.behavior.delete_guard, Mode::Block);
        assert_eq!(c.behavior.upload_write, Mode::Block);
        assert_eq!(c.behavior.secret_read, Mode::Off);
        assert!(c.behavior.script_identity, "script identity is on by default");
        assert!(!Config::from_toml("[behavior]\nscript_identity = false").unwrap().behavior.script_identity);
        assert!(Config::from_toml("[behavior]\nscript_identity = \"off\"").is_err());
    }

    #[test]
    fn behavior_effective_mode_independent_of_global_block() {
        let c = Config::from_toml("mode=\"detect\"\n[behavior]\nmode=\"detect\"").unwrap();
        assert_eq!(c.behavior.effective_mode(Mode::Block), Mode::Detect);
        assert_eq!(c.behavior.effective_mode(Mode::Off), Mode::Off);
    }

    #[test]
    fn behavior_file_guard_modes() {
        let c = Config::safe_defaults();
        for g in [Mode::Off, Mode::Detect, Mode::Block] {
            // Independent of the global detect/block; only global off silences them.
            let want = |m: Mode| if g == Mode::Off { Mode::Off } else { m };
            assert_eq!(c.behavior.delete_guard_mode(g), want(Mode::Block), "{g:?}");
            assert_eq!(c.behavior.upload_write_mode(g), want(Mode::Block), "{g:?}");
            assert_eq!(c.behavior.secret_read_mode(g), Mode::Off, "{g:?}");
        }
        let c = Config::from_toml("[behavior]\ndelete_guard=\"detect\"\nupload_write=\"off\"\nsecret_read=\"detect\"").unwrap();
        assert_eq!(c.behavior.delete_guard_mode(Mode::Detect), Mode::Detect);
        assert_eq!(c.behavior.upload_write_mode(Mode::Detect), Mode::Off);
        assert_eq!(c.behavior.secret_read_mode(Mode::Detect), Mode::Detect);
        // The section mode="off" is the Layer-4 master switch; enabled=false likewise.
        let c = Config::from_toml("[behavior]\nmode=\"off\"").unwrap();
        assert_eq!(c.behavior.delete_guard_mode(Mode::Detect), Mode::Off);
        let c = Config::from_toml("[behavior]\nenabled=false\nsecret_read=\"block\"").unwrap();
        assert_eq!(c.behavior.secret_read_mode(Mode::Detect), Mode::Off);
        // A section detect/block does not change the guards' own mode.
        let c = Config::from_toml("[behavior]\nmode=\"block\"\nsecret_read=\"detect\"").unwrap();
        assert_eq!(c.behavior.secret_read_mode(Mode::Detect), Mode::Detect);
        let c = Config::from_toml("[behavior]\nmode=\"detect\"").unwrap();
        assert_eq!(c.behavior.delete_guard_mode(Mode::Detect), Mode::Block);
        assert!(Config::from_toml("[behavior]\ndelete_guard=\"banana\"").is_err());
    }

    #[test]
    fn risky_env_defaults_to_detect_and_parses_every_mode() {
        let c = Config::safe_defaults();
        assert_eq!(c.behavior.risky_env, Mode::Detect);
        assert_eq!(c.behavior.risky_env_mode(Mode::Block), Mode::Detect);
        assert_eq!(c.behavior.risky_env_mode(Mode::Off), Mode::Off);
        for (s, m) in [("off", Mode::Off), ("detect", Mode::Detect), ("block", Mode::Block)] {
            let c = Config::from_toml(&format!("[behavior]\nrisky_env = \"{s}\"")).unwrap();
            assert_eq!(c.behavior.risky_env, m, "{s}");
            assert_eq!(c.behavior.risky_env_mode(Mode::Detect), m, "{s}");
        }
        for off in ["enabled = false", "mode = \"off\""] {
            let c = Config::from_toml(&format!("[behavior]\n{off}\nrisky_env = \"block\"")).unwrap();
            assert_eq!(c.behavior.risky_env_mode(Mode::Detect), Mode::Off, "{off}");
        }
        assert!(Config::from_toml("[behavior]\nrisky_env = \"banana\"").is_err());
    }

    #[test]
    fn behavior_disabled_is_off() {
        let c = Config::from_toml("[behavior]\nenabled=false\nmode=\"block\"").unwrap();
        assert_eq!(c.behavior.effective_mode(Mode::Block), Mode::Off);
    }

    #[test]
    fn behavior_rejects_relative_exec_dir() {
        assert!(Config::from_toml("[behavior]\ndeny_exec_dirs=[\"relative/path\"]").is_err());
    }

    #[test]
    fn behavior_rejects_blank_binary() {
        assert!(Config::from_toml("[behavior]\nallow_exec_binaries=[\"  \"]").is_err());
    }

    #[test]
    fn parses_sample() {
        let c = Config::from_toml(SAMPLE).unwrap();
        assert_eq!(c.mode, Mode::Detect);
        assert_eq!(c.limits.max_parts, 50);
        assert_eq!(c.limits.max_part_header_bytes, 1024);
        assert_eq!(c.log.path.as_deref(), Some("/var/log/howdah.log"));
        assert_eq!(c.rule_modes.get(&RuleId::SelfTest), Some(&Mode::Off));
    }

    #[test]
    fn on_invalid_config_parses_and_defaults_to_block() {
        assert_eq!(Config::from_toml("").unwrap().on_invalid_config, OnInvalidConfig::Block);
        let c = Config::from_toml("on_invalid_config = \"off\"\nmode = \"detect\"").unwrap();
        assert_eq!(c.on_invalid_config, OnInvalidConfig::Off);
        assert!(Config::from_toml("on_invalid_config = \"warn\"").is_err());
    }

    #[test]
    fn scan_reads_only_top_level_quoted_value() {
        let scan = Config::scan_on_invalid_config;
        assert_eq!(scan("on_invalid_config = \"off\""), OnInvalidConfig::Off);
        assert_eq!(scan("# c\n  on_invalid_config=\"off\"  # why\nmode = 3"), OnInvalidConfig::Off);
        assert_eq!(scan("on_invalid_config = 'off'"), OnInvalidConfig::Off);
        assert_eq!(scan("on_invalid_config = \"block\""), OnInvalidConfig::Block);
        assert_eq!(scan("on_invalid_config = off"), OnInvalidConfig::Block);
        assert_eq!(scan("on_invalid_config = \"offf\""), OnInvalidConfig::Block);
        assert_eq!(scan("mode = \"detect\""), OnInvalidConfig::Block);
        // Inside a table it is not the top-level key.
        assert_eq!(scan("[log]\non_invalid_config = \"off\""), OnInvalidConfig::Block);
        // A key that merely starts with the name is not it.
        assert_eq!(scan("on_invalid_config_x = \"off\""), OnInvalidConfig::Block);
    }

    #[test]
    fn load_valid_has_no_error() {
        let o = Config::load(b"mode = \"detect\"");
        assert!(o.error.is_none());
        assert_eq!(o.config.mode, Mode::Detect);
    }

    #[test]
    fn load_invalid_falls_back_to_block_with_error() {
        let o = Config::load(b"mode = \"detect\"\n[limits]\nnope = 1");
        assert_eq!(o.config.mode, Mode::Block);
        assert!(o.error.unwrap().message().contains("nope"));
    }

    #[test]
    fn load_invalid_honours_on_invalid_config_off() {
        let o = Config::load(b"on_invalid_config = \"off\"\n[limits]\nnope = 1");
        assert_eq!(o.config.mode, Mode::Off);
        assert_eq!(o.config.on_invalid_config, OnInvalidConfig::Off);
        assert!(o.error.is_some());
    }

    #[test]
    fn load_non_utf8_falls_back_to_block() {
        let o = Config::load(b"\xff\xfe");
        assert_eq!(o.config.mode, Mode::Block);
        assert!(o.error.is_some());
    }

    #[test]
    fn empty_uses_defaults() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c, Config::safe_defaults());
    }

    #[test]
    fn unknown_keys_rejected_with_clear_error() {
        for s in [
            "bogus = 1",
            "[limits]\nnope = 2",
            "[log]\nx = 1",
            "[rules]\nnot_a_rule = \"block\"",
        ] {
            let e = Config::from_toml(s).unwrap_err();
            assert!(!e.to_string().is_empty(), "{s}");
        }
        let e = Config::from_toml("bogus = 1").unwrap_err();
        assert!(e.to_string().contains("bogus"), "{e}");
    }

    #[test]
    fn zero_limit_rejected() {
        let e = Config::from_toml("[limits]\nmax_parts = 0").unwrap_err();
        assert!(e.to_string().contains("max_parts"), "{e}");
    }

    #[test]
    fn zero_inspect_limit_rejected() {
        let e = Config::from_toml("[inspect.limits]\nmax_values = 0").unwrap_err();
        assert!(e.to_string().contains("max_values"), "{e}");
    }

    #[test]
    fn layer1_limits_parse() {
        let c = Config::from_toml(
            "[limits]\nmax_input_vars = 500\nmax_input_nesting_depth = 8\nmax_request_headers = 40",
        )
        .unwrap();
        assert_eq!(c.limits.max_input_vars, 500);
        assert_eq!(c.limits.max_input_nesting_depth, 8);
        assert_eq!(c.limits.max_request_headers, 40);
    }

    #[test]
    fn zero_layer1_limits_rejected() {
        for f in ["max_input_vars", "max_request_header_bytes"] {
            let e = Config::from_toml(&format!("[limits]\n{f} = 0")).unwrap_err();
            assert!(e.to_string().contains(f), "{e}");
        }
    }

    #[test]
    fn unknown_limits_key_rejected() {
        assert!(Config::from_toml("[limits]\nnope = 1").is_err());
    }

    #[test]
    fn invalid_mode_rejected() {
        assert!(Config::from_toml("mode = \"yolo\"").is_err());
    }

    #[test]
    fn invalid_toml_is_error_not_panic() {
        for s in ["= = =", "mode = ", "[[[", "\u{0}", "mode = \"block\"\nmode = \"off\""] {
            assert!(Config::from_toml(s).is_err(), "{s:?}");
        }
    }

    #[test]
    fn safe_defaults_block_capable_with_critical_limits() {
        let c = Config::safe_defaults();
        assert_eq!(c.mode, Mode::Block);
        assert!(c.limits.max_parts > 0);
        assert!(c.limits.validate().is_ok());
        assert_eq!(c.rule_modes.get(&RuleId::FastcgiSmuggle), Some(&Mode::Detect));
        assert_eq!(c.rule_modes.len(), 1);
    }

    #[test]
    fn fastcgi_smuggle_defaults_to_detect_and_block_is_opt_in() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.mode, Mode::Block);
        assert_eq!(c.rule_modes.get(&RuleId::FastcgiSmuggle), Some(&Mode::Detect));
        let c = Config::from_toml("[rules]\nsql_injection = \"detect\"").unwrap();
        assert_eq!(c.rule_modes.get(&RuleId::FastcgiSmuggle), Some(&Mode::Detect));
        let c = Config::from_toml("[rules]\nfastcgi_smuggle = \"block\"").unwrap();
        assert_eq!(c.rule_modes.get(&RuleId::FastcgiSmuggle), Some(&Mode::Block));
        // Global off stays absolute: no default override re-arms the rule.
        let c = Config::from_toml("mode = \"off\"").unwrap();
        assert!(!c.rule_modes.contains_key(&RuleId::FastcgiSmuggle));
    }

    #[test]
    fn inspect_defaults_detect_and_enabled() {
        let c = Config::from_toml("").unwrap();
        assert!(c.inspect.enabled);
        assert_eq!(c.inspect.mode, Mode::Detect);
        for k in [
            crate::inspect::InspectClass::SqlInjection,
            crate::inspect::InspectClass::PathTraversal,
            crate::inspect::InspectClass::CommandInjection,
        ] {
            assert!(c.inspect.class_enabled(k));
        }
    }

    #[test]
    fn inspect_section_parses() {
        assert!(Config::from_toml("").unwrap().inspect.json);
        assert!(!Config::from_toml("[inspect]\njson = false").unwrap().inspect.json);
        assert!(Config::from_toml("[inspect]\njson_bodies = false").is_err(), "unknown keys are rejected");
        assert!(Config::from_toml("[sinks.input_correlation]\nbodies = false").is_err(), "unknown keys are rejected");
        let c = Config::from_toml("[inspect]\nmode = \"block\"\ncmdi = false").unwrap();
        assert_eq!(c.inspect.effective_mode(Mode::Block), Mode::Block);
        assert!(!c.inspect.class_enabled(crate::inspect::InspectClass::CommandInjection));
    }

    #[test]
    fn input_correlation_defaults_and_bounds() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.input_correlation.mode, Mode::Detect);
        assert_eq!(c.sinks.input_correlation.min_value_bytes, 8);
        // Own mode: not inherited from sinks.mode or the global detect/block.
        for g in [Mode::Detect, Mode::Block] {
            assert_eq!(c.sinks.input_correlation_mode(g), Mode::Detect, "{g:?}");
        }
        assert_eq!(c.sinks.input_correlation_mode(Mode::Off), Mode::Off);
        let c = Config::from_toml("[sinks]\nmode = \"block\"").unwrap();
        assert_eq!(c.sinks.input_correlation_mode(Mode::Block), Mode::Detect);
        let c = Config::from_toml("[sinks]\nenabled = false").unwrap();
        assert_eq!(c.sinks.input_correlation_mode(Mode::Block), Mode::Off);
        let c = Config::from_toml("[sinks.input_correlation]\nmode = \"block\"\nmin_value_bytes = 6").unwrap();
        assert_eq!(c.sinks.input_correlation_mode(Mode::Detect), Mode::Block);
        assert_eq!(c.sinks.input_correlation.min_value_bytes, 6);
        for bad in [0, 3, 129] {
            let e = Config::from_toml(&format!("[sinks.input_correlation]\nmin_value_bytes = {bad}")).unwrap_err();
            assert!(e.to_string().contains("min_value_bytes"), "{e}");
        }
        assert!(Config::from_toml("[sinks.input_correlation]\nnope = 1").is_err());
        // The source and target switches, each its own. All on by default but
        // the outbound-call target, which is opt-in.
        let c = Config::from_toml("").unwrap();
        let ic = &c.sinks.input_correlation;
        assert!(ic.headers && ic.body && ic.unserialize && !ic.outbound_url);
        let c = Config::from_toml("[sinks.input_correlation]\noutbound_url = true").unwrap();
        assert!(c.sinks.input_correlation.outbound_url);
        for k in ["headers", "body", "unserialize"] {
            let c = Config::from_toml(&format!("[sinks.input_correlation]\n{k} = false")).unwrap();
            let ic = &c.sinks.input_correlation;
            let on = [ic.headers, ic.body, ic.unserialize];
            assert_eq!(on.iter().filter(|b| **b).count(), 2, "{k}");
            assert_eq!(ic.mode, Mode::Detect, "{k}");
            assert!(Config::from_toml(&format!("[sinks.input_correlation]\n{k} = \"detect\"")).is_err(), "{k}");
        }
        assert!(Config::from_toml("[sinks.input_correlation]\noutbound_urls = false").is_err());
        assert_eq!(
            serde_json::to_value(Config::from_toml("").unwrap()).unwrap()["sinks"]["input_correlation"]["mode"],
            "detect"
        );
    }

    #[test]
    fn sql_query_defaults_to_detect_and_is_its_own_mode() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.sql_query.mode, Mode::Detect);
        for g in [Mode::Detect, Mode::Block] {
            assert_eq!(c.sinks.sql_query_mode(g), Mode::Detect, "{g:?}");
        }
        assert_eq!(c.sinks.sql_query_mode(Mode::Off), Mode::Off);
        // sinks.mode = block does not arm blocking here.
        let c = Config::from_toml("[sinks]\nmode = \"block\"").unwrap();
        assert_eq!(c.sinks.sql_query_mode(Mode::Block), Mode::Detect);
        let c = Config::from_toml("[sinks]\nenabled = false").unwrap();
        assert_eq!(c.sinks.sql_query_mode(Mode::Block), Mode::Off);
        let c = Config::from_toml("[sinks.sql_query]\nmode = \"block\"").unwrap();
        assert_eq!(c.sinks.sql_query_mode(Mode::Detect), Mode::Block);
        let c = Config::from_toml("[sinks.sql_query]\nmode = \"off\"").unwrap();
        assert_eq!(c.sinks.sql_query_mode(Mode::Block), Mode::Off);
        assert!(Config::from_toml("[sinks.sql_query]\nnope = 1").is_err());
        assert!(Config::from_toml("[sinks.sql_query]\nmode = \"fix\"").is_err());
        assert_eq!(
            serde_json::to_value(Config::from_toml("").unwrap()).unwrap()["sinks"]["sql_query"]["mode"],
            "detect"
        );
    }

    #[test]
    fn status_injection_defaults_to_detect() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.inspect.status_injection, Mode::Detect);
        for g in [Mode::Detect, Mode::Block] {
            assert_eq!(c.inspect.status_injection_mode(g), Mode::Detect, "{g:?}");
        }
        assert_eq!(c.inspect.status_injection_mode(Mode::Off), Mode::Off);
        let b = Config::from_toml("[inspect]\nstatus_injection = \"block\"").unwrap();
        assert_eq!(b.inspect.status_injection_mode(Mode::Detect), Mode::Block);
        let o = Config::from_toml("[inspect]\nstatus_injection = \"block\"\n[inspect.rule_modes]\nstatus_injection = \"off\"").unwrap();
        assert_eq!(o.inspect.status_injection_mode(Mode::Detect), Mode::Off);
        let d = Config::from_toml("[inspect]\nenabled = false\nstatus_injection = \"block\"").unwrap();
        assert_eq!(d.inspect.status_injection_mode(Mode::Detect), Mode::Off);
    }

    #[test]
    fn encoding_defaults_to_detect_in_the_sites_charset() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.inspect.encoding, EncodingMode::Detect);
        assert_eq!(c.inspect.charset, CharsetSetting::Auto);
        assert_eq!(c.inspect, Config::safe_defaults().inspect);
        let j = serde_json::to_value(&c).unwrap();
        assert_eq!(j["inspect"]["encoding"], "detect");
        assert_eq!(j["inspect"]["charset"], "auto");
        for g in [Mode::Detect, Mode::Block] {
            assert!(c.inspect.encoding_on(g), "{g:?}");
        }
    }

    #[test]
    fn encoding_is_silenced_by_its_key_and_by_every_switch_above_it() {
        for off in [
            "[inspect]\nencoding = \"off\"",
            "[inspect]\nenabled = false",
            "[inspect]\nmode = \"off\"",
            "mode = \"off\"",
        ] {
            let c = Config::from_toml(off).unwrap();
            assert!(!c.inspect.encoding_on(c.mode), "{off}");
        }
    }

    #[test]
    fn encoding_cannot_block() {
        for bad in [
            "[inspect]\nencoding = \"block\"",
            "[inspect.rule_modes]\ninput_encoding = \"block\"",
            "[inspect.rule_modes]\ninput_encoding = \"detect\"",
        ] {
            let e = Config::from_toml(bad).unwrap_err().to_string();
            assert!(e.contains("log only in 1.10"), "{bad}: {e}");
        }
        let e = Config::from_toml("[inspect]\nencoding = \"on\"").unwrap_err().to_string();
        assert!(e.contains("detect") && !e.contains("log only"), "{e}");
    }

    #[test]
    fn charset_setting_names() {
        use crate::charset::Charset;
        for (name, set, resolved) in [
            ("auto", CharsetSetting::Auto, Charset::Other),
            ("utf-8", CharsetSetting::Utf8, Charset::Utf8),
            ("gb18030", CharsetSetting::Gb18030, Charset::Gb18030),
            ("gbk", CharsetSetting::Gbk, Charset::Gbk),
            ("single-byte", CharsetSetting::SingleByte, Charset::Other),
        ] {
            let c = Config::from_toml(&format!("[inspect]\ncharset = \"{name}\"")).unwrap();
            assert_eq!(c.inspect.charset, set);
            assert_eq!(set.resolve(b"ISO-8859-1"), resolved, "{name}");
            assert_eq!(set.resolve(b"UTF-8"), if name == "auto" { Charset::Utf8 } else { resolved }, "{name}");
            assert_eq!(serde_json::to_value(set).unwrap(), name);
        }
        assert!(Config::from_toml("[inspect]\ncharset = \"latin1\"").is_err());
    }

    #[test]
    fn cgi_arg_blocks_by_default_under_every_global_mode_but_off() {
        // The other Layer 2 rules are log-only by default; this one is enforced.
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.inspect.cgi_arg, Mode::Block);
        assert_eq!(c.inspect.effective_mode(Mode::Block), Mode::Detect);
        for g in [Mode::Block, Mode::Detect] {
            assert_eq!(c.inspect.cgi_arg_mode(g), Mode::Block, "{g:?}");
        }
        assert_eq!(c.inspect.cgi_arg_mode(Mode::Off), Mode::Off);
        // The shipped file default (howdah.ini: howdah.mode = detect) is the same.
        let d = Config::from_toml("mode = \"detect\"").unwrap();
        assert_eq!(d.inspect.cgi_arg_mode(d.mode), Mode::Block);
    }

    #[test]
    fn cgi_arg_key_observe_disable_and_override() {
        let c = Config::from_toml("[inspect]\ncgi_arg = \"detect\"").unwrap();
        assert_eq!(c.inspect.cgi_arg_mode(Mode::Block), Mode::Detect);
        // Observe-only does not touch the other classes.
        assert_eq!(c.inspect.mode, Mode::Detect);
        let c = Config::from_toml("[inspect]\ncgi_arg = \"off\"").unwrap();
        assert_eq!(c.inspect.cgi_arg_mode(Mode::Block), Mode::Off);
        // Layer 2's master switch silences it.
        let c = Config::from_toml("[inspect]\nenabled = false").unwrap();
        assert_eq!(c.inspect.cgi_arg_mode(Mode::Block), Mode::Off);
        // The per-class override table wins over the key.
        let c = Config::from_toml("[inspect]\ncgi_arg = \"block\"\n[inspect.rule_modes]\ncgi_arg_injection = \"detect\"").unwrap();
        assert_eq!(c.inspect.cgi_arg_mode(Mode::Block), Mode::Detect);
        // Turning the other classes to block does not change this rule's key.
        let c = Config::from_toml("[inspect]\nmode = \"block\"\ncgi_arg = \"off\"").unwrap();
        assert_eq!(c.inspect.cgi_arg_mode(Mode::Block), Mode::Off);
        assert!(Config::from_toml("[inspect]\ncgi_arg = \"yes\"").is_err());
    }

    #[test]
    fn global_block_does_not_arm_inspect() {
        let c = Config::from_toml("mode = \"block\"").unwrap();
        assert_eq!(c.inspect.effective_mode(Mode::Block), Mode::Detect);
    }

    #[test]
    fn global_off_disables_inspect() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.inspect.effective_mode(Mode::Off), Mode::Off);
    }

    #[test]
    fn inspect_unknown_key_rejected() {
        assert!(Config::from_toml("[inspect]\nnope = 1").is_err());
    }

    #[test]
    fn sinks_defaults_detect_enabled_unserialize_off() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("").unwrap();
        assert!(c.sinks.enabled);
        assert_eq!(c.sinks.mode, Mode::Detect);
        for s in [SinkId::CommandExec, SinkId::Include, SinkId::Eval] {
            assert_eq!(c.sinks.effective_mode(s, Mode::Detect), Mode::Detect);
        }
        assert_eq!(c.sinks.effective_mode(SinkId::Unserialize, Mode::Detect), Mode::Off);
    }

    #[test]
    fn global_block_does_not_arm_sinks() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("mode = \"block\"").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::CommandExec, Mode::Block), Mode::Detect);
    }

    #[test]
    fn global_off_disables_sinks() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::CommandExec, Mode::Off), Mode::Off);
    }

    #[test]
    fn per_sink_mode_overrides_section_mode() {
        use crate::sinks::SinkId;
        let c = Config::from_toml(
            "[sinks]\nmode=\"off\"\n[sinks.command_exec]\nmode=\"block\"",
        )
        .unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::CommandExec, Mode::Block), Mode::Block);
        assert_eq!(c.sinks.effective_mode(SinkId::Include, Mode::Block), Mode::Off);
    }

    #[test]
    fn mid_wildcard_command_pattern_rejected() {
        assert!(Config::from_toml("[sinks.command_exec]\nallow=[\"a*b\"]").is_err());
        assert!(Config::from_toml("[sinks.command_exec]\nallow=[\"ok *\"]").is_ok());
        assert!(Config::from_toml("[sinks.command_exec]\nallow=[\"exact\"]").is_ok());
    }

    #[test]
    fn sinks_unknown_key_rejected() {
        assert!(Config::from_toml("[sinks]\nnope = 1").is_err());
    }

    #[test]
    fn phar_signature_defaults_block_and_is_independent() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.phar.signature, Mode::Block);
        // Existing deserialization guard stays off by default.
        assert_eq!(c.sinks.effective_mode(SinkId::Phar, Mode::Detect), Mode::Off);
        assert_eq!(c.sinks.effective_mode(SinkId::PharSig, Mode::Detect), Mode::Block);
        // Independent of sinks.mode and of phar.mode, in both directions.
        let c = Config::from_toml("[sinks]\nmode=\"detect\"\n[sinks.phar]\nmode=\"block\"\nsignature=\"off\"").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::Phar, Mode::Detect), Mode::Block);
        assert_eq!(c.sinks.effective_mode(SinkId::PharSig, Mode::Detect), Mode::Off);
        let c = Config::from_toml("[sinks.phar]\nmode=\"off\"\nsignature=\"detect\"").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::Phar, Mode::Block), Mode::Off);
        assert_eq!(c.sinks.effective_mode(SinkId::PharSig, Mode::Block), Mode::Detect);
        // Existing keys keep working alongside the new one.
        let c = Config::from_toml("[sinks.phar]\nallow_paths=[\"/a.phar\"]").unwrap();
        assert_eq!(c.sinks.phar.signature, Mode::Block);
        assert_eq!(c.sinks.phar.allow_paths, vec!["/a.phar".to_string()]);
        // Global off / sinks disabled still silence it.
        assert_eq!(c.sinks.effective_mode(SinkId::PharSig, Mode::Off), Mode::Off);
        let c = Config::from_toml("[sinks]\nenabled=false").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::PharSig, Mode::Block), Mode::Off);
        assert!(Config::from_toml("[sinks.phar]\nsignature=\"nope\"").is_err());
    }

    #[test]
    fn phar_defaults_off() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.phar.mode, Some(Mode::Off));
        assert!(c.sinks.phar.allow_paths.is_empty());
        assert_eq!(c.sinks.effective_mode(SinkId::Phar, Mode::Detect), Mode::Off);
    }

    #[test]
    fn ssrf_defaults_off() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.ssrf.mode, Some(Mode::Off));
        assert!(c.sinks.ssrf.allow_hosts.is_empty());
        assert_eq!(c.sinks.effective_mode(SinkId::Ssrf, Mode::Detect), Mode::Off);
    }

    #[test]
    fn ssrf_hardening_knobs_default_off_and_are_independent() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.ssrf.rebind, Mode::Off);
        assert_eq!(c.sinks.ssrf.scheme, Mode::Off);
        assert_eq!(c.sinks.ssrf.redirect, Mode::Off);
        for g in [Mode::Detect, Mode::Block] {
            assert_eq!(c.sinks.ssrf_rebind_mode(g), Mode::Off);
            assert_eq!(c.sinks.ssrf_scheme_mode(g), Mode::Off);
            assert_eq!(c.sinks.ssrf_redirect_mode(g), Mode::Off);
        }
        // Each knob is set on its own, and `mode` / the others do not move it.
        let c = Config::from_toml(
            "[sinks.ssrf]\nrebind=\"block\"\nscheme=\"detect\"\nredirect=\"block\"",
        )
        .unwrap();
        assert_eq!(c.sinks.ssrf_rebind_mode(Mode::Detect), Mode::Block);
        assert_eq!(c.sinks.ssrf_scheme_mode(Mode::Detect), Mode::Detect);
        assert_eq!(c.sinks.ssrf_redirect_mode(Mode::Block), Mode::Block);
        // The range guard stays off: the knobs do not arm it.
        use crate::sinks::SinkId;
        assert_eq!(c.sinks.effective_mode(SinkId::Ssrf, Mode::Block), Mode::Off);
        // A global off and `enabled = false` silence every knob.
        assert_eq!(c.sinks.ssrf_rebind_mode(Mode::Off), Mode::Off);
        assert_eq!(c.sinks.ssrf_scheme_mode(Mode::Off), Mode::Off);
        assert_eq!(c.sinks.ssrf_redirect_mode(Mode::Off), Mode::Off);
        let c = Config::from_toml(
            "[sinks]\nenabled=false\n[sinks.ssrf]\nrebind=\"block\"\nscheme=\"block\"\nredirect=\"block\"",
        )
        .unwrap();
        assert_eq!(c.sinks.ssrf_rebind_mode(Mode::Detect), Mode::Off);
        assert_eq!(c.sinks.ssrf_scheme_mode(Mode::Detect), Mode::Off);
        assert_eq!(c.sinks.ssrf_redirect_mode(Mode::Detect), Mode::Off);
    }

    #[test]
    fn ssrf_hardening_knob_values_are_validated() {
        for k in ["rebind", "scheme", "redirect"] {
            for ok in ["off", "detect", "block"] {
                Config::from_toml(&format!("[sinks.ssrf]\n{k}=\"{ok}\"")).unwrap();
            }
            assert!(Config::from_toml(&format!("[sinks.ssrf]\n{k}=\"observe\"")).is_err(), "{k}");
            assert!(Config::from_toml(&format!("[sinks.ssrf]\n{k}=true")).is_err(), "{k}");
        }
        assert!(Config::from_toml("[sinks.ssrf]\nrebinds=\"block\"").is_err());
    }

    #[test]
    fn phar_enable_detect() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("[sinks.phar]\nmode=\"detect\"").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::Phar, Mode::Block), Mode::Detect);
    }

    #[test]
    fn ssrf_enable_block() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("[sinks.ssrf]\nmode=\"block\"").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::Ssrf, Mode::Block), Mode::Block);
    }

    #[test]
    fn explicit_phar_block_arms_phar_only() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("[sinks]\nmode=\"block\"\n[sinks.phar]\nmode=\"block\"").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::Phar, Mode::Detect), Mode::Block);
        assert_eq!(c.sinks.effective_mode(SinkId::Ssrf, Mode::Detect), Mode::Off);
    }

    #[test]
    fn global_block_does_not_arm_phar() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("mode = \"block\"").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::Phar, Mode::Block), Mode::Off);
    }

    #[test]
    fn global_block_does_not_arm_ssrf() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("mode = \"block\"").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::Ssrf, Mode::Block), Mode::Off);
    }

    #[test]
    fn section_block_arms_neither() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("[sinks]\nmode=\"block\"").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::Phar, Mode::Block), Mode::Off);
        assert_eq!(c.sinks.effective_mode(SinkId::Ssrf, Mode::Block), Mode::Off);
    }

    #[test]
    fn ssrf_allow_hosts_parse() {
        let c = Config::from_toml(
            "[sinks.ssrf]\nallow_hosts=[\"api.example.com\",\"10.0.0.0/8\",\"2001:db8::/32\",\"1.2.3.4\"]",
        )
        .unwrap();
        assert_eq!(c.sinks.ssrf.allow_hosts.len(), 4);
    }

    #[test]
    fn phar_allow_paths_parse() {
        let c = Config::from_toml("[sinks.phar]\nallow_paths=[\"/var/www/a.phar\"]").unwrap();
        assert_eq!(c.sinks.phar.allow_paths, vec!["/var/www/a.phar".to_string()]);
    }

    #[test]
    fn ssrf_bad_cidr_rejected() {
        for bad in ["10.0.0.0/33", "::1/129", "", " ", "a b", "*.example.com"] {
            let toml = format!("[sinks.ssrf]\nallow_hosts=[{bad:?}]");
            let e = Config::from_toml(&toml).expect_err(bad);
            assert!(e.to_string().contains("sinks.ssrf.allow_hosts"), "{e}");
        }
    }

    #[test]
    fn sinks_phar_ssrf_unknown_key_rejected() {
        assert!(Config::from_toml("[sinks.phar]\nnope = 1").is_err());
        assert!(Config::from_toml("[sinks.ssrf]\nnope = 1").is_err());
    }

    // ---- [sinks] hook (include/eval mechanism, JIT compatibility) --------

    #[test]
    fn sink_hook_defaults_to_auto_and_parses() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.hook, None);
        assert_eq!(c.sinks.hook(), SinkHook::Auto);
        // Unset keys do not appear when serialized (config editor view).
        let j = serde_json::to_value(&c).unwrap();
        assert!(j["sinks"].get("hook").is_none());
        let c = Config::from_toml("[sinks]\nhook = \"compile\"").unwrap();
        assert_eq!(c.sinks.hook(), SinkHook::Compile);
        assert_eq!(serde_json::to_value(&c).unwrap()["sinks"]["hook"], "compile");
        let c = Config::from_toml("[sinks]\nhook = \"opcode\"").unwrap();
        assert_eq!(c.sinks.hook(), SinkHook::Opcode);
        let c = Config::from_toml("[sinks]\nhook = \"auto\"").unwrap();
        assert_eq!(c.sinks.hook(), SinkHook::Auto);
        assert_eq!(serde_json::to_value(&c).unwrap()["sinks"]["hook"], "auto");
        let e = Config::from_toml("[sinks]\nhook = \"execute\"").unwrap_err();
        assert!(e.to_string().contains("hook"), "{e}");
    }

    #[test]
    fn include_eval_hook_plan_auto_picks_compile_for_eval_only() {
        use HookReason::*;
        use SinkHook::*;
        let plan = |toml: &str, l4: bool| Config::from_toml(toml).unwrap().sinks.include_eval_hook_plan(Mode::Detect, l4);
        // Shipped defaults: the include firewall is on, and both it and eval are
        // covered by the compile swap, so auto keeps the JIT on.
        assert_eq!(plan("", false), Some((Compile, IncludeFirewall)));
        // Firewall-only (eval off): still compile.
        assert_eq!(plan("[sinks.eval]\nmode=\"off\"", false), Some((Compile, IncludeFirewall)));
        // Pure eval-only (firewall off too): compile, reason eval.
        assert_eq!(
            plan("[sinks.include]\nwrapper=\"off\"\npoison=\"off\"", false),
            Some((Compile, EvalOnly))
        );
        // include with allow_paths -> opcode (warm-opcache includes matter).
        assert_eq!(plan("[sinks.include]\nallow_paths=[\"/srv/app\"]", false), Some((Opcode, IncludeAllowPaths)));
        // Layer 4 deny_exec_dirs -> opcode, even with eval off.
        assert_eq!(plan("[sinks.eval]\nmode=\"off\"", true), Some((Opcode, DenyExecDirs)));
        // Nothing needs it -> None (firewall AND eval off, no allowlist/deny).
        assert_eq!(plan("[sinks.include]\nwrapper=\"off\"\npoison=\"off\"\n[sinks.eval]\nmode=\"off\"", false), None);
        assert_eq!(plan("[sinks]\nenabled=false", false), None);
        // Explicit settings win over auto, in both directions.
        assert_eq!(plan("[sinks]\nhook=\"opcode\"", false), Some((Opcode, Configured)));
        assert_eq!(plan("[sinks]\nhook=\"compile\"\n[sinks.include]\nallow_paths=[\"/srv\"]", true), Some((Compile, Configured)));
        // Explicit still installs nothing when nothing needs it.
        assert_eq!(plan("[sinks]\nhook=\"opcode\"\n[sinks.include]\nwrapper=\"off\"\npoison=\"off\"\n[sinks.eval]\nmode=\"off\"", false), None);
        // Global off beats everything (Layer 4 is off too then; the FFI passes false).
        assert_eq!(Config::from_toml("").unwrap().sinks.include_eval_hook_plan(Mode::Off, false), None);
        assert_eq!(IncludeAllowPaths.label(), "auto: include allow_paths set");
        assert_eq!(IncludeFirewall.label(), "auto: include firewall on");
    }

    #[test]
    fn include_eval_hook_needed_follows_eval_firewall_and_allowlist() {
        // Shipped defaults: the firewall is on, so the hook is needed.
        let c = Config::from_toml("").unwrap();
        assert!(c.sinks.include_eval_hook_needed(Mode::Detect));
        // Global off / sinks disabled: nothing needs it.
        assert!(!c.sinks.include_eval_hook_needed(Mode::Off));
        let c = Config::from_toml("[sinks]\nenabled = false").unwrap();
        assert!(!c.sinks.include_eval_hook_needed(Mode::Block));
        // eval off but the firewall is on by default: still needed.
        let c = Config::from_toml("[sinks.eval]\nmode = \"off\"").unwrap();
        assert!(c.sinks.include_eval_hook_needed(Mode::Detect));
        // Firewall explicitly off AND eval off, no allowlist: not needed.
        let c = Config::from_toml("[sinks.include]\nwrapper=\"off\"\npoison=\"off\"\n[sinks.eval]\nmode=\"off\"").unwrap();
        assert!(!c.sinks.include_eval_hook_needed(Mode::Detect));
        // include armed with an allowlist: needed even with everything else off.
        let c = Config::from_toml(
            "[sinks.eval]\nmode = \"off\"\n[sinks.include]\nwrapper=\"off\"\npoison=\"off\"\nmode = \"detect\"\nallow_paths = [\"/srv/app\"]",
        )
        .unwrap();
        assert!(c.sinks.include_eval_hook_needed(Mode::Detect));
        // Section mode off does NOT silence the firewall (it has its own mode).
        let c = Config::from_toml("[sinks]\nmode = \"off\"").unwrap();
        assert!(c.sinks.include_eval_hook_needed(Mode::Block));
        // Everything off (global off): not needed.
        let c = Config::from_toml("[sinks]\nmode = \"off\"").unwrap();
        assert!(!c.sinks.include_eval_hook_needed(Mode::Off));
    }

    #[test]
    fn include_wrapper_poison_default_block_independent_of_section_and_global() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.include.wrapper, Mode::Block);
        assert_eq!(c.sinks.include.poison, Mode::Block);
        // On under detect and block; silenced only by global off / disabled.
        for g in [Mode::Detect, Mode::Block] {
            assert_eq!(c.sinks.include_wrapper_mode(g), Mode::Block, "{g:?}");
            assert_eq!(c.sinks.include_poison_mode(g), Mode::Block, "{g:?}");
        }
        assert_eq!(c.sinks.include_wrapper_mode(Mode::Off), Mode::Off);
        assert_eq!(c.sinks.include_poison_mode(Mode::Off), Mode::Off);
        // [sinks] mode = off does not touch the firewall (own mode, like xxe).
        let c = Config::from_toml("[sinks]\nmode = \"off\"").unwrap();
        assert_eq!(c.sinks.include_wrapper_mode(Mode::Block), Mode::Block);
        // Its own knobs: detect logs, off disables.
        let c = Config::from_toml("[sinks.include]\nwrapper = \"detect\"\npoison = \"off\"").unwrap();
        assert_eq!(c.sinks.include_wrapper_mode(Mode::Block), Mode::Detect);
        assert_eq!(c.sinks.include_poison_mode(Mode::Block), Mode::Off);
        // enabled = false silences both.
        let c = Config::from_toml("[sinks]\nenabled = false").unwrap();
        assert_eq!(c.sinks.include_wrapper_mode(Mode::Block), Mode::Off);
        assert_eq!(c.sinks.include_poison_mode(Mode::Block), Mode::Off);
        // The defaults are visible in the serialized config (the editor reads them).
        let j = serde_json::to_value(Config::from_toml("").unwrap()).unwrap();
        assert_eq!(j["sinks"]["include"]["wrapper"], "block");
        assert_eq!(j["sinks"]["include"]["poison"], "block");
        assert!(Config::from_toml("[sinks.include]\nwrapper = \"maybe\"").is_err());
    }

    // ---- legacy-era sinks (mail, preg_eval, create_function, assert, callback, xml, tls)

    #[test]
    fn legacy_sinks_inherit_sinks_mode_and_parse() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("").unwrap();
        for s in [
            SinkId::Mail,
            SinkId::PregEval,
            SinkId::CreateFunction,
            SinkId::Assert,
            SinkId::Callback,
            SinkId::Tls,
        ] {
            assert_eq!(c.sinks.effective_mode(s, Mode::Detect), Mode::Detect, "{s:?}");
            assert_eq!(c.sinks.effective_mode(s, Mode::Off), Mode::Off, "{s:?}");
        }
        assert!(!c.sinks.xml_deny_external_entities(Mode::Detect));
        assert!(serde_json::to_value(&c).unwrap()["sinks"]["xml"].get("external_entities").is_none());
        let c = Config::from_toml(
            "[sinks]\nmode=\"off\"\n[sinks.mail]\nmode=\"block\"\n[sinks.callback]\nmode=\"detect\"\n[sinks.xml]\nexternal_entities=\"deny\"\n[sinks.tls]\nmode=\"detect\"",
        )
        .unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::Mail, Mode::Detect), Mode::Block);
        assert_eq!(c.sinks.effective_mode(SinkId::Callback, Mode::Detect), Mode::Detect);
        assert_eq!(c.sinks.effective_mode(SinkId::PregEval, Mode::Detect), Mode::Off);
        // xml does not inherit sinks.mode: the explicit [sinks] off above leaves
        // it enforcing (it has its own default, see xml_xxe_is_enforced_by_default).
        assert_eq!(c.sinks.effective_mode(SinkId::Xml, Mode::Detect), Mode::Block);
        assert!(c.sinks.xml_deny_external_entities(Mode::Detect));
        assert!(!c.sinks.xml_deny_external_entities(Mode::Off));
        let c = Config::from_toml("[sinks]\nenabled=false\n[sinks.xml]\nexternal_entities=\"deny\"").unwrap();
        assert!(!c.sinks.xml_deny_external_entities(Mode::Block));
        let c = Config::from_toml("[sinks.xml]\nexternal_entities=\"allow\"").unwrap();
        assert!(!c.sinks.xml_deny_external_entities(Mode::Block));
        assert!(Config::from_toml("[sinks.xml]\nexternal_entities=\"maybe\"").is_err());
        assert!(Config::from_toml("[sinks.mail]\nnope=1").is_err());
        assert!(Config::from_toml("[sinks.tls]\nallow=[]").is_err());
        // A global or [sinks] block never arms them past what the others get.
        let c = Config::from_toml("mode=\"block\"").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::Callback, Mode::Block), Mode::Detect);
    }

    #[test]
    fn scheme_case_modes() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.scheme_case.mode, SchemeCaseMode::Fix);
        assert_eq!(c.sinks.scheme_case_mode(Mode::Detect), SchemeCaseMode::Fix);
        assert_eq!(c.sinks.scheme_case_mode(Mode::Off), SchemeCaseMode::Off);
        assert_eq!(c.sinks.effective_mode(SinkId::SchemeCase, Mode::Detect), Mode::Detect);
        let c = Config::from_toml("[sinks.scheme_case]\nmode=\"detect\"").unwrap();
        assert_eq!(c.sinks.scheme_case_mode(Mode::Block), SchemeCaseMode::Detect);
        let c = Config::from_toml("[sinks.scheme_case]\nmode=\"off\"").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::SchemeCase, Mode::Detect), Mode::Off);
        // Independent of sinks.mode.
        let c = Config::from_toml("[sinks]\nmode=\"off\"").unwrap();
        assert_eq!(c.sinks.scheme_case_mode(Mode::Detect), SchemeCaseMode::Fix);
        assert!(Config::from_toml("[sinks.scheme_case]\nmode=\"block\"").is_err());
        assert!(Config::from_toml("[sinks.scheme_case]\nnope=1").is_err());
    }

    #[test]
    fn mysql_escape_modes() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.mysql_escape_mode(Mode::Detect), MysqlEscapeMode::Fix);
        assert_eq!(c.sinks.mysql_escape_mode(Mode::Off), MysqlEscapeMode::Off);
        // Independent of sinks.mode, silenced by enabled = false.
        let c = Config::from_toml("[sinks]\nmode=\"off\"").unwrap();
        assert_eq!(c.sinks.mysql_escape_mode(Mode::Detect), MysqlEscapeMode::Fix);
        let c = Config::from_toml("[sinks]\nenabled=false").unwrap();
        assert_eq!(c.sinks.mysql_escape_mode(Mode::Detect), MysqlEscapeMode::Off);
        let c = Config::from_toml("[sinks.mysql_escape]\nmode=\"off\"").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::MysqlEscape, Mode::Detect), Mode::Off);
        assert!(Config::from_toml("[sinks.mysql_escape]\nmode=\"block\"").is_err());
        assert!(Config::from_toml("[sinks.mysql_escape]\nnope=1").is_err());
    }

    #[test]
    fn soap_guard_block_by_default_and_independent_of_sinks_mode() {
        // Default: block, under global detect or block.
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.soap.mode, Mode::Block);
        assert_eq!(c.sinks.soap_mode(Mode::Detect), Mode::Block);
        assert_eq!(c.sinks.soap_mode(Mode::Block), Mode::Block);
        // Global off (or sinks disabled) silences it.
        assert_eq!(c.sinks.soap_mode(Mode::Off), Mode::Off);
        let c = Config::from_toml("[sinks]\nenabled=false").unwrap();
        assert_eq!(c.sinks.soap_mode(Mode::Block), Mode::Off);
        // Independent of sinks.mode.
        let c = Config::from_toml("[sinks]\nmode=\"off\"").unwrap();
        assert_eq!(c.sinks.soap_mode(Mode::Block), Mode::Block);
        // Explicit detect / off.
        let c = Config::from_toml("[sinks.soap]\nmode=\"detect\"").unwrap();
        assert_eq!(c.sinks.soap_mode(Mode::Block), Mode::Detect);
        let c = Config::from_toml("[sinks.soap]\nmode=\"off\"").unwrap();
        assert_eq!(c.sinks.soap_mode(Mode::Block), Mode::Off);
        assert!(Config::from_toml("[sinks.soap]\nnope=1").is_err());
    }

    #[test]
    fn xml_xxe_is_enforced_by_default_under_every_global_mode_but_off() {
        use crate::sinks::SinkId;
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.sinks.xml.mode, Mode::Block);
        // The shipped detect still enforces; so does block; off silences.
        for g in [Mode::Detect, Mode::Block] {
            assert_eq!(c.sinks.effective_mode(SinkId::Xml, g), Mode::Block, "{g:?}");
        }
        assert_eq!(c.sinks.effective_mode(SinkId::Xml, Mode::Off), Mode::Off);
        // [sinks] mode = "detect" (explicit) and the other sinks do not change it.
        let d = Config::from_toml("[sinks]\nmode=\"detect\"").unwrap();
        assert_eq!(d.sinks.effective_mode(SinkId::Xml, Mode::Detect), Mode::Block);
        assert_eq!(d.sinks.effective_mode(SinkId::Mail, Mode::Detect), Mode::Detect);
        // Its own knob: detect logs only, off disables, block is the default.
        for (toml, want) in [
            ("[sinks.xml]\nmode=\"detect\"", Mode::Detect),
            ("[sinks.xml]\nmode=\"off\"", Mode::Off),
            ("[sinks.xml]\nmode=\"block\"", Mode::Block),
            ("[sinks.xml]\nexternal_entities=\"deny\"", Mode::Block),
        ] {
            let c = Config::from_toml(toml).unwrap();
            assert_eq!(c.sinks.effective_mode(SinkId::Xml, Mode::Detect), want, "{toml}");
        }
        // [sinks] enabled = false silences it like every Layer 3 sink.
        let c = Config::from_toml("[sinks]\nenabled=false").unwrap();
        assert_eq!(c.sinks.effective_mode(SinkId::Xml, Mode::Block), Mode::Off);
        assert!(Config::from_toml("[sinks.xml]\nmode=\"inherit\"").is_err());
        // The default is visible in the serialized config (the editor reads it).
        assert_eq!(serde_json::to_value(Config::from_toml("").unwrap()).unwrap()["sinks"]["xml"]["mode"], "block");
    }

    // ---- [log] (schema 2 log contract) ------------------------------------

    #[test]
    fn log_defaults_preserve_file_then_stderr() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.log, LogConfig::default());
        assert_eq!(c.log.destination(), LogDestination::File);
        assert_eq!(c.log.facility(), SyslogFacility::Local0);
        assert_eq!(c.log.ident(), "howdah");
        assert_eq!(c.log.exec, None);
        assert_eq!(c.log.exec_rate_limit(), 10);
        // Unset keys do not appear when the config is serialized (the config
        // editor's view of an empty file is unchanged).
        let j = serde_json::to_value(&c).unwrap();
        assert_eq!(j["log"], serde_json::json!({ "path": null }));
    }

    #[test]
    fn log_table_parses_every_key() {
        let c = Config::from_toml(
            "[log]\npath = \"/var/log/howdah/events.log\"\ndestination = \"syslog\"\n\
             syslog_facility = \"local3\"\nsyslog_ident = \"howdah-shop\"\n\
             exec = \"/usr/local/bin/howdah-hook\"\nexec_rate_limit = 3",
        )
        .unwrap();
        assert_eq!(c.log.path.as_deref(), Some("/var/log/howdah/events.log"));
        assert_eq!(c.log.destination(), LogDestination::Syslog);
        assert_eq!(c.log.facility(), SyslogFacility::Local3);
        assert_eq!(c.log.ident(), "howdah-shop");
        assert_eq!(c.log.exec.as_deref(), Some("/usr/local/bin/howdah-hook"));
        assert_eq!(c.log.exec_rate_limit(), 3);
        for (d, want) in [
            ("file", LogDestination::File),
            ("syslog", LogDestination::Syslog),
            ("stderr", LogDestination::Stderr),
        ] {
            let c = Config::from_toml(&format!("[log]\ndestination = \"{d}\"")).unwrap();
            assert_eq!(c.log.destination(), want);
        }
    }

    #[test]
    fn syslog_facility_codes() {
        for (name, code) in [
            ("user", 1),
            ("daemon", 3),
            ("auth", 4),
            ("authpriv", 10),
            ("local0", 16),
            ("local7", 23),
        ] {
            let c = Config::from_toml(&format!("[log]\nsyslog_facility = \"{name}\"")).unwrap();
            assert_eq!(c.log.facility().code(), code, "{name}");
        }
    }

    #[test]
    fn log_bad_values_rejected_with_the_key_named() {
        for (toml, key) in [
            ("[log]\ndestination = \"udp\"", "destination"),
            ("[log]\nsyslog_facility = \"kern\"", "syslog_facility"),
            ("[log]\nsyslog_facility = \"local8\"", "syslog_facility"),
            ("[log]\nsyslog_ident = \"\"", "syslog_ident"),
            ("[log]\nsyslog_ident = \"has space\"", "syslog_ident"),
            ("[log]\nsyslog_ident = \"a:b\"", "syslog_ident"),
            ("[log]\nsyslog_ident = \"a[1]\"", "syslog_ident"),
            ("[log]\nsyslog_ident = \"0123456789012345678901234567890123\"", "syslog_ident"),
            ("[log]\nexec = \"hook.sh\"", "exec"),
            ("[log]\nexec = \"./hook.sh\"", "exec"),
            ("[log]\nexec = \"\"", "exec"),
            ("[log]\nexec = \"/bin/hook\\nx\"", "exec"),
            ("[log]\nexec_rate_limit = 0", "exec_rate_limit"),
            ("[log]\nexec_rate_limit = 101", "exec_rate_limit"),
            ("[log]\nexec_rate_limit = -1", "exec_rate_limit"),
        ] {
            let e = Config::from_toml(toml).expect_err(toml);
            assert!(e.to_string().contains(key), "{toml}: {e}");
        }
    }

    #[test]
    fn log_unknown_key_still_rejected() {
        assert!(Config::from_toml("[log]\nexec_args = []").is_err());
        assert!(Config::from_toml("[log]\nfacility = \"local0\"").is_err());
    }

    // ---- oom_exit (the out-of-memory backstop toggle) -------------------------

    #[test]
    fn oom_exit_defaults_on_and_serializes() {
        let c = Config::safe_defaults();
        assert!(c.oom_exit);
        let j = serde_json::to_value(&c).unwrap();
        assert_eq!(j["oom_exit"], true);
        // Absent in the file -> default true.
        assert!(Config::from_toml("mode = \"block\"\n").unwrap().oom_exit);
    }

    #[test]
    fn oom_exit_parses_and_rejects_non_bool() {
        assert!(!Config::from_toml("oom_exit = false\n").unwrap().oom_exit);
        assert!(Config::from_toml("oom_exit = true\n").unwrap().oom_exit);
        assert!(Config::from_toml("oom_exit = \"no\"").is_err());
    }

    // ---- nested_request / aborted_include (the 1.10 lifecycle guards) ----------

    #[test]
    fn lifecycle_guards_default_on_and_serialize() {
        let c = Config::safe_defaults();
        assert!(c.nested_request && c.aborted_include);
        let j = serde_json::to_value(&c).unwrap();
        assert_eq!(j["nested_request"], true);
        assert_eq!(j["aborted_include"], true);
        // Absent in the file -> default true.
        let d = Config::from_toml("mode = \"block\"\n").unwrap();
        assert!(d.nested_request && d.aborted_include);
    }

    #[test]
    fn lifecycle_guards_parse_and_reject_non_bool() {
        let n = Config::from_toml("nested_request = false\n").unwrap();
        assert!(!n.nested_request && n.aborted_include);
        let a = Config::from_toml("aborted_include = false\n").unwrap();
        assert!(a.nested_request && !a.aborted_include);
        assert!(Config::from_toml("nested_request = \"no\"").is_err());
        assert!(Config::from_toml("aborted_include = \"no\"").is_err());
    }

    #[test]
    fn no_new_privs_is_off_by_default_and_parses() {
        assert!(!Config::safe_defaults().no_new_privs);
        assert!(!Config::from_toml("mode = \"block\"\n").unwrap().no_new_privs);
        assert!(Config::from_toml("no_new_privs = true\n").unwrap().no_new_privs);
        assert!(Config::from_toml("no_new_privs = \"yes\"").is_err());
        // An invalid file leaves it off, whatever the file asked for.
        assert!(!Config::load(b"no_new_privs = true\nno_such_key = 1\n").config.no_new_privs);
    }

    // ---- [body_gate] --------------------------------------------------------

    #[test]
    fn body_gate_defaults_to_off_with_no_paths() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.body_gate.mode, GateMode::Off);
        assert!(c.body_gate.multipart_paths.is_empty());
        assert_eq!(c.body_gate, Config::safe_defaults().body_gate);
        let j = serde_json::to_value(&c).unwrap();
        assert_eq!(j["body_gate"], serde_json::json!({"mode": "off", "multipart_paths": []}));
    }

    #[test]
    fn body_gate_parses_and_block_may_list_nothing() {
        let c = Config::from_toml("[body_gate]\nmode = \"block\"\n").unwrap();
        assert_eq!(c.body_gate.mode, GateMode::Block);
        assert!(c.body_gate.multipart_paths.is_empty());
        let c = Config::from_toml("[body_gate]\nmode = \"observe\"\nmultipart_paths = ['/up', '/files/*/add']\n").unwrap();
        assert_eq!(c.body_gate.mode, GateMode::Observe);
        assert_eq!(c.body_gate.multipart_paths, ["/up", "/files/*/add"]);
    }

    #[test]
    fn body_gate_rejects_bad_globs_and_modes() {
        for bad in ["'up'", "\"/a\\nb\"", "''"] {
            let e = Config::from_toml(&format!("[body_gate]\nmultipart_paths = [{bad}]\n")).unwrap_err();
            assert!(e.to_string().contains("body_gate.multipart_paths"), "{bad}: {e}");
        }
        assert!(Config::from_toml("[body_gate]\nmode = \"detect\"\n").is_err());
        assert!(Config::from_toml("[body_gate]\npaths = []\n").is_err());
    }

    #[test]
    fn body_gate_rejects_entries_no_request_can_match() {
        // TOML basic strings.
        for bad in [r"/a%20b", r"/a\\b", "//a", "/a//b", "/a/./b", "/a/..", "/a#b", r"/a\tb", r"/a\u007fb"] {
            let t = format!("[body_gate]\nmultipart_paths = [\"{bad}\"]\n");
            let e = Config::from_toml(&t).unwrap_err();
            assert!(e.to_string().contains("body_gate.multipart_paths"), "{bad:?}: {e}");
        }
        // `?` and `*` are the glob's wildcards, so they stay.
        let ok = "[body_gate]\nmultipart_paths = ['/', '/up/', '/v?/up', '/a/*/b', '/a/**', '/a/..hidden']\n";
        assert!(Config::from_toml(ok).is_ok());
    }

    #[test]
    fn body_gate_is_not_set_through_rules_or_exceptions() {
        for mode in ["off", "detect", "block"] {
            let e = Config::from_toml(&format!("[rules]\nmultipart_not_allowed = \"{mode}\"\n")).unwrap_err();
            assert!(e.to_string().contains("[body_gate] mode"), "{e}");
        }
        for rule in ["multipart_not_allowed", "limits.multipart_not_allowed"] {
            let t = format!("[[exceptions]]\nrule = \"{rule}\"\nuri_prefix = \"/up\"\nreason = \"r\"\n");
            let e = Config::from_toml(&t).unwrap_err();
            assert!(e.to_string().contains("multipart_paths"), "{e}");
        }
    }

    // ---- [sinks] observe ----------------------------------------------------

    #[test]
    fn sinks_observe_defaults_off_and_arms_the_include_hook_like_a_list() {
        let d = Config::from_toml("").unwrap();
        assert!(!d.sinks.observe && !d.sinks.observes(d.mode));
        assert_eq!(serde_json::to_value(&d).unwrap()["sinks"]["observe"], false);
        // Default: the firewall alone picks the compile swap (JIT stays on).
        assert_eq!(d.sinks.include_eval_hook_plan(d.mode, false), Some((SinkHook::Compile, HookReason::IncludeFirewall)));
        // Observing include with an empty list picks what a list would pick.
        let o = Config::from_toml("[sinks]\nobserve = true").unwrap();
        assert!(o.sinks.observes(o.mode));
        assert_eq!(o.sinks.include_eval_hook_plan(o.mode, false), Some((SinkHook::Opcode, HookReason::IncludeAllowPaths)));
        // ... unless the include allowlist check itself is off.
        let off = Config::from_toml("[sinks]\nobserve = true\n[sinks.include]\nmode = \"off\"").unwrap();
        assert_eq!(off.sinks.include_eval_hook_plan(off.mode, false), Some((SinkHook::Compile, HookReason::IncludeFirewall)));
        // Layer 3 off: observe is not in force.
        let dis = Config::from_toml("[sinks]\nobserve = true\nenabled = false").unwrap();
        assert!(dis.sinks.observe && !dis.sinks.observes(dis.mode));
    }

    // ---- recycle_on_fatal / recycle_observe (the §4.7 recycle facet) ----------

    #[test]
    fn recycle_keys_default_off_and_serialize() {
        let c = Config::safe_defaults();
        assert!(!c.recycle_on_fatal, "recycle facet is off by default");
        assert!(!c.recycle_observe, "enforce (not observe) by default");
        let j = serde_json::to_value(&c).unwrap();
        assert_eq!(j["recycle_on_fatal"], false);
        assert_eq!(j["recycle_observe"], false);
        // Absent in the file -> defaults.
        let d = Config::from_toml("mode = \"block\"\n").unwrap();
        assert!(!d.recycle_on_fatal && !d.recycle_observe);
    }

    #[test]
    fn recycle_keys_parse_and_reject_non_bool() {
        assert!(Config::from_toml("recycle_on_fatal = true\n").unwrap().recycle_on_fatal);
        assert!(Config::from_toml("recycle_on_fatal = true\nrecycle_observe = true\n").unwrap().recycle_observe);
        assert!(!Config::from_toml("recycle_on_fatal = false\n").unwrap().recycle_on_fatal);
        assert!(Config::from_toml("recycle_on_fatal = \"yes\"").is_err());
        assert!(Config::from_toml("recycle_observe = 1").is_err());
    }

    // ---- [[exceptions]] -------------------------------------------------------

    #[test]
    fn exceptions_default_empty_and_log_off() {
        let c = Config::from_toml("").unwrap();
        assert!(c.exceptions.is_empty());
        assert!(!c.exceptions_log);
        let j = serde_json::to_value(&c).unwrap();
        assert_eq!(j["exceptions"], serde_json::json!([]));
        assert_eq!(j["exceptions_log"], false);
    }

    #[test]
    fn exceptions_parse_and_serialize_verbatim() {
        let c = Config::from_toml(
            "exceptions_log = true\n\
             [[exceptions]]\nrule = \"sinks.command_exec\"\nscript = \"/var/www/cron.php\"\nreason = \"cron mailer\"\n\
             [[exceptions]]\nrule = \"inspect.sql_injection\"\nparam = \"content\"\nuri_prefix = \"/wp-admin/\"\nclient_cidr = \"10.0.0.0/8\"\nreason = \"editors\"\n",
        )
        .unwrap();
        assert!(c.exceptions_log);
        assert_eq!(c.exceptions.len(), 2);
        assert_eq!(c.exceptions[0].rule.as_deref(), Some("sinks.command_exec"));
        assert_eq!(c.exceptions[1].client_cidr.as_deref(), Some("10.0.0.0/8"));
        // Unset facets are omitted from the canonical JSON the editor reads.
        let j = serde_json::to_value(&c).unwrap();
        assert_eq!(
            j["exceptions"][0],
            serde_json::json!({ "rule": "sinks.command_exec", "script": "/var/www/cron.php", "reason": "cron mailer" })
        );
    }

    #[test]
    fn exceptions_errors_name_index_and_key() {
        let e = Config::from_toml("[[exceptions]]\nrule = \"max_parts\"\nuri_prefix = \"/\"\nreason = \"x\"").unwrap_err();
        assert!(e.to_string().contains("exceptions[0].rule"), "{e}");
        assert!(e.to_string().contains("Critical"), "{e}");
        let e = Config::from_toml(
            "[[exceptions]]\nrule = \"command_exec\"\nscript = \"/a.php\"\nreason = \"ok\"\n[[exceptions]]\nrule = \"eval\"\nscript = \"/b.php\"",
        )
        .unwrap_err();
        assert!(e.to_string().contains("exceptions[1].reason"), "{e}");
        let e = Config::from_toml("[[exceptions]]\nrule = \"sql_injection\"\nscript = \"/a.php\"\nreason = \"x\"").unwrap_err();
        assert!(e.to_string().contains("exceptions[0].script") && e.to_string().contains("uri_prefix"), "{e}");
        assert!(Config::from_toml("[[exceptions]]\nrule = \"eval\"\nscript = \"/a.php\"\nbogus = 1\nreason = \"x\"").is_err());
        assert!(Config::from_toml("exceptions_log = \"yes\"").is_err());
    }

    #[test]
    fn exceptions_report_counts() {
        assert_eq!(Config::exceptions_report("mode = \"detect\""), Some((0, 0)));
        let t = "[[exceptions]]\nrule = \"command_exec\"\nscript = \"/a.php\"\nreason = \"x\"\n[[exceptions]]\nrule = \"max_parts\"\nuri_prefix = \"/\"\nreason = \"x\"\n";
        assert_eq!(Config::exceptions_report(t), Some((1, 1)));
        assert!(Config::from_toml(t).is_err());
    }
}
