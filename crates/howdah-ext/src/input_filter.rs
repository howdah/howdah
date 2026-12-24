//! The chained `sapi_module.input_filter` — the input-shape half of Layer 1.
//!
//! PHP calls `sapi_module.input_filter` once per request *variable* (GET, POST,
//! COOKIE, and also `$_SERVER`/`PARSE_SERVER`) as it registers the superglobals,
//! BEFORE `RINIT`. We chain it exactly like `rfc1867.rs` chains the multipart
//! callback: at MINIT we save whatever filter is installed and put ours above
//! it; ours counts the variable through the core's input-shape limits, then
//! ALWAYS calls the saved prior filter and returns ITS verdict — so PHP's own
//! filtering and any other extension's filter keep working unchanged.
//!
//! The ONE exception: once the core says Block (too many vars / nesting / key
//! length), we drop that variable (return 0 without chaining) to bound the hash
//! table the parser is building, and latch the block (`INPUT_BLOCKED`). We do
//! NOT `zend_bailout` from here: the filter runs mid-parse, before RINIT, where
//! a longjmp is unsafe; the var-drop is the actual DoS mitigation. The latch is
//! read at the end of RINIT (`module::deliver_startup_refusal`): `$_GET`,
//! `$_POST` and `$_COOKIE` are built during `php_request_startup`, so a block
//! they latch (Layer 1 counts or an armed Layer 2 class) is refused before the
//! script runs. Only a block first seen after RINIT (a `$_SERVER` built lazily
//! by the script) falls through to the post-hoc response at RSHUTDOWN.
//!
//! Panic discipline mirrors `rfc1867::callback`: our processing runs inside
//! `catch_unwind`; on a panic we do NOT drop/suppress — we chain the prior
//! filter and return its verdict (fail-open). A glue bug must never unwind into
//! PHP and must never silently eat a variable.

use std::ffi::{c_char, c_int, c_uint, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use howdah_core::charset::Charset;
use howdah_core::config::CharsetSetting;
use howdah_core::ffi as core;
use howdah_sys as sys;

use crate::{gate, module};

// --- per-generation signature pieces (Task-1 spike) --------------------------
//
// `input_filter` return type is `unsigned int` on every generation. Two params
// shift across generations; both are resolved here so the handler's fn-pointer
// type matches `sys::sapi_module_struct.input_filter` exactly:
//   * `val_len` / `new_val_len`: `unsigned int` before PHP 7.0, `size_t` from
//     7.0 — this tracks the `phpN` feature cleanly (php5 vs php7/php8).
//   * `var`: `char *` before PHP 8.0, `const char *` from 8.0 — this boundary
//     splits 7.x from 8.x, so it is gated on the build-script cfg
//     `howdah_input_filter_const` (set from `php-config --vernum`), not a feature.

#[cfg(feature = "php5")]
type ValLen = c_uint;
#[cfg(not(feature = "php5"))]
type ValLen = usize; // size_t on 7.0+

#[cfg(howdah_input_filter_const)]
type VarPtr = *const c_char; // PHP 8.0+
#[cfg(not(howdah_input_filter_const))]
type VarPtr = *mut c_char; // < 8.0

/// The exact type of `sapi_module.input_filter` for this generation; the glue
/// stores the prior filter as this so the save/install/restore all type-check.
pub(crate) type InputFilter =
    Option<unsafe extern "C" fn(c_int, VarPtr, *mut *mut c_char, ValLen, *mut ValLen) -> c_uint>;

// Per-request latch (NTS: one request at a time per worker). Set when the core
// returns Block for an input variable; read and cleared by RSHUTDOWN.
pub(crate) static mut INPUT_BLOCKED: bool = false;

/// Is ours the filter PHP calls?
///
/// # Safety
/// Single-threaded (NTS).
pub(crate) unsafe fn installed() -> bool {
    let ours: InputFilter = Some(filter);
    let current = (*ptr::addr_of!(sys::sapi_module)).input_filter;
    current.map(|f| f as usize) == ours.map(|f| f as usize)
}

/// The next variable is [`replaced`]'s made-up one.
static mut PROBING: bool = false;

/// Did another extension put its own input filter in place of ours, without
/// calling ours? One that is installed above ours and chains is fine, so a filter
/// that is not ours is tried out.
///
/// # Safety
/// Called during an active request (NTS); after MINIT.
pub(crate) unsafe fn replaced() -> bool {
    if installed() {
        return false;
    }
    PROBING = true;
    sys::howdah_probe_input_filter();
    std::mem::replace(&mut *ptr::addr_of_mut!(PROBING), false)
}

/// Installed as `sapi_module.input_filter` by MINIT (saving the prior into
/// [`module::PRIOR_INPUT_FILTER`]).
///
/// # Safety
/// Invoked by PHP's variable registration; `val`/`new_val_len` are valid for
/// the call, `var` is a NUL-terminated variable name (or NULL).
pub(crate) unsafe extern "C" fn filter(
    arg: c_int,
    var: VarPtr,
    val: *mut *mut c_char,
    val_len: ValLen,
    new_val_len: *mut ValLen,
) -> c_uint {
    // Our own processing is fully panic-guarded: a glue bug must never unwind
    // into PHP (carry-forward #4). On panic we do NOT drop — we fall through to
    // chaining the prior filter (fail-open), exactly like rfc1867::callback.
    //
    // Layer-2 value scanning runs in its OWN guard, after Layer 1's `process`
    // result is captured: a scan panic means "no scan" and can never flip
    // Layer 1's drop verdict.
    let mut drop_var = false;
    if *ptr::addr_of!(PROBING) {
        PROBING = false; // reached; the variable is not the client's
    } else {
        drop_var = catch_unwind(AssertUnwindSafe(|| process(arg, var, val, val_len))).unwrap_or(false);
        let _ = catch_unwind(AssertUnwindSafe(|| inspect_value(arg, var, val, val_len)));
    }

    if drop_var {
        // The core decided Block: drop THIS variable (return 0, do not chain) to
        // bound the hash table. The block response + log is emitted at RSHUTDOWN.
        return 0;
    }

    // Always chain the prior filter and return ITS verdict.
    match *ptr::addr_of!(module::PRIOR_INPUT_FILTER) {
        Some(prior) => prior(arg, var, val, val_len, new_val_len),
        None => {
            // No prior filter: accept the value unchanged (the SAPI contract for
            // a NULL filter — keep the length, return "keep this variable").
            if !new_val_len.is_null() {
                *new_val_len = val_len;
            }
            1
        }
    }
}

/// Begin the request (idempotent), then feed the variable into the core:
///   * `PARSE_SERVER` `HTTP_*` entries ARE the request headers PHP exposes in
///     `$_SERVER`; feed each one's name/value lengths to the core's header
///     count/size limits (regardless of MULTIPART — headers apply to every
///     request). We never drop a `$_SERVER` entry (returning 0 for one could
///     break the script); a header-limit Block is latched for the RSHUTDOWN
///     response and the chain's own verdict is returned.
///   * GET/POST/COOKIE names are fed to the input-shape limits.
/// Returns true only when a GET/POST/COOKIE variable must be dropped (the core
/// returned Block); always false for `PARSE_SERVER` and any other `arg`.
unsafe fn process(arg: c_int, var: VarPtr, val: *mut *mut c_char, val_len: ValLen) -> bool {
    // Whichever hook fires first in a request begins the core request; the rest
    // skip. The input_filter fires before RINIT, so this may be the first.
    module::maybe_begin();

    // Request headers: PHP routes the `HTTP_*` `$_SERVER` entries through
    // PARSE_SERVER. Feed their lengths to the core; non-HTTP_ $_SERVER entries
    // (SCRIPT_NAME, SERVER_PORT, ...) are not headers and are ignored. Never
    // drop one — just latch a block for the RSHUTDOWN response.
    if arg == sys::PARSE_SERVER as c_int {
        let (name, name_len) = var_name(var);
        if is_http_header(name, name_len) {
            let action = core::howdah_request_header(module::CTX, name_len, val_len as usize);
            if action == core::HOWDAH_BLOCK {
                INPUT_BLOCKED = true;
            }
        } else if is_remote_addr(name, name_len) {
            // The built-in server has no `sapi_getenv`, so `maybe_begin` could
            // not learn the client IP there; the `$_SERVER` variable is the
            // same string on every SAPI. The core keeps a non-empty IP it has.
            let vptr = if val.is_null() { ptr::null() } else { *val as *const c_char };
            if !vptr.is_null() {
                core::howdah_request_client_ip(module::CTX, vptr, val_len as usize);
            }
        }
        return false;
    }

    // Count GET/POST/COOKIE through the input-shape limits. On a multipart
    // request the POST variables ARE the multipart fields (already counted by
    // the part limits via the rfc1867 path), so skip PARSE_POST there to avoid
    // double-counting and to preserve 0.1's `max_parts` attribution; GET and
    // COOKIE are still counted. PARSE_SERVER was handled above; any other `arg`
    // is ignored here.
    let counted = arg == sys::PARSE_GET as c_int
        || arg == sys::PARSE_COOKIE as c_int
        || (arg == sys::PARSE_POST as c_int && !*ptr::addr_of!(module::MULTIPART));
    if !counted {
        return false;
    }

    let (name, name_len) = var_name(var);
    let action = core::howdah_input_var(module::CTX, name, name_len);
    if action == core::HOWDAH_BLOCK {
        INPUT_BLOCKED = true;
        return true;
    }
    false
}

/// Map a filter `arg` + variable name to the Layer-2 scan source (a
/// `HOWDAH_SRC_*` code), or `None` when the value is not scanned. POST includes
/// multipart fields (the multipart skip is Layer 1's count path only). For
/// `PARSE_SERVER` only the request path (`REQUEST_URI`, `PATH_INFO`) is scanned.
/// `HTTP_*` request headers are handed over as `HOWDAH_SRC_HEADER`, which the
/// core remembers for input-to-sink correlation and never scans; every other
/// `$_SERVER` key is skipped.
fn source_for(arg: c_int, name: &[u8]) -> Option<i32> {
    if arg == sys::PARSE_GET as c_int {
        Some(core::HOWDAH_SRC_GET)
    } else if arg == sys::PARSE_POST as c_int {
        Some(core::HOWDAH_SRC_POST)
    } else if arg == sys::PARSE_COOKIE as c_int {
        Some(core::HOWDAH_SRC_COOKIE)
    } else if arg == sys::PARSE_SERVER as c_int && (name == b"REQUEST_URI" || name == b"PATH_INFO")
    {
        Some(core::HOWDAH_SRC_PATH)
    } else if arg == sys::PARSE_SERVER as c_int && name.starts_with(b"HTTP_") {
        Some(core::HOWDAH_SRC_HEADER)
    } else {
        None
    }
}

/// Layer-2: scan the decoded value (binary-safe, `*val` for `val_len` bytes) on
/// its own path, independent of Layer 1's counting. A core Block latches the
/// request-end 403 via `INPUT_BLOCKED`; the variable is NEVER dropped here.
unsafe fn inspect_value(arg: c_int, var: VarPtr, val: *mut *mut c_char, val_len: ValLen) {
    let (name, name_len) = var_name(var);
    let name_bytes: &[u8] = if name.is_null() {
        &[]
    } else {
        std::slice::from_raw_parts(name as *const u8, name_len)
    };
    let Some(source) = source_for(arg, name_bytes) else {
        return;
    };
    module::maybe_begin();
    let vptr: *const c_char = if val.is_null() { ptr::null() } else { *val as *const c_char };
    let vlen = if vptr.is_null() { 0 } else { val_len as usize };
    let action = core::howdah_inspect_value(module::CTX, source, name, name_len, vptr, vlen);
    if action == core::HOWDAH_BLOCK {
        INPUT_BLOCKED = true;
    }
}

/// The raw query string the SAPI reports for this request, or `None` when there
/// is none (the CLI, a request with no `?`). `request_info.query_string` is the
/// exact string php-cgi would receive as `QUERY_STRING`: set by the SAPI before
/// `php_request_startup`, so it is valid in every hook, and independent of
/// `$_SERVER` (which `auto_globals_jit` may never build).
unsafe fn raw_query_string<'a>() -> Option<&'a [u8]> {
    let qs = (*ptr::addr_of!(sys::sapi_globals)).request_info.query_string;
    if qs.is_null() {
        return None;
    }
    let bytes = CStr::from_ptr(qs).to_bytes();
    if bytes.is_empty() {
        None
    } else {
        Some(bytes)
    }
}

/// True when this request has a non-empty query string; RINIT uses it to make
/// sure the core request has begun (and so run [`inspect_query_string`]) even
/// when the query produced no input variable.
pub(crate) unsafe fn has_query_string() -> bool {
    raw_query_string().is_some()
}

/// Layer 2, php-cgi argument injection (CVE-2012-1823, CVE-2024-4577): hand the
/// raw query string to the core, once per request, right after the core request
/// begins (`module::maybe_begin`). The query is the one input Layer 2 reads
/// outside the per-variable filter: the filter sees the decoded variables, and
/// the attack is precisely a query that is NOT variables (no `=`), so the raw
/// string is what has to be judged. A core Block latches `INPUT_BLOCKED`, the
/// same latch the per-variable checks use, so the request is refused at the
/// end of RINIT before the script runs (clean 403, worker survives). The query
/// is scanned in the core and never logged.
///
/// Fail-open: a null context or an empty query is a no-op, and the whole call
/// runs under `catch_unwind` at the call site.
pub(crate) unsafe fn inspect_query_string() {
    if module::CTX.is_null() {
        return;
    }
    let Some(q) = raw_query_string() else {
        return;
    };
    const NAME: &[u8] = b"QUERY_STRING";
    let action = core::howdah_inspect_value(
        module::CTX,
        core::HOWDAH_SRC_QUERY,
        NAME.as_ptr() as *const c_char,
        NAME.len(),
        q.as_ptr() as *const c_char,
        q.len(),
    );
    if action == core::HOWDAH_BLOCK {
        INPUT_BLOCKED = true;
    }
}

/// Whether `input_encoding` is on, read once at MINIT.
static mut ENCODING_ON: bool = false;

/// # Safety
/// Single-threaded module startup; `module::CTX` is set.
pub(crate) unsafe fn init_encoding() {
    ENCODING_ON = core::howdah_encoding_charset(module::CTX).is_some();
}

/// The phpinfo text of `input_encoding`: what values are checked against now.
///
/// # Safety
/// Called while PHP's ini is readable (phpinfo).
pub(crate) unsafe fn describe_encoding() -> String {
    let Some(setting) = core::howdah_encoding_charset(module::CTX) else {
        return "off".to_string();
    };
    if setting == CharsetSetting::SingleByte {
        return "NUL bytes only (single-byte)".to_string();
    }
    let default = module::ini_string(b"default_charset\0").unwrap_or_default();
    match setting.resolve(default.as_bytes()) {
        Charset::Other => format!("NUL bytes only (charset {default})"),
        known => known.label().to_string(),
    }
}

/// The request URI, if `input_encoding` is on and the path could be bad text:
/// only a percent-encoded or non-ASCII byte can make it so.
unsafe fn uri_to_check() -> Option<Vec<u8>> {
    if !ENCODING_ON {
        return None;
    }
    gate::request_uri().filter(|uri| path_may_be_bad(uri))
}

fn path_may_be_bad(uri: &[u8]) -> bool {
    uri.iter().take_while(|&&b| b != b'?').any(|&b| b == b'%' || !b.is_ascii())
}

/// True when this request's path needs [`begin_encoding`]; RINIT uses it as it
/// does [`has_query_string`], for a request that carries no variable.
///
/// # Safety
/// Called during an active request (NTS).
pub(crate) unsafe fn has_path_to_check() -> bool {
    uri_to_check().is_some()
}

/// `input_encoding`, once per request right after the core request begins: tell
/// the core the site's charset, before the first variable, and check the path.
/// The variables are checked in [`inspect_value`].
///
/// # Safety
/// Called from `module::maybe_begin`; `module::CTX` is live.
pub(crate) unsafe fn begin_encoding() {
    if !ENCODING_ON {
        return;
    }
    let charset = module::ini_string(b"default_charset\0").unwrap_or_default();
    core::howdah_set_default_charset(module::CTX, charset.as_ptr() as *const c_char, charset.len());
    if let Some(uri) = uri_to_check() {
        core::howdah_inspect_path_encoding(module::CTX, uri.as_ptr() as *const c_char, uri.len());
    }
}

/// This request's `input_encoding` line, if any.
///
/// # Safety
/// Called during request shutdown (NTS); `module::CTX` NULL or live.
pub(crate) unsafe fn take_encoding_line() -> Option<String> {
    let p = core::howdah_take_encoding_log_line(module::CTX);
    if p.is_null() {
        return None;
    }
    let line = CStr::from_ptr(p).to_string_lossy().into_owned();
    core::howdah_free_str(p);
    Some(line)
}

/// True when a `PARSE_SERVER` variable name is an `HTTP_*` request header (the
/// prefix PHP uses for every client-supplied header in `$_SERVER`).
unsafe fn is_http_header(name: *const c_char, name_len: usize) -> bool {
    const PREFIX: &[u8] = b"HTTP_";
    if name.is_null() || name_len < PREFIX.len() {
        return false;
    }
    std::slice::from_raw_parts(name as *const u8, PREFIX.len()) == PREFIX
}

/// True when a `PARSE_SERVER` variable name is exactly `REMOTE_ADDR`.
unsafe fn is_remote_addr(name: *const c_char, name_len: usize) -> bool {
    const KEY: &[u8] = b"REMOTE_ADDR";
    !name.is_null()
        && name_len == KEY.len()
        && std::slice::from_raw_parts(name as *const u8, name_len) == KEY
}

/// The variable name as a `(ptr, len)` pair for the core (the name is inspected
/// by length, never logged). NULL names become the empty name.
unsafe fn var_name(var: VarPtr) -> (*const c_char, usize) {
    if var.is_null() {
        return (ptr::null(), 0);
    }
    let p = var as *const c_char;
    (p, CStr::from_ptr(p).to_bytes().len())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GET: c_int = sys::PARSE_GET as c_int;
    const POST: c_int = sys::PARSE_POST as c_int;
    const COOKIE: c_int = sys::PARSE_COOKIE as c_int;
    const SERVER: c_int = sys::PARSE_SERVER as c_int;

    #[test]
    fn get_post_cookie_map_to_their_source() {
        assert_eq!(source_for(GET, b"q"), Some(core::HOWDAH_SRC_GET));
        assert_eq!(source_for(POST, b"q"), Some(core::HOWDAH_SRC_POST));
        assert_eq!(source_for(COOKIE, b"q"), Some(core::HOWDAH_SRC_COOKIE));
    }

    #[test]
    fn server_path_names_only() {
        assert_eq!(source_for(SERVER, b"REQUEST_URI"), Some(core::HOWDAH_SRC_PATH));
        assert_eq!(source_for(SERVER, b"PATH_INFO"), Some(core::HOWDAH_SRC_PATH));
        assert_eq!(source_for(SERVER, b"SCRIPT_NAME"), None);
        assert_eq!(source_for(SERVER, b"HTTP"), None);
        assert_eq!(source_for(SERVER, b"CONTENT_TYPE"), None);
        assert_eq!(source_for(SERVER, b"REQUEST_URI2"), None);
    }

    #[test]
    fn request_headers_are_correlation_only() {
        assert_eq!(source_for(SERVER, b"HTTP_HOST"), Some(core::HOWDAH_SRC_HEADER));
        assert_eq!(source_for(SERVER, b"HTTP_USER_AGENT"), Some(core::HOWDAH_SRC_HEADER));
        // Only `$_SERVER` carries headers: a GET variable named HTTP_X is a GET value.
        assert_eq!(source_for(GET, b"HTTP_X"), Some(core::HOWDAH_SRC_GET));
    }

    #[test]
    fn only_a_path_that_could_be_bad_text_is_checked() {
        for uri in [&b"/a%ff"[..], b"/caf\xe9", b"/%?x"] {
            assert!(path_may_be_bad(uri), "{uri:x?}");
        }
        for uri in [&b""[..], b"/index.php", b"/a?x=%ff", b"/a?\xe9"] {
            assert!(!path_may_be_bad(uri), "{uri:x?}");
        }
    }

    #[test]
    fn stray_arg_is_none() {
        assert_eq!(source_for(-1, b"REQUEST_URI"), None);
        assert_eq!(source_for(99, b"q"), None);
    }
}

/// Layer 2, FPM status-page HTML injection (CVE-2026-129292), once per request
/// at RINIT. php-fpm copies the request method, authenticated user and script
/// filename into its scoreboard in `fpm_request_info()`, BEFORE
/// `php_request_startup()`, so no extension can stop the entry being planted;
/// this only LOGS (and, with `status_injection = "block"`, refuses the request,
/// which does NOT remove an entry already planted). On any other SAPI it is one
/// cheap string compare. The core request is begun only when a field actually
/// carries an HTML metacharacter, so clean traffic pays nothing more. The
/// values are classified in the core and never logged. Fail-open at the call
/// site (`catch_unwind`).
pub(crate) unsafe fn inspect_status_page_fields() {
    if module::CTX.is_null() || sys::howdah_sapi_is_fpm() != 1 {
        return;
    }
    let get = |p: *const c_char| -> Option<&'static [u8]> {
        if p.is_null() {
            None
        } else {
            Some(CStr::from_ptr(p).to_bytes())
        }
    };
    let user = get(sys::howdah_req_auth_user());
    let method = get(sys::howdah_req_method());
    let script = get(sys::howdah_req_script());
    if howdah_core::inspect::status_injection_fields(user, method, script) == 0 {
        return;
    }
    module::maybe_begin();
    let p = |o: Option<&[u8]>| o.map_or((ptr::null(), 0usize), |b| (b.as_ptr() as *const c_char, b.len()));
    let (up, ul) = p(user);
    let (mp, ml) = p(method);
    let (sp, sl) = p(script);
    if core::howdah_inspect_status(module::CTX, up, ul, mp, ml, sp, sl) == core::HOWDAH_BLOCK {
        INPUT_BLOCKED = true;
    }
}
