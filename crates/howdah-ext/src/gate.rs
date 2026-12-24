//! The body gate (`[body_gate]`, design:
//! `docs/superpowers/specs/2026-12-23-howdah-1.10-engine-guards-design.md`, §4):
//! refuse a multipart body before PHP parses it when its path is not on the
//! operator's list, or in observe mode log the path so it can be listed.
//!
//! The C half (`howdah_gate_arm`, request_hook.c) calls [`refuse`] at the moment
//! PHP would start parsing. A refusal is latched like any other input block:
//! `module::startup_verdict` writes its line and sends the 403 at the end of
//! RINIT, and the script does not run.

use std::ffi::{c_char, c_int, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use howdah_core::ffi as core;
use howdah_sys as sys;

use crate::{input_filter, lifecycle, module, response};

// The codes of `howdah_body_gate_mode`; `howdah_body_gate_check` answers with the
// same ones for a path that is not listed.
const OBSERVE: c_int = 1;
const BLOCK: c_int = 2;

// Process-global, never touched concurrently (NTS).
static mut ON: bool = false;
/// Observe mode: this request sent multipart to an unlisted path, and this is
/// what the client asked for. Kept from the check, because the script can change
/// the server's variables before the request ends.
static mut PENDING: Option<Vec<u8>> = None;

/// Read the gate's mode, once at MINIT. Returns the phpinfo text.
///
/// # Safety
/// Single-threaded module startup; `module::CTX` is set.
pub(crate) unsafe fn init() -> String {
    let mode = core::howdah_body_gate_mode(module::CTX);
    ON = mode != 0;
    match mode {
        OBSERVE => "observe".to_string(),
        BLOCK => format!("block, {} path(s)", core::howdah_body_gate_path_count(module::CTX)),
        _ => "off".to_string(),
    }
}

/// Whether `[body_gate]` is observing or blocking.
///
/// # Safety
/// Single-threaded (NTS); after [`init`].
pub(crate) unsafe fn on() -> bool {
    ON
}

/// Gate this request's body if it is multipart. Opens nothing in the core: most
/// requests have no multipart body.
///
/// # Safety
/// Called by PHP during request startup (NTS), after the nested-request check.
pub(crate) unsafe fn arm() {
    if ON {
        // PHP's built-in server can skip the end of a request that failed to start.
        reset();
        sys::howdah_gate_arm(refuse);
    }
}

/// PHP is about to parse a multipart body: 1 to stop it. A panic lets it parse.
unsafe extern "C" fn refuse() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        // First: opening the core request resets its verdict.
        module::maybe_begin();
        let uri = request_uri().unwrap_or_default();
        match core::howdah_body_gate_check(module::CTX, uri.as_ptr() as *const c_char, uri.len()) {
            BLOCK => {
                input_filter::INPUT_BLOCKED = true;
                1
            }
            OBSERVE => {
                // Without the client's path there is nothing to propose: the
                // script path would be /index.php, which opens every route.
                *ptr::addr_of_mut!(PENDING) = client_uri();
                0
            }
            _ => 0,
        }
    }))
    .unwrap_or(0)
}

/// RSHUTDOWN of a request Howdah did not refuse: propose its path, unless the
/// answer was an error.
///
/// # Safety
/// Called during request shutdown (NTS), before the request's state is cleared.
pub(crate) unsafe fn propose() {
    let Some(uri) = (*ptr::addr_of_mut!(PENDING)).take() else {
        return;
    };
    // PHP leaves the code at 0 when nothing set it, and then sends 200.
    if (*ptr::addr_of!(sys::sapi_globals)).sapi_headers.http_response_code >= 400 {
        return;
    }
    let p = core::howdah_body_gate_propose(module::CTX, uri.as_ptr() as *const c_char, uri.len());
    if !p.is_null() {
        let line = CStr::from_ptr(p).to_string_lossy().into_owned();
        core::howdah_free_str(p);
        response::write_log_line(&line);
    }
}

/// The request is over, or is being refused: nothing to propose.
///
/// # Safety
/// Single-threaded (NTS) request teardown.
pub(crate) unsafe fn reset() {
    *ptr::addr_of_mut!(PENDING) = None;
}

/// The URI the client asked for, query string included; the script's path if the
/// server does not pass `REQUEST_URI`.
///
/// # Safety
/// Called during an active request (NTS).
pub(crate) unsafe fn request_uri() -> Option<Vec<u8>> {
    client_uri().or_else(|| sapi_request_uri())
}

/// `REQUEST_URI`. PHP's built-in server passes no variables, but there
/// `request_info.request_uri` is what the client sent. Elsewhere that is the script.
unsafe fn client_uri() -> Option<Vec<u8>> {
    match lifecycle::server_var(b"REQUEST_URI\0") {
        Some(uri) => Some(uri.to_vec()),
        None if module::sapi_name() == "cli-server" => sapi_request_uri(),
        None => None,
    }
}

unsafe fn sapi_request_uri() -> Option<Vec<u8>> {
    let p = (*ptr::addr_of!(sys::sapi_globals)).request_info.request_uri;
    (!p.is_null()).then(|| CStr::from_ptr(p).to_bytes().to_vec())
}
