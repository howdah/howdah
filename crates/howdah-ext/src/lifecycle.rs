//! The 1.10 lifecycle guards (design:
//! `docs/superpowers/specs/2026-12-23-howdah-1.10-engine-guards-design.md`, §3):
//! what Howdah does at the start of every request, and how it ends a worker that
//! must not run any more PHP.
//!
//! `nested_request` (CVE-2026-151113): under mod_php, Apache can redirect
//! internally while PHP is reading a body or running a script. PHP then starts a
//! second request in the same process, and that request's shutdown frees memory
//! the first one still uses. The guard ends the worker before the second request
//! runs.
//!
//! `aborted_include` (CVE-2026-150630): when a script included with
//! `virtual()` is aborted, mod_php goes back to the outer script on a corrupted
//! VM stack. The guard ends the worker instead.

use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use howdah_core::log::LineMeta;
use howdah_core::rules::Action;
use howdah_core::RuleId;
use howdah_sys as sys;

use crate::oom_filter;

const WHILE_READING: &str =
    "worker ended: a PHP request started while another was reading its body (CVE-2026-151113)";
const WHILE_RUNNING: &str =
    "worker ended: a PHP request started while another was running (CVE-2026-151113)";

const ABORTED_INCLUDE: &str =
    "worker ended: a script included with virtual() was aborted (CVE-2026-150630)";

/// A copy of one request value, cut to `N` bytes. Fixed storage, because the
/// event is written when the request it names can no longer be read.
struct Field<const N: usize> {
    len: usize,
    bytes: [u8; N],
}

impl<const N: usize> Field<N> {
    const EMPTY: Self = Field { len: 0, bytes: [0; N] };

    fn set(&mut self, v: &[u8]) {
        self.len = v.len().min(N);
        self.bytes[..self.len].copy_from_slice(&v[..self.len]);
    }

    fn get(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

struct Outer {
    client_ip: Field<64>,
    method: Field<32>,
    uri: Field<512>,
}

// Process-global, never touched concurrently (NTS).
static mut MOD_PHP: bool = false;
static mut NESTED_ARMED: bool = false;
/// A request is between RINIT and `post_deactivate`.
static mut ACTIVE: bool = false;
/// [`begin`] has run for this request.
static mut STARTED: bool = false;
/// The request this worker is serving. Kept until the next one starts, because
/// PHP's late body drain can still start a nested request after
/// `post_deactivate`.
static mut OUTER: Outer = Outer { client_ip: Field::EMPTY, method: Field::EMPTY, uri: Field::EMPTY };

/// Set once at MINIT.
///
/// # Safety
/// Single-threaded module startup.
pub(crate) unsafe fn arm(mod_php: bool, nested_request: bool) {
    MOD_PHP = mod_php;
    NESTED_ARMED = nested_request;
}

/// Whether the nested-request guard is on: configured, and running under mod_php.
///
/// # Safety
/// Single-threaded (NTS); after [`arm`].
pub(crate) unsafe fn nested_guard_on() -> bool {
    NESTED_ARMED && MOD_PHP
}

/// Asked at the first RINIT: another extension replaced the request-start hook
/// (`sapi_register_input_filter()` does, without calling the previous one).
/// Judged by whether the hook ran, not by who is installed: another extension may
/// chain ours.
///
/// # Safety
/// Single-threaded (NTS).
pub(crate) unsafe fn hook_replaced() -> bool {
    sys::howdah_request_starts() == 0
}

/// The `sapi_module.input_filter_init` callback: a request is starting.
///
/// # Safety
/// Called by PHP during request startup (NTS).
pub(crate) unsafe extern "C" fn request_start() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // First, while OUTER and the temp-file table still belong to the request
        // this one started in.
        if nested_guard_on() {
            if sys::howdah_in_read_post() != 0 {
                end_worker(RuleId::NestedRequest, WHILE_READING);
            }
            if ACTIVE {
                end_worker(RuleId::NestedRequest, WHILE_RUNNING);
            }
        }
        begin();
        crate::gate::arm();
    }));
}

/// Before every body read. PHP reads the body of a POST that is not multipart
/// before `input_filter_init`, so for those this is the first sign of a new
/// request. The late drain of a finished request also reads with `STARTED` unset,
/// but PHP clears `sapi_started` only after it, even when the request failed to
/// start. The drain must change nothing: a request nested in it still needs the
/// finished request's values and temp files. A read inside another read is a
/// nested request's: `request_start` deals with that one.
///
/// # Safety
/// Called by PHP's body reader (NTS).
pub(crate) unsafe extern "C" fn before_read() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if sys::howdah_in_read_post() == 0 && sys::howdah_sapi_started() == 0 {
            begin();
        }
    }));
}

/// Once per request, before anything can end the worker: forget the previous
/// request's temp files and remember who sent this one.
unsafe fn begin() {
    if STARTED {
        return;
    }
    STARTED = true;
    sys::howdah_temp_clear();
    if MOD_PHP {
        copy_request();
    }
}

/// RINIT: the request's script is about to run. `begin` has normally run by now.
/// It has not if another extension replaced the request-start hook and this
/// request had no body to read, so there is no upload of its own to forget.
///
/// # Safety
/// Single-threaded (NTS) request startup.
pub(crate) unsafe fn request_active() {
    let _ = catch_unwind(AssertUnwindSafe(|| begin()));
    ACTIVE = true;
}

/// `post_deactivate`: the request is over. PHP runs this even after a failed
/// startup or a bailout, so no flag can leak into the next request.
///
/// # Safety
/// Single-threaded (NTS) request teardown.
pub(crate) unsafe fn request_done() {
    ACTIVE = false;
    STARTED = false;
    sys::howdah_in_read_post_clear();
}

/// Called by the `virtual` wrapper (virtual_hook.c) when the include it ran was
/// aborted.
///
/// # Safety
/// Called by PHP while a script runs (NTS).
pub(crate) unsafe extern "C" fn include_aborted() {
    let _ = catch_unwind(AssertUnwindSafe(|| end_worker(RuleId::AbortedInclude, ABORTED_INCLUDE)));
}

/// Log one event that names the current request, then end the worker.
/// Allocates nothing.
///
/// # Safety
/// The process ends here, without PHP's or Rust's cleanup.
pub(crate) unsafe fn end_worker(rule: RuleId, reason: &str) -> ! {
    let o = &*ptr::addr_of!(OUTER);
    let meta = LineMeta { client_ip: o.client_ip.get(), method: o.method.get(), uri: o.uri.get() };
    oom_filter::emit(rule, Action::Block, reason, ptr::null(), 0, 0, &meta);
    sys::howdah_end_worker()
}

unsafe fn copy_request() {
    let o = &mut *ptr::addr_of_mut!(OUTER);
    let ri = &(*ptr::addr_of!(sys::sapi_globals)).request_info;
    o.client_ip.set(server_var(b"REMOTE_ADDR\0").unwrap_or_default());
    o.method.set(bytes(ri.request_method));
    // The path only: a query string can carry secrets.
    o.uri.set(bytes(ri.request_uri).split(|&b| b == b'?').next().unwrap_or_default());
}

/// A variable the web server passed (`key` ends in NUL), or `None` if it passed
/// none. The server's own `getenv`, not `sapi_getenv()`: that one passes a copy
/// through the input filter chain, which would open the core request and let
/// ext/filter change the value.
///
/// # Safety
/// Called during an active request (NTS); the value lives as long as the request.
pub(crate) unsafe fn server_var<'a>(key: &[u8]) -> Option<&'a [u8]> {
    let getenv = (*ptr::addr_of!(sys::sapi_module)).getenv?;
    let p = getenv(key.as_ptr() as _, (key.len() - 1) as _);
    (!p.is_null()).then(|| bytes(p))
}

unsafe fn bytes<'a>(p: *const c_char) -> &'a [u8] {
    if p.is_null() {
        &[]
    } else {
        CStr::from_ptr(p).to_bytes()
    }
}
