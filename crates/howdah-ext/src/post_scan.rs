//! §4.1 glue: feed the raw request body (via the `read_post` wrapper in
//! `read_post_hook.c`) to the byte-stream scanner in howdah-core, so gaps A/B
//! and the §4.5 estimate are checked as PHP reads the body — before it fires any
//! rfc1867 event for the part involved.
//!
//! The scanner is armed lazily on the first body read: only then is the
//! `Content-Type` (for the boundary) and PHP's parsed `memory_limit` /
//! `post_max_size` reliably available, and lazy arming is robust to when the
//! body is actually read (eagerly in `sapi_activate`, or lazily during the
//! script with `auto_globals_jit`). A Block verdict stops the body (return 1)
//! and is recorded in the core ctx's worst action; it is DELIVERED by the
//! existing refusal paths (the rfc1867 END handler during startup, else
//! RSHUTDOWN), so this read-time callback never emits a response or bails — a
//! `zend_bailout` longjmp through this `catch_unwind` would be unsound.

use std::ffi::{c_char, c_int, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};

use howdah_core::ffi as core;
use howdah_sys as sys;

use crate::module;

/// Armed-this-request latch (NTS: process-global, reset per request).
static mut ARMED: bool = false;
/// The core asked for this request's body bytes (`howdah_body_begin`): the
/// input-to-sink correlation's `body`/`json` sources and Layer 2's scan of
/// JSON string values. Never set for a multipart body.
static mut BODY_WANTED: bool = false;
/// Set by `post_deactivate`, cleared at RINIT and by the first body read of a
/// new request. While it is set, a read may be PHP draining the FINISHED
/// request's unread body (`sapi_deactivate` runs after every module's
/// post-deactivate): see [`late_drain`].
static mut DEACTIVATED: bool = false;

/// The request is over as far as Howdah is concerned (`post_deactivate`).
///
/// # Safety
/// Single-threaded (NTS) request teardown.
pub(crate) unsafe fn request_deactivated() {
    DEACTIVATED = true;
}

/// A new request's modules are active (RINIT): reads from here on are its own.
///
/// # Safety
/// Single-threaded (NTS) request startup.
pub(crate) unsafe fn request_activated() {
    DEACTIVATED = false;
}

/// True when this body read belongs to a request that has already been torn
/// down. PHP drains an unread body in `sapi_deactivate`, after our
/// post-deactivate has wiped the request state; those bytes must not open a
/// new core request or be remembered (they would outlive their request and be
/// attributed to the next one). A new request's first read can also arrive
/// before RINIT (PHP reads a POST body during `sapi_activate`), so the latch
/// alone cannot tell the two apart: `SG(sapi_started)` does. PHP sets it at the
/// end of request startup, failed or not, and clears it only after the drain.
/// Without the latch, every read of a running script would look like a drain.
/// PHP's built-in CLI server returns after a failed startup without running
/// request shutdown, so `sapi_started` stays 1 there and one early POST read of
/// the next request may be taken for a drain; development server only.
unsafe fn late_drain() -> bool {
    if !DEACTIVATED {
        return false;
    }
    if sys::howdah_sapi_started() != 0 {
        return true;
    }
    DEACTIVATED = false;
    false
}

/// Reset the per-request scanner state. Called from `module::clear_request_state`.
///
/// # Safety
/// Single-threaded (NTS) request teardown.
pub(crate) unsafe fn reset() {
    ARMED = false;
    BODY_WANTED = false;
    sys::howdah_read_post_reset();
}

/// `HowdahReadPostDecide`: feed the body bytes just read to the scanner. Returns
/// 1 to stop the body (scanner decided Block), 0 to continue. Fail-open: NULL
/// ctx or any panic returns 0 (Howdah must never wedge a legitimate body read).
///
/// # Safety
/// `buf` is NULL or valid for `len` bytes for the duration of the call.
pub(crate) unsafe extern "C" fn decide(buf: *const c_char, len: usize) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if module::CTX.is_null() || late_drain() {
            return 0;
        }
        if !ARMED {
            ARMED = true;
            // Arm for EVERY body read through read_post. The multipart framing
            // (gap A/B counters) only exists when PHP resolved the body as
            // multipart/form-data: the core leaves its framed scanner off for any
            // other Content-Type (no boundary), so urlencoded / php://input / PUT
            // bodies are never truncated or counted. They ARE fed to the
            // CVE-2026-129289 FastCGI-framing check, which needs the raw bytes
            // whatever the Content-Type (the attacker picks it).
            // The body is being read: open the core request (idempotent) and
            // arm the scanner from the Content-Type + PHP's parsed limits.
            module::maybe_begin();
            let ct = sys::howdah_request_content_type();
            let ct_len = if ct.is_null() { 0 } else { CStr::from_ptr(ct).to_bytes().len() };
            let multipart = sys::howdah_is_multipart_post() != 0;
            core::howdah_scan_post_begin(
                module::CTX,
                // A non-multipart body gets an empty Content-Type so no boundary
                // is extracted and only the byte-framing check runs.
                if multipart { ct } else { std::ptr::null() },
                if multipart { ct_len } else { 0 },
                sys::howdah_post_max_size(),
                sys::howdah_memory_limit(),
            );
            // Input-to-sink correlation and Layer 2 want the bytes of a body
            // that is not multipart (multipart fields already arrive through
            // the input filter; file contents are not request values): the
            // raw body as one value, and the string values of a JSON body.
            // The core decides from the Content-Type and the first bytes.
            BODY_WANTED = !multipart && core::howdah_body_begin(module::CTX, ct, ct_len) != 0;
        }
        if BODY_WANTED && core::howdah_body_feed(module::CTX, buf, len) == core::HOWDAH_BLOCK {
            // An armed Layer 2 class matched a JSON string value. Like every
            // Layer 2 block this is latched, not enforced here: the body keeps
            // flowing (truncating it would change what the script reads) and
            // the refusal is delivered at RINIT when PHP read the body before
            // the script (a POST), else at request end.
            crate::input_filter::INPUT_BLOCKED = true;
        }
        i32::from(core::howdah_scan_post(module::CTX, buf, len) == core::HOWDAH_BLOCK)
    }))
    .unwrap_or_else(|_| {
        // Fail open, and leave a one-line note like the core FFI does on panic.
        use std::io::Write;
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _ = writeln!(std::io::stderr(), "howdah: panic caught in read_post scanner; continuing");
        }));
        0
    })
}
