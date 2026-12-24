//! The chained multipart callback — the heart of the extension.
//!
//! For every `MULTIPART_EVENT_*` we (1) report the already-parsed part to the
//! core through its C ABI (`howdah_part` for a `FORMDATA`/`FILE_START`,
//! `howdah_part_data` for a value or `FILE_DATA` chunk; only lengths, never
//! bytes), (2) ALWAYS chain to the prior callback so `session.upload_progress`
//! and any other consumer keep working — even after the allocation cap is hit
//! (carry-forward #1): only the *allocation* of an over-limit part is
//! suppressed, by returning FAILURE for that part's `FILE_START`/`FORMDATA`.
//! (3) On the body's end, if the core decided Block, we refuse the request:
//! the verdict is recorded (`module::refuse`) and delivered at the end of
//! RINIT as the 413/403 response, with the script kept from running. Not a
//! bailout: END fires inside `php_request_startup`, where a longjmp kills a
//! php-fpm worker (see the 2026-10-24 refusal-path design).
//!
//! PHP hands this callback parsed events, not request bytes. Earlier versions
//! re-synthesised multipart framing with a fixed boundary and pushed part DATA
//! through the core's byte parser; a data chunk carrying that boundary wedged
//! the parser and switched the count rules off (fixed in 1.2.1). Nothing the
//! client sends reaches a parser here any more.
//!
//! The milestone-0 spike proved returning FAILURE caps per-part memory but does
//! NOT end the request; the termination here is the piece that actually refuses.

use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use howdah_core::ffi as core;
use howdah_sys as sys;

use crate::module;
use crate::response;

const SUCCESS: c_int = 0;
const FAILURE: c_int = -1;

// Per-request state (NTS: one request at a time per worker).
static mut BLOCKED: bool = false;
static mut SELFTEST_SEEN: bool = false;
/// `session.upload_progress.name` for this request; `None` when upload progress
/// is disabled (nothing to withhold). Cached at START.
static mut PROGRESS_NAME: Option<Vec<u8>> = None;

/// Installed as `php_rfc1867_callback` by MINIT.
///
/// # Safety
/// Invoked by PHP's multipart parser; `event_data` matches `event`.
pub(crate) unsafe extern "C" fn callback(
    event: c_uint,
    event_data: *mut c_void,
    extra: *mut *mut c_void,
) -> c_int {
    // Our own processing is fully panic-guarded: a glue bug must never unwind
    // into PHP (carry-forward #4). On panic we simply do not suppress.
    let (suppress, skip_chain) =
        catch_unwind(AssertUnwindSafe(|| process(event, event_data))).unwrap_or((false, false));

    // Chain to the prior callback for EVERY event, including past the cap —
    // except the one upload-progress FORMDATA withheld for CVE-2026-115560, so
    // session never builds the `prefix + value` key and tracking never starts.
    let chained: c_int = match *ptr::addr_of!(module::PRIOR) {
        Some(prior) if !skip_chain => prior(event, event_data, extra),
        _ => SUCCESS,
    };

    if event == sys::MULTIPART_EVENT_END {
        let decision = catch_unwind(AssertUnwindSafe(|| end_request())).unwrap_or(None);
        if let Some((status, request_id)) = decision {
            // Never a bailout from here: END fires from php_hash_environment,
            // inside php_request_startup's zend_try, where a longjmp makes the
            // startup fail and php-fpm exit the worker (code 70). The verdict
            // is recorded and delivered at the end of RINIT, before the script.
            module::refuse(status, request_id);
        }
    }

    if suppress {
        FAILURE
    } else {
        chained
    }
}

/// Translate one event into core calls. Returns whether PHP should cancel
/// (FAILURE) this event's part — true only once the core has decided Block, and
/// only for the part-introducing events, so over-limit parts are not allocated.
/// The second flag says "do not chain this event to the prior callback".
unsafe fn process(event: c_uint, event_data: *mut c_void) -> (bool, bool) {
    let mut skip = false;
    let suppress = match event {
        x if x == sys::MULTIPART_EVENT_START => {
            start();
            false
        }
        x if x == sys::MULTIPART_EVENT_FORMDATA => {
            let ev = &*(event_data as *const sys::multipart_event_formdata);
            let name = cbytes(ev.name);
            note_selftest(&name);
            note(core::howdah_part(module::CTX, core::HOWDAH_PART_FIELD, name.len(), 0));
            // §4.4 gap C: feed the field name's array levels to the nesting budget.
            note(core::howdah_note_name(module::CTX, name.as_ptr() as *const c_char, name.len(), 0));
            if ev.length > 0 {
                note(core::howdah_part_data(module::CTX, ev.length as usize));
            }
            skip = upload_progress_withheld(&name, ev);
            BLOCKED
        }
        x if x == sys::MULTIPART_EVENT_FILE_START => {
            let ev = &*(event_data as *const sys::multipart_event_file_start);
            let name = cbytes(ev.name);
            note_selftest(&name);
            let filename_len = if ev.filename.is_null() || (*ev.filename).is_null() {
                0
            } else {
                CStr::from_ptr(*ev.filename).to_bytes().len()
            };
            note(core::howdah_part(module::CTX, core::HOWDAH_PART_FILE, name.len(), filename_len));
            // §4.4 gap C: file names are weighted higher in the nesting budget.
            note(core::howdah_note_name(module::CTX, name.as_ptr() as *const c_char, name.len(), 1));
            BLOCKED
        }
        x if x == sys::MULTIPART_EVENT_FILE_DATA => {
            let ev = &*(event_data as *const sys::multipart_event_file_data);
            if ev.length > 0 {
                note(core::howdah_part_data(module::CTX, ev.length as usize));
            }
            false
        }
        x if x == sys::MULTIPART_EVENT_FILE_END => {
            // Ending the worker skips PHP's upload cleanup, so Howdah keeps its
            // own list of this request's temp files.
            let ev = &*(event_data as *const sys::multipart_event_file_end);
            if ev.cancel_upload == 0 && !ev.temp_filename.is_null() {
                sys::howdah_temp_note(ev.temp_filename as *const c_char);
            }
            false
        }
        _ => false,
    };
    (suppress, skip)
}

/// CVE-2026-115560. True when this FORMDATA is the session.upload_progress
/// field and its VALUE carries a `|`: the event must then be withheld from
/// session, which would otherwise key its tracking data on `prefix + value` and
/// let the `php` serialize handler split it into a smuggled payload. Withholding
/// happens in every mode except `off` (the rule resolves Allow); `block`
/// additionally refuses at END via the sticky Block. The value is only
/// inspected here; it is never copied into any log field.
unsafe fn upload_progress_withheld(name: &[u8], ev: &sys::multipart_event_formdata) -> bool {
    if ev.value.is_null() || (*ev.value).is_null() || ev.length == 0 {
        return false;
    }
    let want = &*ptr::addr_of!(PROGRESS_NAME);
    match want {
        Some(n) if n.as_slice() == name => {}
        _ => return false,
    }
    let value = std::slice::from_raw_parts(*ev.value as *const u8, ev.length as usize);
    if !howdah_core::limits::upload_progress_value_unsafe(value) {
        return false;
    }
    let action = core::howdah_upload_progress_abuse(module::CTX);
    note(action);
    action != core::HOWDAH_ALLOW
}

/// The glue sees real field names (the core only sees lengths), so the
/// self-test marker is matched here and reported through the core. Idempotent
/// per request (the core stashes one Log line; repeated markers add nothing).
unsafe fn note_selftest(name: &[u8]) {
    if !SELFTEST_SEEN && howdah_core::limits::is_selftest_name(name) {
        SELFTEST_SEEN = true;
        core::howdah_selftest(module::CTX);
    }
}

/// On a non-blocked self-test request, expose the request id as a response
/// header so `howdah-check web` can print it. Best-effort; never fatal.
unsafe fn add_selftest_header(request_id: &str) {
    if request_id.is_empty() {
        return;
    }
    let mut line = format!("X-Howdah-Selftest: {request_id}").into_bytes();
    // Zero-init then set fields by name: PHP 8.5 removed `sapi_header_line`'s
    // `response_code` field, so a struct literal naming it fails to compile on
    // 8.5. We only need `line`/`line_len` for a header op; zeroed() fills any
    // remaining field (present or not) with 0, portably across 5/7/8.x.
    let mut hl: sys::sapi_header_line = std::mem::zeroed();
    hl.line = line.as_mut_ptr() as *mut c_char;
    hl.line_len = line.len() as _;
    sys::sapi_header_op(
        sys::sapi_header_op_enum_SAPI_HEADER_REPLACE,
        &mut hl as *mut _ as *mut c_void,
    );
}

/// Begin a request: reset the per-request flags, then open the core request
/// through the shared, idempotent [`module::maybe_begin`]. For a multipart
/// request this START is normally the first glue hook to fire, so it still
/// effectively begins the request exactly as in 0.1; if the input_filter
/// already began it this call is a no-op begin and we share the same ctx.
unsafe fn start() {
    BLOCKED = false;
    SELFTEST_SEEN = false;
    sys::howdah_temp_clear();
    // Cache the session upload-progress field name (None when disabled).
    let enabled = module::ini_string(b"session.upload_progress.enabled\0")
        .map(|v| {
            let v = v.to_ascii_lowercase();
            !matches!(v.as_str(), "0" | "off" | "no" | "false" | "none")
        })
        .unwrap_or(false);
    PROGRESS_NAME = if enabled {
        Some(
            module::ini_string(b"session.upload_progress.name\0")
                .unwrap_or_else(|| "PHP_SESSION_UPLOAD_PROGRESS".to_string())
                .into_bytes(),
        )
    } else {
        None
    };
    // Mark this a multipart request: fires before any field is registered, so
    // the input_filter skips the POST fields (counted here as parts instead).
    module::MULTIPART = true;
    module::maybe_begin();
}

/// End of body: end the core request, write any log line, and (if blocked)
/// return the (status, request_id) for the response.
unsafe fn end_request() -> Option<(c_int, String)> {
    let end_action = core::howdah_request_end(module::CTX);
    // Mark the request ended so RSHUTDOWN does not end (or respond) a second
    // time for this multipart request.
    module::ENDED = true;
    let line = take_log_line();
    if let Some(l) = line.as_deref() {
        response::write_log_line(l);
    }

    if !BLOCKED && end_action != core::HOWDAH_BLOCK {
        if SELFTEST_SEEN {
            let (rule, id) = line.as_deref().map(parse_line).unwrap_or_default();
            if rule == "self_test" {
                add_selftest_header(&id);
            }
        }
        return None;
    }
    let (rule, request_id) = line.as_deref().map(parse_line).unwrap_or_default();
    let status = if rule.is_empty() {
        403
    } else {
        response::status_for_rule(&rule)
    };
    Some((status, request_id))
}

/// Latch Block from a core action code.
unsafe fn note(action: i32) {
    if action == core::HOWDAH_BLOCK {
        BLOCKED = true;
    }
}

pub(crate) unsafe fn take_log_line() -> Option<String> {
    let p = core::howdah_take_log_line(module::CTX);
    if p.is_null() {
        return None;
    }
    let s = CStr::from_ptr(p).to_string_lossy().into_owned();
    core::howdah_free_str(p);
    Some(s)
}

pub(crate) fn parse_line(line: &str) -> (String, String) {
    match serde_json::from_str::<serde_json::Value>(line) {
        Ok(v) => (
            v["rule"].as_str().unwrap_or("").to_string(),
            v["request_id"].as_str().unwrap_or("").to_string(),
        ),
        Err(_) => (String::new(), String::new()),
    }
}

/// Bytes of a NUL-terminated C string (empty for NULL). Shared with
/// `module::maybe_begin` for building the request metadata.
pub(crate) unsafe fn cbytes(p: *const c_char) -> Vec<u8> {
    if p.is_null() {
        Vec::new()
    } else {
        CStr::from_ptr(p).to_bytes().to_vec()
    }
}

/// Emit the block response, then terminate the request (PHP `zend_bailout`, a
/// longjmp). Never returns. ONLY legal once PHP is past `php_request_startup`
/// (`PG(during_request_startup)` clear): `module::refuse` routes a startup-phase
/// verdict to the RINIT delivery instead, and reaches this only for a verdict
/// decided during execution (no hook does that today). Takes `request_id` by
/// value and drops it (and every other heap-owned Rust value) BEFORE the
/// `bail()` longjmp, which skips destructors — otherwise each blocked (i.e.
/// attacker-triggerable) request would leak the id string.
pub(crate) unsafe fn emit_and_bail(status: c_int, request_id: String) -> ! {
    // emit_block only borrows request_id; it copies the bytes into the client
    // response and the log sink, leaving nothing of ours alive past its return.
    let _ = catch_unwind(AssertUnwindSafe(|| response::emit_block(status, &request_id)));
    drop(request_id); // explicit: no heap-owned Rust value may be live at bail()
    // Reset the per-request lifecycle BEFORE the longjmp: on SAPIs where
    // `zend_bailout` skips RSHUTDOWN (the CLI built-in server), a stale `BEGUN`
    // would poison every later request on this worker. These are Copy flags, so
    // the reset leaves nothing heap-owned alive across `bail()`.
    BLOCKED = false;
    SELFTEST_SEEN = false;
    module::clear_request_state();
    bail();
}

// `_zend_bailout` is annotated noreturn in some generations' headers (bindgen
// then types it `-> !`) and not in others; the trailing `unreachable_unchecked`
// is needed in the latter case and merely unreachable in the former.
#[allow(unreachable_code)]
unsafe fn bail() -> ! {
    static B: &[u8] = b"howdah\0";
    sys::_zend_bailout(B.as_ptr() as _, 0);
    std::hint::unreachable_unchecked()
}
