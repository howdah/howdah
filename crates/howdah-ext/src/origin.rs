//! The executing script for the `[[exceptions]]` `script` / `script_sha256`
//! facets. The path comes from ONE place: `howdah_sys_current_script()` in
//! `sink_hook.c`, the same `zend_get_executed_filename()` capture the Layer-4
//! trampolines use, so an exception's `script` matches exactly what a Layer-4
//! finding attributes a call to. The hash is computed by `script_hash` only
//! when the core says a hash facet could apply (`howdah_exceptions_want_hash`).
//!
//! The same cache also supplies the script identity (SHA-256, mtime, owner
//! uid) a Layer-4 event line carries: `attach_identity`, called by the Layer-4
//! glue between the core check and the log flush. It touches the file only
//! when the core holds a Layer-4 line to add it to.

use std::ffi::{c_char, CStr};
use std::path::Path;
use std::ptr;

use howdah_core::ffi as core;
use howdah_sys as sys;

use crate::module;
use crate::script_hash::HashCache;

/// Process-global hash cache (NTS: one request at a time per worker).
static mut CACHE: Option<HashCache> = None;

/// Latched at MINIT: `howdah_exceptions_count(CTX) > 0`, or `[sinks] observe`
/// is on (its Layer 3 lines carry the executing script). With neither
/// configured nothing below does any work, so such a config keeps the
/// per-call cost it had before either feature.
pub(crate) static mut ACTIVE: bool = false;

/// The executing script's path as PHP reports it, or empty when neither
/// exceptions nor observe are configured (no engine call at all) or nothing is executing
/// (PHP yields a bracketed placeholder such as `[no active file]`, which is
/// not a path and is dropped). For code inside `eval()` PHP reports
/// `<file>(<line>) : eval()'d code`, which starts with `/` and is passed on
/// as is: a `**` glob on the file's directory covers it, a literal path or a
/// hash does not (documented).
///
/// # Safety
/// Must be called from a PHP hook with the engine initialised.
pub(crate) unsafe fn current_script() -> Vec<u8> {
    if !*ptr::addr_of!(ACTIVE) {
        return Vec::new();
    }
    let p = sys::howdah_sys_current_script();
    if p.is_null() {
        return Vec::new();
    }
    let b = CStr::from_ptr(p).to_bytes();
    if b.first() != Some(&b'/') {
        return Vec::new();
    }
    b.to_vec()
}

/// SHA-256 of `script`'s bytes when some exception with a `script_sha256`
/// facet could apply to it; `None` otherwise (and for an unreadable file).
///
/// # Safety
/// `module::CTX` live or NULL.
pub(crate) unsafe fn sha_for(script: &[u8]) -> Option<[u8; 32]> {
    if !*ptr::addr_of!(ACTIVE)
        || script.is_empty()
        || module::CTX.is_null()
        || core::howdah_exceptions_want_hash(module::CTX, script.as_ptr() as *const c_char, script.len()) == 0
    {
        return None;
    }
    let path = Path::new(std::str::from_utf8(script).ok()?);
    let cache = (*ptr::addr_of_mut!(CACHE)).get_or_insert_with(|| HashCache::new(256));
    cache.sha256_of(path)
}

/// Add the acting script's identity to the pending Layer-4 event line, if there
/// is one (`howdah_sink_log_wants_script`): otherwise this is one cheap core
/// call and no file is touched, so a call that produced no finding costs what
/// it did before. Not gated on `ACTIVE`: this is logging, not exceptions.
/// `script` is the path the finding is attributed to (the executing file).
/// Fail-soft: a path that is not a regular file leaves the line as it was; an
/// unreadable or oversize one gets mtime and uid without the digest.
///
/// # Safety
/// `module::CTX` live or NULL. Call after the core check, before the flush.
pub(crate) unsafe fn attach_identity(script: &[u8]) {
    if module::CTX.is_null()
        || script.first() != Some(&b'/')
        || core::howdah_sink_log_wants_script(module::CTX) == 0
    {
        return;
    }
    let Ok(path) = std::str::from_utf8(script) else {
        return;
    };
    let cache = (*ptr::addr_of_mut!(CACHE)).get_or_insert_with(|| HashCache::new(256));
    let Some(id) = cache.identity_of(Path::new(path)) else {
        return;
    };
    let (sp, sl) = sha_args(&id.sha256);
    core::howdah_sink_log_set_script(module::CTX, sp, sl, id.mtime, id.uid);
}

/// `(ptr, len)` for an optional digest, as the `_at` entry points take it.
pub(crate) fn sha_args(sha: &Option<[u8; 32]>) -> (*const u8, usize) {
    match sha {
        Some(h) => (h.as_ptr(), 32),
        None => (ptr::null(), 0),
    }
}
