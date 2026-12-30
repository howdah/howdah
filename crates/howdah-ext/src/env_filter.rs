//! `risky_env` glue: the `decide` callback the C side invokes for a `putenv`
//! argument, a changed name in `proc_open`'s environment, or a command text
//! (`env_hook.c`, `sink_hook.c`). Thin bridge modelled on `file_filter`: the
//! variable list and the policy live in howdah-core. Fail-open.
use std::ffi::{c_char, c_int, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};

use howdah_core::ffi as core;

use crate::file_filter::call_site;
use crate::{module, origin, response};

/// `howdah_env_decide_t`: 0 ALLOW / 1 LOG / 2 BLOCK. On BLOCK the C neutralizes
/// the call (RETVAL_FALSE).
///
/// # Safety
/// Invoked by the C trampolines mid-call; `func`/`data` valid for their lens.
pub(crate) unsafe extern "C" fn decide(
    kind: c_int,
    func: *const c_char,
    func_len: usize,
    data: *const c_char,
    data_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if module::CTX.is_null() {
            return core::HOWDAH_ALLOW;
        }
        module::maybe_begin();
        let (script, line) = call_site();
        let sha = origin::sha_for(script);
        let (sp, sl) = origin::sha_args(&sha);
        let action = core::howdah_behavior_check_env_at(
            module::CTX,
            kind,
            func,
            func_len,
            data,
            data_len,
            script.as_ptr() as *const c_char,
            script.len(),
            sp,
            sl,
            line,
        );
        origin::attach_identity(script);
        let p = core::howdah_take_sink_log_line(module::CTX);
        if !p.is_null() {
            let line = CStr::from_ptr(p).to_string_lossy().into_owned();
            core::howdah_free_str(p);
            response::write_log_line(&line);
        }
        action
    }))
    .unwrap_or(core::HOWDAH_ALLOW) // fail-open: never neutralize on a glue bug
}
