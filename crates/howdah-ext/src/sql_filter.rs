//! Layer-3 `sql_injection_at_query` glue: the two callbacks the C trampolines
//! in howdah-sys `sql_hook.c` invoke for each database query call. Thin bridge:
//! the table of remembered request values, the SQL lexer and the judgment live
//! in howdah-core (`correlate`, `sqllex`). The query text is compared and lexed
//! by the core and never logged.
//!
//! Fail-open: a glue panic never refuses a legitimate query.
use std::ffi::{c_char, c_int, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};

use howdah_core::ffi as core;
use howdah_sys as sys;

use crate::{module, origin, response};

/// `HowdahSqlProbe`: 1 iff a remembered request value is somewhere in `query`.
/// This is all an ordinary query costs: no allocation, no script lookup.
///
/// # Safety
/// Invoked by the C SQL trampolines mid-call; `query` valid for `query_len`.
pub(crate) unsafe extern "C" fn probe(query: *const c_char, query_len: usize) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if module::CTX.is_null() {
            return 0;
        }
        core::howdah_sql_probe(module::CTX, query, query_len)
    }))
    .unwrap_or(0)
}

/// `HowdahSqlDecide`: the verdict for a query that holds a request value.
/// Returns 0 ALLOW / 1 LOG / 2 BLOCK; on BLOCK the C side does not call the
/// database function. The executing script (and, when an exception asks for
/// it, its SHA-256) is passed along so `[[exceptions]]` can match.
///
/// # Safety
/// Invoked by the C SQL trampolines mid-call; pointers valid for their lengths.
pub(crate) unsafe extern "C" fn decide(
    name: *const c_char,
    name_len: usize,
    query: *const c_char,
    query_len: usize,
    dialect: c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if module::CTX.is_null() {
            return core::HOWDAH_ALLOW;
        }
        module::maybe_begin();
        let script = origin::current_script();
        let sha = origin::sha_for(&script);
        let (sp, sl) = origin::sha_args(&sha);
        let action = core::howdah_sql_check_at(
            module::CTX,
            name,
            name_len,
            query,
            query_len,
            dialect,
            script.as_ptr() as *const c_char,
            script.len(),
            sp,
            sl,
        );
        // The core leaves at most one line; the bound is belt and braces.
        for _ in 0..2 {
            let p = core::howdah_take_sink_log_line(module::CTX);
            if p.is_null() {
                break;
            }
            let line = CStr::from_ptr(p).to_string_lossy().into_owned();
            core::howdah_free_str(p);
            response::write_log_line(&line);
        }
        action
    }))
    .unwrap_or(core::HOWDAH_ALLOW)
}

const FAMILIES: [(c_int, &str); 5] = [
    (sys::HOWDAH_SQL_FAM_MYSQLI, "mysqli"),
    (sys::HOWDAH_SQL_FAM_PDO, "pdo"),
    (sys::HOWDAH_SQL_FAM_MYSQL, "mysql"),
    (sys::HOWDAH_SQL_FAM_SQLITE3, "sqlite3"),
    (sys::HOWDAH_SQL_FAM_PGSQL, "pgsql"),
];

/// phpinfo text for the install result: the database families hooked.
pub(crate) fn describe(installed: c_int) -> String {
    let on: Vec<&str> = FAMILIES.iter().filter(|(bit, _)| installed & bit != 0).map(|(_, n)| *n).collect();
    if on.is_empty() {
        "armed, no database extension loaded".to_string()
    } else {
        on.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describe_lists_the_families() {
        assert_eq!(describe(0), "armed, no database extension loaded");
        assert_eq!(describe(sys::HOWDAH_SQL_FAM_PDO | sys::HOWDAH_SQL_FAM_SQLITE3), "pdo, sqlite3");
        assert_eq!(describe(31), "mysqli, pdo, mysql, sqlite3, pgsql");
    }
}
