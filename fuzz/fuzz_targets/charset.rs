#![no_main]
//! Fuzz the text check behind `input_encoding` (`charset::first_problem`), which
//! reads every GET and POST value. Must never panic; for UTF-8 it must agree with
//! the standard library; and a value that passes must still pass when it is cut
//! anywhere, or the scan limit would cause false reports.
use howdah_core::charset::{first_problem, Charset};
use libfuzzer_sys::fuzz_target;

/// Every prefix is checked, so longer inputs would only be slow.
const MAX_PREFIXED: usize = 256;

fuzz_target!(|v: &[u8]| {
    let text = std::str::from_utf8(v).is_ok() && !v.contains(&0);
    assert_eq!(first_problem(v, Charset::Utf8, false).is_none(), text);
    let short = &v[..v.len().min(MAX_PREFIXED)];
    for cs in [Charset::Utf8, Charset::Gb18030, Charset::Gbk, Charset::Other] {
        first_problem(v, cs, true);
        if first_problem(short, cs, false).is_none() {
            for n in 0..short.len() {
                assert_eq!(first_problem(&short[..n], cs, true), None, "{cs:?} cut at {n}");
            }
        }
    }
});
