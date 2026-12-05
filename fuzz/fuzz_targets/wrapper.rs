#![no_main]
//! Fuzz the include/open wrapper-scheme firewall (`sinks::wrapper`).
//!
//! Raw bytes must never panic. Two structured properties back the firewall:
//!  * a known wrapper prefix is classified the same whatever the scheme's
//!    letter case, leading whitespace or the bytes that follow it;
//!  * `/proc/self/environ` is recognised however the path is dressed with
//!    `.`, `x/..` and repeated-slash segments or a `file://host` prefix.
use howdah_core::sinks::wrapper::{classify_poison, classify_scheme, PoisonKind, SchemeClass};
use libfuzzer_sys::fuzz_target;

const PREFIXES: [(&[u8], SchemeClass); 10] = [
    (b"php://filter", SchemeClass::PhpFilter),
    (b"php://input", SchemeClass::PhpInput),
    (b"data:", SchemeClass::Data),
    (b"data://", SchemeClass::Data),
    (b"expect://", SchemeClass::Expect),
    (b"http://", SchemeClass::Http),
    (b"https://", SchemeClass::Http),
    (b"ftp://", SchemeClass::Ftp),
    (b"zip://", SchemeClass::Other),
    (b"phar://", SchemeClass::Phar),
];

fn scheme_case(data: &[u8]) {
    if data.len() < 4 {
        return;
    }
    let (prefix, want) = PREFIXES[data[0] as usize % PREFIXES.len()];
    let mut t = vec![b' '; data[1] as usize % 3];
    let flips = u16::from_le_bytes([data[2], data[3]]);
    for (i, &b) in prefix.iter().enumerate() {
        t.push(if flips >> (i % 16) & 1 == 1 { b.to_ascii_uppercase() } else { b });
    }
    t.extend_from_slice(&data[4..]);
    let got = classify_scheme(&t);
    assert_eq!(got, want, "target {t:?}");
    assert_eq!(got.blocks_include(), want != SchemeClass::Phar);
}

fn proc_environ(data: &[u8]) {
    let Some((&sel, segs)) = data.split_first() else { return };
    let mut p: Vec<u8> = Vec::new();
    if sel & 1 == 1 {
        p.extend_from_slice(if sel & 2 == 2 { b"FILE://" } else { b"file://" });
        if sel & 4 == 4 {
            p.extend_from_slice(b"localhost");
        }
    }
    p.push(b'/');
    for &s in segs.iter().take(200) {
        match s % 4 {
            0 => p.extend_from_slice(b"./"),
            1 => p.push(b'/'),
            2 => {
                p.push(b'a' + s / 4 % 26);
                p.extend_from_slice(b"/../");
            }
            _ => p.extend_from_slice(b"../"),
        }
    }
    p.extend_from_slice(b"proc/self/environ");
    assert_eq!(
        classify_poison(&p, b"/var/lib/php/sessions", b"/var/log/php_errors.log"),
        Some(PoisonKind::ProcEnviron),
        "path {:?}",
        String::from_utf8_lossy(&p)
    );
}

fuzz_target!(|data: &[u8]| {
    let c = classify_scheme(data);
    let _ = (c.as_label(), c.blocks_include(), c.blocks_open());
    // An open-blocked wrapper is always include-blocked too.
    assert!(!c.blocks_open() || c.blocks_include());
    // Split the input three ways for target / session path / error_log.
    let a = data.len() / 3;
    let (t, rest) = data.split_at(a);
    let (s, e) = rest.split_at(rest.len() / 2);
    if let Some(k) = classify_poison(t, s, e) {
        let _ = k.as_label();
    }
    let _ = classify_poison(data, b"", b"");

    scheme_case(data);
    proc_environ(data);
});
