#![no_main]
//! Fuzz the Layer-3 SOAP request guard (`sinks::soap`), which reads the raw
//! request body before `ext/soap` does. Must never panic, and a DOCTYPE that
//! is the first markup of the document is refused whatever legal prolog
//! filler (BOM, XML declaration, whitespace, comments, processing
//! instructions) precedes it and whatever follows it.
use howdah_core::sinks::soap::{soap_request_verdict, REASON_ARRAY_DIMENSIONS, REASON_DTD};
use libfuzzer_sys::fuzz_target;

fn alnum(b: u8) -> u8 {
    b"abcdefghijklmnopqrstuvwxyz0123456789"[b as usize % 36]
}

fn prolog_doctype(data: &[u8]) {
    if data.len() < 3 {
        return;
    }
    let (sel, rest) = data.split_at(3);
    let cut = (sel[2] as usize).min(rest.len());
    let (filler, tail) = rest.split_at(cut);
    let mut x: Vec<u8> = Vec::new();
    if sel[0] & 1 == 1 {
        x.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    }
    if sel[0] & 2 == 2 {
        x.extend_from_slice(b"<?xml version=\"1.0\"?>");
    }
    for &b in filler {
        match b % 6 {
            0 => x.push(b' '),
            1 => x.push(b'\n'),
            2 => x.extend_from_slice(b"\r\t"),
            3 => {
                x.extend_from_slice(b"<!--");
                x.push(alnum(b / 6));
                x.extend_from_slice(b"-->");
            }
            4 => {
                x.extend_from_slice(b"<?");
                x.push(alnum(b / 6));
                x.extend_from_slice(b"?>");
            }
            _ => {}
        }
    }
    x.extend_from_slice(b"<!");
    for (i, &b) in b"DOCTYPE".iter().enumerate() {
        x.push(if sel[1] >> i & 1 == 1 { b.to_ascii_lowercase() } else { b });
    }
    x.push([b' ', b'\n', b'[', b'>'][(sel[0] >> 2) as usize % 4]);
    x.extend_from_slice(tail);
    assert_eq!(
        soap_request_verdict(&x),
        Some(REASON_DTD),
        "prolog DOCTYPE not refused: {:?}",
        String::from_utf8_lossy(&x)
    );
}

fuzz_target!(|data: &[u8]| {
    // The reason is one of two fixed strings, never request bytes.
    if let Some(r) = soap_request_verdict(data) {
        assert!(r == REASON_DTD || r == REASON_ARRAY_DIMENSIONS);
    }
    prolog_doctype(data);
});
