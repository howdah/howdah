#![no_main]
//! Fuzz the JSON string-value extractor (`jsonscan::JsonStrings`) that feeds
//! request-body strings to Layer 2 and to the input-to-sink correlation.
//! Arbitrary bytes, in arbitrary chunks, must never panic, must do bounded
//! work (at most one report per closing quote, every report within the value
//! cap) and must not depend on how the body was chunked. For a well-formed
//! document generated from the input, every string VALUE must be reported, in
//! order and decoded as `json_decode` would decode it, and no key; or the cap
//! flag must be set and what was reported must be a prefix of that list. A
//! missed value is a request string the correlation never sees.
use howdah_core::jsonscan::{JsonStrings, JSON_MAX_SCAN_BYTES, JSON_VALUE_BYTES};
use libfuzzer_sys::fuzz_target;

type Reported = Vec<(Vec<u8>, usize)>;

fn run(doc: &[u8], step: usize) -> (Reported, bool) {
    let mut js = JsonStrings::new();
    let mut out: Reported = Vec::new();
    let mut on = |v: &[u8], full: usize| out.push((v.to_vec(), full));
    for chunk in doc.chunks(step.max(1)) {
        js.feed(chunk, &mut on);
    }
    js.finish(&mut on);
    js.finish(&mut on); // idempotent
    let capped = js.capped();
    (out, capped)
}

/// One string: its JSON spelling goes to `doc`, its decoded bytes are returned.
fn string(it: &mut dyn Iterator<Item = u8>, doc: &mut Vec<u8>) -> Vec<u8> {
    let bs = '\\';
    let mut want = Vec::new();
    doc.push(b'"');
    let n = it.next().unwrap() as usize % 24;
    for _ in 0..n {
        match it.next().unwrap() % 16 {
            0 => {
                doc.extend_from_slice(format!("{bs}\"").as_bytes());
                want.push(b'"');
            }
            1 => {
                doc.extend_from_slice(format!("{bs}{bs}").as_bytes());
                want.push(b'\\');
            }
            2 => {
                doc.extend_from_slice(format!("{bs}n").as_bytes());
                want.push(b'\n');
            }
            3 => {
                doc.extend_from_slice(format!("{bs}/").as_bytes());
                want.push(b'/');
            }
            4 => {
                doc.extend_from_slice(format!("{bs}t").as_bytes());
                want.push(b'\t');
            }
            5 => {
                // A BMP scalar that is not a surrogate, upper or lower hex.
                let c = 0x20 + (it.next().unwrap() as u32) * 0xD7;
                let c = if (0xD800..0xE000).contains(&c) { 0x41 } else { c };
                let hex = if c & 1 == 0 { format!("{bs}u{c:04x}") } else { format!("{bs}u{c:04X}") };
                doc.extend_from_slice(hex.as_bytes());
                let mut tmp = [0u8; 4];
                want.extend_from_slice(char::from_u32(c).unwrap().encode_utf8(&mut tmp).as_bytes());
            }
            6 => {
                // A surrogate pair.
                let c = 0x10000 + (it.next().unwrap() as u32) * 0x1010;
                let v = c - 0x10000;
                let (hi, lo) = (0xD800 + (v >> 10), 0xDC00 + (v & 0x3FF));
                doc.extend_from_slice(format!("{bs}u{hi:04x}{bs}u{lo:04x}").as_bytes());
                let mut tmp = [0u8; 4];
                want.extend_from_slice(char::from_u32(c).unwrap().encode_utf8(&mut tmp).as_bytes());
            }
            7 => {
                // Raw multi-byte UTF-8.
                let s = "é€😀";
                doc.extend_from_slice(s.as_bytes());
                want.extend_from_slice(s.as_bytes());
            }
            8 => {
                // Bytes that are structure outside a string.
                let b = b"{}[]:, "[it.next().unwrap() as usize % 7];
                doc.push(b);
                want.push(b);
            }
            k => {
                let b = b"abcXYZ019_-.$;|'`"[k as usize + it.next().unwrap() as usize % 2];
                doc.push(b);
                want.push(b);
            }
        }
    }
    doc.push(b'"');
    want
}

fn ws(it: &mut dyn Iterator<Item = u8>, doc: &mut Vec<u8>) {
    match it.next().unwrap() % 8 {
        0 => doc.push(b' '),
        1 => doc.extend_from_slice(b"\r\n\t"),
        _ => {}
    }
}

/// A well-formed document built from the input, and its string values.
fn structured(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else { return };
    let mut it = rest.iter().copied().chain(std::iter::repeat(3u8));
    let it: &mut dyn Iterator<Item = u8> = &mut it;
    let mut doc: Vec<u8> = Vec::new();
    let mut want: Vec<Vec<u8>> = Vec::new();
    // Open containers: (is_object, members still to write).
    let mut stack: Vec<(bool, u8)> = Vec::new();
    let root_obj = first & 1 == 1;
    doc.push(if root_obj { b'{' } else { b'[' });
    stack.push((root_obj, it.next().unwrap() % 6));
    let mut budget = 200usize;
    let mut first_member = true;
    while let Some(&(is_obj, left)) = stack.last() {
        if left == 0 || budget == 0 {
            ws(it, &mut doc);
            doc.push(if is_obj { b'}' } else { b']' });
            stack.pop();
            first_member = false;
            continue;
        }
        budget -= 1;
        stack.last_mut().unwrap().1 -= 1;
        if !first_member {
            doc.push(b',');
        }
        first_member = false;
        ws(it, &mut doc);
        if is_obj {
            // A key is never a value, whatever it looks like.
            let _key = string(it, &mut doc);
            ws(it, &mut doc);
            doc.push(b':');
            ws(it, &mut doc);
        }
        match it.next().unwrap() % 10 {
            0 => doc.extend_from_slice(b"-12.5e3"),
            1 => doc.extend_from_slice(b"true"),
            2 => doc.extend_from_slice(b"null"),
            // No depth limit in the extractor: nest as deep as the budget goes.
            3 | 4 if stack.len() < 150 => {
                let obj = it.next().unwrap() & 1 == 1;
                doc.push(if obj { b'{' } else { b'[' });
                stack.push((obj, it.next().unwrap() % 5));
                first_member = true;
            }
            _ => want.push(string(it, &mut doc)),
        }
    }
    ws(it, &mut doc);

    let step = 1 + first as usize / 2;
    let (got, capped) = run(&doc, step);
    let got_vals: Vec<&[u8]> = got.iter().map(|(v, _)| v.as_slice()).collect();
    let want_vals: Vec<&[u8]> = want.iter().map(|v| v.as_slice()).collect();
    if capped {
        assert!(doc.len() >= JSON_MAX_SCAN_BYTES);
        assert!(got_vals.len() <= want_vals.len() && got_vals[..] == want_vals[..got_vals.len()]);
    } else {
        assert_eq!(got_vals, want_vals, "doc: {}", String::from_utf8_lossy(&doc));
    }
    for ((v, full), w) in got.iter().zip(&want) {
        assert_eq!(*full, w.len());
        assert_eq!(v.len(), w.len().min(JSON_VALUE_BYTES));
    }
}

fuzz_target!(|data: &[u8]| {
    // Arbitrary bytes: bounded, and the same whatever the chunking.
    let whole = run(data, data.len());
    let quotes = data.iter().filter(|&&b| b == b'"').count();
    assert!(whole.0.len() <= quotes / 2, "more reports than strings");
    for (v, full) in &whole.0 {
        assert!(v.len() <= JSON_VALUE_BYTES && v.len() <= *full);
        // Decoding never grows a string beyond its spelling (a lone
        // surrogate's six bytes become three).
        assert!(*full <= data.len());
    }
    let step = data.first().map_or(1, |&b| 1 + b as usize % 13);
    assert!(run(data, step) == whole, "chunking changed the result");
    assert_eq!(whole.1, data.len() >= JSON_MAX_SCAN_BYTES);
    structured(data);
});
