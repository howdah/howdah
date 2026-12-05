#![no_main]
//! Fuzz the php-cgi argument-injection matcher (`inspect::cgi_arg_injection`,
//! CVE-2012-1823 / CVE-2024-4577), which reads the raw query string of every
//! request. Must never panic; a query with a literal `=` is never flagged
//! (php-cgi does not parse it as arguments); and the `-d <directive>=value`
//! shape is flagged in every dash and separator encoding, with any letter
//! case, after any ordinary leading word.
use howdah_core::inspect::cgi_arg_injection;
use libfuzzer_sys::fuzz_target;

const DASHES: [&[u8]; 6] = [b"-", b"%2d", b"%2D", b"%AD", b"%ad", b"%C2%AD"];
const SEPS: [&[u8]; 4] = [b"+", b"%20", b"%09", b"++"];
const DIRECTIVES: [&[u8]; 3] = [b"auto_prepend_file", b"auto_append_file", b"allow_url_include"];

fn alnum(b: u8) -> u8 {
    b"abcdefghijklmnopqrstuvwxyz0123456789"[b as usize % 36]
}

fn structured(data: &[u8]) {
    if data.len() < 6 {
        return;
    }
    let (sel, rest) = data.split_at(6);
    let mut q: Vec<u8> = Vec::new();
    let lead = sel[0] as usize % 8;
    if lead > 0 {
        q.extend(rest.iter().take(lead).map(|&b| alnum(b)));
        q.extend_from_slice(SEPS[sel[1] as usize % SEPS.len()]);
    }
    q.extend_from_slice(DASHES[sel[2] as usize % DASHES.len()]);
    q.push(b'd');
    q.extend_from_slice(SEPS[sel[3] as usize % SEPS.len()]);
    let flips = u32::from_le_bytes([sel[4], sel[5], sel[0], sel[1]]);
    for (i, &b) in DIRECTIVES[sel[4] as usize % DIRECTIVES.len()].iter().enumerate() {
        q.push(if flips >> (i % 32) & 1 == 1 { b.to_ascii_uppercase() } else { b });
    }
    q.extend_from_slice(if sel[5] & 1 == 1 { b"%3d" } else { b"%3D" });
    q.push(b'1');
    q.extend(rest.iter().skip(lead).take(64).map(|&b| alnum(b)));
    assert!(cgi_arg_injection(&q, 4096), "not flagged: {:?}", String::from_utf8_lossy(&q));
}

fuzz_target!(|data: &[u8]| {
    let max = data.first().map_or(0, |&b| b as usize * 16);
    for m in [0, max, usize::MAX] {
        let hit = cgi_arg_injection(data, m);
        assert!(!(hit && data.contains(&b'=')), "flagged a query with a literal '='");
    }
    structured(data);
});
