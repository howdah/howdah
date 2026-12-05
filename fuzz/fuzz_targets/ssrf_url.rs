#![no_main]
//! Fuzz the Layer-3 SSRF URL/host parser (`sinks::ssrf`) and the TLS scheme
//! normalizer (`sinks::scheme`). Both are fed attacker-influenced URLs.
//!
//! Beyond "never panics", the target holds the parser to the property the
//! SSRF guard rests on: whatever sits in the userinfo, a URL whose real
//! authority host is an internal literal is never read as some other host.
//! PHP's URL parser and libcurl both connect to the host after the LAST `@`
//! and keep `\` in the userinfo, so a parse that returned `None` (not a
//! network target) or a public-looking name would wave the request through.
//! A NUL in the authority must set `suspicious` instead.
use howdah_core::sinks::scheme::{mixed_case_tls_scheme_len, normalize_scheme};
use howdah_core::sinks::ssrf::{
    classify_ip, decode_literal_ip, denied_scheme, host_allowed, parse_host, resolve_pin_entry,
    valid_allow_entry, HostForm, SchemeCtx,
};
use libfuzzer_sys::fuzz_target;

/// Literal spellings of internal addresses the range check must recognise.
const INTERNAL: [&[u8]; 9] = [
    b"127.0.0.1",
    b"169.254.169.254",
    b"10.0.0.1",
    b"192.168.1.1",
    b"2130706433",
    b"0x7f.0.0.1",
    b"0177.0.0.1",
    b"[::1]",
    b"[fd00:ec2::254]",
];
const SCHEMES: [&[u8]; 4] = [b"http", b"https", b"ftp", b"ftps"];
/// Wrappers that nest another URL; the parser peels them to the inner host.
const NESTS: [&[u8]; 3] = [b"", b"compress.zlib://", b"dict://"];

fn structured(data: &[u8]) {
    if data.len() < 4 {
        return;
    }
    let (sel, rest) = data.split_at(4);
    let host = INTERNAL[sel[0] as usize % INTERNAL.len()];
    let mut scheme = SCHEMES[sel[1] as usize % SCHEMES.len()].to_vec();
    for (i, b) in scheme.iter_mut().enumerate() {
        if sel[2] >> i & 1 == 1 {
            b.make_ascii_uppercase();
        }
    }
    let nest = NESTS[(sel[1] >> 4) as usize % NESTS.len()];
    let with_port = sel[3] & 1 == 1;
    let cut = (sel[3] as usize >> 1).min(rest.len());
    let (userinfo, tail) = rest.split_at(cut);

    let mut url = nest.to_vec();
    url.extend_from_slice(&scheme);
    url.extend_from_slice(b"://");
    // `/`, `?` and `#` end the authority for every parser, so they cannot be
    // userinfo; everything else (`\`, `@`, `:` aside, NUL, controls) may be.
    let mut nul = false;
    for &b in userinfo {
        let b = if matches!(b, b'/' | b'?' | b'#' | b':') { b'x' } else { b };
        nul |= b == 0;
        url.push(b);
    }
    url.push(b'@');
    url.extend_from_slice(host);
    if with_port {
        url.extend_from_slice(b":8080");
    }
    url.push(b'/');
    url.extend_from_slice(tail);

    for form in [HostForm::SchemeRequired, HostForm::BareHostOk] {
        let h = parse_host(&url, form)
            .unwrap_or_else(|| panic!("internal-host URL parsed as no host: {url:?}"));
        if nul {
            assert!(h.suspicious, "NUL in the authority not flagged: {url:?}");
            continue;
        }
        let internal = decode_literal_ip(&h.name).and_then(classify_ip).is_some();
        assert!(
            h.suspicious || internal,
            "internal host read as {:?} in {url:?}",
            String::from_utf8_lossy(&h.name)
        );
    }
}

fuzz_target!(|data: &[u8]| {
    // Raw: every entry point, arbitrary bytes. Must not panic.
    for form in [HostForm::SchemeRequired, HostForm::BareHostOk] {
        if let Some(h) = parse_host(data, form) {
            assert!(!h.name.is_empty());
            assert!(!h.name.iter().any(u8::is_ascii_uppercase));
            let lit = decode_literal_ip(&h.name);
            if let Some(ip) = lit {
                let _ = classify_ip(ip);
            }
            // An empty allowlist allows nothing.
            assert!(!host_allowed(&h.name, &[], lit, &[]));
        }
    }
    let _ = denied_scheme(data, SchemeCtx::Curl);
    let _ = denied_scheme(data, SchemeCtx::Stream);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = valid_allow_entry(s);
    }
    // The resolve pin is handed to libcurl as `host:port:ip[,ip]`: it must
    // only ever be built from hostname characters.
    let recs = [4u8, 203, 0, 113, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for multi in [false, true] {
        if let Some(pin) = resolve_pin_entry(data, &recs, multi) {
            assert!(
                pin.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:,".contains(&b)),
                "pin entry carries a non-hostname byte: {pin:?}"
            );
        }
    }
    // Scheme normalizer: only the scheme's case may change.
    let n = mixed_case_tls_scheme_len(data);
    match normalize_scheme(data) {
        Some(out) => {
            assert!(n > 0 && out.len() == data.len());
            assert_eq!(&out[n..], &data[n..]);
            assert!(out[..n].eq_ignore_ascii_case(&data[..n]));
            assert_eq!(mixed_case_tls_scheme_len(&out), 0);
        }
        None => assert_eq!(n, 0),
    }

    structured(data);
});
