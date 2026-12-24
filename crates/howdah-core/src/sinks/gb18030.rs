//! Broken gb18030 lead bytes (CVE-2026-151070).
//!
//! In gb18030 a byte 0x81..=0xFE starts a character of 2 bytes (trail
//! 0x40..=0x7E or 0x80..=0xFE) or 4 bytes (digit, lead, digit). mysqlnd copies
//! a lead byte that starts neither without escaping it; the server then pairs
//! it with whatever follows. This mirrors mysqlnd's `my_ismbchar_gb18030`, so
//! "stray" here is exactly the byte the escaper mishandles.
//!
//! Pure, linear-time, no allocation.

pub(crate) fn is_lead(b: u8) -> bool {
    (0x81..=0xFE).contains(&b)
}

/// Length of the multibyte character `s` starts with, 0 if there is none.
pub(crate) fn char_len(s: &[u8]) -> usize {
    match s {
        [a, 0x40..=0x7E | 0x80..=0xFE, ..] if is_lead(*a) => 2,
        [a, b'0'..=b'9', c, b'0'..=b'9', ..] if is_lead(*a) && is_lead(*c) => 4,
        _ => 0,
    }
}

/// True iff `s`, read left to right as gb18030, has a lead byte that starts no
/// valid character.
pub fn has_stray_lead(s: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() {
        match char_len(&s[i..]) {
            0 if is_lead(s[i]) => return true,
            0 => i += 1,
            n => i += n,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stray_leads() {
        for s in [
            &b"\x81"[..],
            b"\x81'",
            b"\x81\"",
            b"ab\x81",
            b"\xFE\x7F",
            b"\x81\x30",
            b"\x81\x30\x81",
            b"\x81\x30\x81'",
            b"\x81\x30\x20\x30",
            b"\x81\x40\x81",
        ] {
            assert!(has_stray_lead(s), "{s:02x?}");
        }
    }

    #[test]
    fn well_formed_text_is_quiet() {
        for s in [
            &b""[..],
            b"it's \\ \"plain\" \0\n",
            b"\xC4\xE3\xBA\xC3",         // two 2-byte characters
            b"\x81\x5C'",               // 0x5C as a trail byte is part of the character
            b"\x81\x30\x81\x30'",       // 4-byte character, then a quote
            b"\x80\xFF",                // not lead bytes
        ] {
            assert!(!has_stray_lead(s), "{s:02x?}");
        }
    }
}
