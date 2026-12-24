//! Is a value valid text in the site's charset? (`[inspect] encoding`)
//!
//! Pure, linear-time, no allocation. The gb18030 character shape is the one
//! `sinks::gb18030` uses for the MySQL escaping fix.

use crate::sinks::gb18030::{char_len, is_lead};

/// The charsets the check knows. In any [`Charset::Other`] only a NUL byte is a
/// problem: in most single-byte charsets every byte is a character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    Utf8,
    Gb18030,
    Gbk,
    Other,
}

impl Charset {
    /// The charset PHP's `default_charset` names. Empty means UTF-8.
    pub fn from_name(name: &[u8]) -> Charset {
        let is = |n: &str| name.eq_ignore_ascii_case(n.as_bytes());
        if name.is_empty() || is("utf-8") || is("utf8") {
            Charset::Utf8
        } else if is("gb18030") {
            Charset::Gb18030
        } else if is("gbk") {
            Charset::Gbk
        } else {
            Charset::Other
        }
    }

    /// The name used in event reasons and phpinfo.
    pub fn label(self) -> &'static str {
        match self {
            Charset::Utf8 => "utf-8",
            Charset::Gb18030 => "gb18030",
            Charset::Gbk => "gbk",
            Charset::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// A byte sequence that is no character in the charset.
    Invalid,
    /// A NUL byte.
    Nul,
}

/// The first thing wrong with `v` as text in `cs`. `cut` says `v` is the start
/// of a longer value, so an unfinished last character is fine.
pub fn first_problem(v: &[u8], cs: Charset, cut: bool) -> Option<Problem> {
    let invalid_at = match cs {
        Charset::Utf8 => match std::str::from_utf8(v) {
            Err(e) if !(cut && e.error_len().is_none()) => Some(e.valid_up_to()),
            _ => None,
        },
        Charset::Gb18030 | Charset::Gbk => gb_invalid_at(v, cs == Charset::Gb18030, cut),
        Charset::Other => None,
    };
    if v[..invalid_at.unwrap_or(v.len())].contains(&0) {
        Some(Problem::Nul)
    } else {
        invalid_at.map(|_| Problem::Invalid)
    }
}

/// Where the first invalid gb18030 (`four_byte`) or GBK character starts.
fn gb_invalid_at(v: &[u8], four_byte: bool, cut: bool) -> Option<usize> {
    let mut i = 0;
    while i < v.len() {
        let rest = &v[i..];
        i += match (rest[0], char_len(rest)) {
            (0..=0x7F, _) => 1,
            // The euro sign in code page 936, which browsers call GBK.
            (0x80, _) if !four_byte => 1,
            (_, 2) => 2,
            (_, 4) if four_byte => 4,
            _ if cut && unfinished(rest, four_byte) => return None,
            _ => return Some(i),
        };
    }
    None
}

/// Could `rest` be a character whose last bytes were cut off?
fn unfinished(rest: &[u8], four_byte: bool) -> bool {
    match rest {
        [a] => is_lead(*a),
        [a, b'0'..=b'9'] => four_byte && is_lead(*a),
        [a, b'0'..=b'9', c] => four_byte && is_lead(*a) && is_lead(*c),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8() {
        use Problem::*;
        let f = |v: &[u8]| first_problem(v, Charset::Utf8, false);
        assert_eq!(f("héllo 漢字 🎄".as_bytes()), None);
        for bad in [&b"\x81'"[..], b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"ab\xe6\xbc"] {
            assert_eq!(f(bad), Some(Invalid), "{bad:x?}");
        }
        assert_eq!(f(b"a\0\xff"), Some(Nul));
        assert_eq!(f(b"\xff\0"), Some(Invalid));
        assert_eq!(first_problem(b"ab\xe6\xbc", Charset::Utf8, true), None);
        assert_eq!(first_problem(b"ab\xff", Charset::Utf8, true), Some(Invalid));
    }

    #[test]
    fn gb() {
        use Problem::*;
        let g = |v: &[u8], c| first_problem(v, c, false);
        assert_eq!(g(b"\xc4\xe3\xba\xc3", Charset::Gbk), None);
        assert_eq!(g(b"\x81\x30\x81\x30", Charset::Gb18030), None);
        assert_eq!(g(b"\x81\x30\x81\x30", Charset::Gbk), Some(Invalid)); // no 4-byte form in GBK
        assert_eq!(g(b"\x80", Charset::Gbk), None);                      // the euro sign in code page 936
        for bad in [&b"\x81'"[..], b"\x81\x7f", b"\x81\x30\x81'", b"\xff", b"a\x81"] {
            assert_eq!(g(bad, Charset::Gb18030), Some(Invalid), "{bad:x?}");
        }
        assert_eq!(first_problem(b"a\x81\x30\x81", Charset::Gb18030, true), None);
        assert_eq!(g(b"caf\xe9", Charset::Other), None);
        assert_eq!(g(b"\0", Charset::Other), Some(Nul));
    }

    #[test]
    fn a_cut_forgives_only_an_unfinished_last_character() {
        use Problem::*;
        for cs in [Charset::Utf8, Charset::Gb18030, Charset::Gbk] {
            assert_eq!(first_problem(b"a\0\xe6", cs, true), Some(Nul), "{cs:?}");
            assert_eq!(first_problem(b"\xff", cs, true), Some(Invalid), "{cs:?}");
        }
        assert_eq!(first_problem(b"a\x81", Charset::Gbk, true), None);
        assert_eq!(first_problem(b"a\x81\x30", Charset::Gbk, true), Some(Invalid));
        assert_eq!(first_problem(b"a\x81\x30", Charset::Gb18030, true), None);
        assert_eq!(first_problem(b"a\x81\x30\x20", Charset::Gb18030, true), Some(Invalid));
    }

    #[test]
    fn names() {
        for (name, cs) in [
            (&b""[..], Charset::Utf8),
            (b"UTF-8", Charset::Utf8),
            (b"utf8", Charset::Utf8),
            (b"GB18030", Charset::Gb18030),
            (b"gbk", Charset::Gbk),
            (b"ISO-8859-1", Charset::Other),
            (b"Windows-1252", Charset::Other),
            (b"utf-16", Charset::Other),
        ] {
            assert_eq!(Charset::from_name(name), cs, "{name:?}");
        }
    }
}
