//! Input-to-sink correlation (`input_reaches_sink`): remember a bounded set of
//! the request's GET/POST/cookie values, and at a guarded sink ask whether one
//! of them is in the argument verbatim.
//!
//! Design: `docs/superpowers/specs/2026-12-05-howdah-input-sink-correlation-design.md`.
//!
//! * Storage is one fixed, inline table per worker ([`InputMemory`], about
//!   10 KiB): no allocation, ever. It holds the values themselves (their first
//!   [`CORR_MAX_VALUE_BYTES`] bytes), is zeroed when the request ends, and nothing in
//!   it is ever logged.
//! * The sink-side search is one linear pass over the argument with a 4-byte
//!   gram filter, so a sink call whose argument contains no remembered value
//!   costs about a load, a multiply and a bit test per byte, and nothing at all
//!   when the request carried no value long enough to remember.
//! * A match is not "any substring": see [`MatchKind`] and [`InputMemory::find`].
//!
//! Pure and wasm-compatible like the rest of the core.

use crate::inspect::Source;

/// Values remembered per request. A request with more qualifying values keeps
/// the first ones in arrival order (PHP parses GET, then POST, then cookies).
pub const CORR_MAX_VALUES: usize = 64;
/// Bytes kept of each value. A longer value is remembered by this prefix.
pub const CORR_MAX_VALUE_BYTES: usize = 128;
/// Default for `[sinks.input_correlation] min_value_bytes`.
pub const CORR_DEFAULT_MIN_VALUE_BYTES: usize = 8;
/// Smallest accepted `min_value_bytes`: the gram filter needs [`GRAM`] bytes.
pub const CORR_MIN_VALUE_BYTES_FLOOR: usize = 4;
/// Bytes of a sink argument that are searched. An occurrence that starts or
/// ends past this is not seen.
pub const CORR_MAX_SCAN_BYTES: usize = 64 * 1024;
/// Bytes of a value read to classify it (which syntax characters it holds).
/// A longer value is treated as holding quote characters (never exempted).
pub const CORR_MAX_CLASSIFY_BYTES: usize = 4096;
/// Upper bound on bytes compared while verifying filter hits in one sink call.
/// When it runs out the search stops with no match (fail open).
const VERIFY_BUDGET: usize = 256 * 1024;

const GRAM: usize = 4;
const FILTER_WORDS: usize = 64; // 4096 bits

// Per-value character-class flags, from the first CORR_MAX_CLASSIFY_BYTES bytes.
const F_SQUOTE: u8 = 1; // '
const F_BSLASH: u8 = 2; // \
const F_DQUOTE: u8 = 4; // "
const F_DOLLAR: u8 = 8; // $
const F_BTICK: u8 = 16; // `
const F_SHELL_OP: u8 = 32; // ; | & < > ( ) newline
const F_CODE_OP: u8 = 64; // any ASCII byte outside [A-Za-z0-9_.+-] and whitespace

/// What kind of sink the argument belongs to; decides which matches count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkClass {
    /// A shell command line (`system`, `exec`, `shell_exec`, `passthru`,
    /// `popen`, `proc_open`).
    Command,
    /// PHP source (`eval`, string `assert`, `create_function` body).
    Code,
    /// A file to include/require. Whole-argument matches only.
    Path,
}

/// How the value sits in the argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchKind {
    /// The argument IS the value.
    Whole,
    /// The argument begins with the value (the request chose the program to
    /// run, or the first statement to evaluate).
    Start,
    /// The value is inside the argument, carries characters that are syntax
    /// there, and is not inert inside a single-quoted literal.
    Inside,
}

impl MatchKind {
    pub fn label(self) -> &'static str {
        match self {
            MatchKind::Whole => "whole argument",
            MatchKind::Start => "start of argument",
            MatchKind::Inside => "inside argument",
        }
    }
}

/// A correlation match. Deliberately carries nothing of the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    pub source: Source,
    pub kind: MatchKind,
}

#[derive(Clone, Copy)]
struct Entry {
    key: u32,
    /// The value's real length (saturating).
    full_len: u32,
    /// Stored bytes (<= CORR_MAX_VALUE_BYTES).
    len: u8,
    source: u8,
    flags: u8,
}

const EMPTY: Entry = Entry { key: 0, full_len: 0, len: 0, source: 0, flags: 0 };

/// The per-request memory of request values. Fixed size, no heap.
pub struct InputMemory {
    count: usize,
    entries: [Entry; CORR_MAX_VALUES],
    filter: [u64; FILTER_WORDS],
    buf: [u8; CORR_MAX_VALUES * CORR_MAX_VALUE_BYTES],
}

impl Default for InputMemory {
    fn default() -> Self {
        Self::new()
    }
}

fn filter_slot(key: u32) -> (usize, u64) {
    let h = key.wrapping_mul(0x9E37_79B1) >> 20; // 12 bits
    ((h >> 6) as usize, 1u64 << (h & 63))
}

fn classify(val: &[u8]) -> u8 {
    let mut f = 0u8;
    for &b in &val[..val.len().min(CORR_MAX_CLASSIFY_BYTES)] {
        f |= match b {
            b'\'' => F_SQUOTE | F_CODE_OP,
            b'\\' => F_BSLASH | F_CODE_OP,
            b'"' => F_DQUOTE | F_CODE_OP,
            b'$' => F_DOLLAR | F_CODE_OP,
            b'`' => F_BTICK | F_CODE_OP,
            b';' | b'|' | b'&' | b'<' | b'>' | b'(' | b')' => F_SHELL_OP | F_CODE_OP,
            b'\n' => F_SHELL_OP,
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' | b'+' | b'-' | b' ' | b'\t' | b'\r' => 0,
            0x80..=0xFF => 0, // identifier bytes in PHP, plain bytes in a shell word
            _ => F_CODE_OP,
        };
    }
    if val.len() > CORR_MAX_CLASSIFY_BYTES {
        // Unread tail: assume it can break out of a quoted literal.
        f |= F_SQUOTE | F_BSLASH;
    }
    f
}

fn source_code(s: Source) -> u8 {
    match s {
        Source::Get => 0,
        Source::Post => 1,
        Source::Cookie => 2,
        Source::Path => 3,
    }
}

fn source_from(c: u8) -> Source {
    match c {
        0 => Source::Get,
        1 => Source::Post,
        2 => Source::Cookie,
        _ => Source::Path,
    }
}

impl InputMemory {
    pub const fn new() -> Self {
        InputMemory {
            count: 0,
            entries: [EMPTY; CORR_MAX_VALUES],
            filter: [0; FILTER_WORDS],
            buf: [0; CORR_MAX_VALUES * CORR_MAX_VALUE_BYTES],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn len(&self) -> usize {
        self.count
    }

    /// Remember one request value if it is at least `min_len` bytes (never
    /// less than [`CORR_MIN_VALUE_BYTES_FLOOR`]) and a slot is free. No allocation.
    pub fn remember(&mut self, source: Source, val: &[u8], min_len: usize) {
        if val.len() < min_len.max(CORR_MIN_VALUE_BYTES_FLOOR) || self.count >= CORR_MAX_VALUES {
            return;
        }
        let n = val.len().min(CORR_MAX_VALUE_BYTES);
        let off = self.count * CORR_MAX_VALUE_BYTES;
        self.buf[off..off + n].copy_from_slice(&val[..n]);
        let key = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
        let (w, bit) = filter_slot(key);
        self.filter[w] |= bit;
        self.entries[self.count] = Entry {
            key,
            full_len: u32::try_from(val.len()).unwrap_or(u32::MAX),
            len: n as u8,
            source: source_code(source),
            flags: classify(val),
        };
        self.count += 1;
    }

    /// Forget everything and zero the bytes that were used.
    pub fn clear(&mut self) {
        if self.count == 0 {
            return;
        }
        self.buf[..self.count * CORR_MAX_VALUE_BYTES].fill(0);
        self.entries[..self.count].fill(EMPTY);
        self.filter = [0; FILTER_WORDS];
        self.count = 0;
    }

    /// Is a remembered value in `arg` in a way that counts for `class`?
    ///
    /// Linear in `arg` (first [`CORR_MAX_SCAN_BYTES`]); no allocation. The first
    /// counting occurrence wins.
    pub fn find(&self, arg: &[u8], class: SinkClass) -> Option<Hit> {
        if self.count == 0 || arg.len() < GRAM {
            return None;
        }
        let scan = &arg[..arg.len().min(CORR_MAX_SCAN_BYTES)];
        let entries = &self.entries[..self.count];
        let mut budget = VERIFY_BUDGET;
        let mut quotes = QuoteTracker::new(class);
        for (p, w) in scan.windows(GRAM).enumerate() {
            let key = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
            let (fw, bit) = filter_slot(key);
            if self.filter[fw] & bit == 0 {
                continue;
            }
            for (i, e) in entries.iter().enumerate() {
                let l = e.len as usize;
                if e.key != key || p + l > scan.len() {
                    continue;
                }
                if budget < l {
                    return None;
                }
                budget -= l;
                let off = i * CORR_MAX_VALUE_BYTES;
                if scan[p..p + l] != self.buf[off..off + l] {
                    continue;
                }
                if let Some(kind) = judge(e, p, arg.len(), class, scan, &mut quotes) {
                    return Some(Hit { source: source_from(e.source), kind });
                }
            }
            // Path sinks only ever match at offset 0.
            if class == SinkClass::Path {
                return None;
            }
        }
        None
    }
}

/// Does a verified occurrence of `e` at `p` count?
fn judge(
    e: &Entry,
    p: usize,
    arg_len: usize,
    class: SinkClass,
    scan: &[u8],
    quotes: &mut QuoteTracker,
) -> Option<MatchKind> {
    if p == 0 {
        if arg_len == e.full_len as usize {
            return Some(MatchKind::Whole);
        }
        return (class != SinkClass::Path).then_some(MatchKind::Start);
    }
    let f = e.flags;
    match class {
        SinkClass::Path => None,
        SinkClass::Command => match quotes.state_at(scan, p) {
            // Inside '...' every byte is literal; only a quote ends it.
            Quote::Single => (f & F_SQUOTE != 0).then_some(MatchKind::Inside),
            // Inside "..." only $ ` " \ are still syntax.
            Quote::Double => (f & (F_DOLLAR | F_BTICK | F_DQUOTE | F_BSLASH) != 0).then_some(MatchKind::Inside),
            Quote::None => (f & (F_SHELL_OP | F_DOLLAR | F_BTICK | F_SQUOTE | F_DQUOTE | F_BSLASH) != 0)
                .then_some(MatchKind::Inside),
        },
        SinkClass::Code => match quotes.state_at(scan, p) {
            // Inside a PHP '...' literal only ' and \ matter.
            Quote::Single => (f & (F_SQUOTE | F_BSLASH) != 0).then_some(MatchKind::Inside),
            // Inside "..." a $ interpolates, " ends it, \ can eat the close.
            Quote::Double => (f & (F_DOLLAR | F_DQUOTE | F_BSLASH) != 0).then_some(MatchKind::Inside),
            Quote::None => (f & F_CODE_OP != 0).then_some(MatchKind::Inside),
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quote {
    None,
    Single,
    Double,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lex {
    Plain,
    Single,
    Double,
    LineComment,
    BlockComment,
}

/// A deliberately small quoting-state machine, advanced lazily (only when an
/// occurrence has been verified) and only forward. Shell: `'...'`, `"..."`,
/// backslash. PHP: the same plus `//`, `#` and `/* */` comments so an
/// apostrophe in a comment does not flip the state. Heredocs, `$(...)` nesting
/// and shell comments are not modelled (documented in the design).
struct QuoteTracker {
    php: bool,
    pos: usize,
    lex: Lex,
    esc: bool,
}

impl QuoteTracker {
    fn new(class: SinkClass) -> Self {
        QuoteTracker { php: class == SinkClass::Code, pos: 0, lex: Lex::Plain, esc: false }
    }

    /// The quoting state just before byte `p`.
    fn state_at(&mut self, s: &[u8], p: usize) -> Quote {
        while self.pos < p {
            let b = s[self.pos];
            let next = s.get(self.pos + 1).copied();
            self.pos += 1;
            if self.esc {
                self.esc = false;
                continue;
            }
            match self.lex {
                Lex::Plain => match b {
                    b'\\' if !self.php => self.esc = true,
                    b'\'' => self.lex = Lex::Single,
                    b'"' => self.lex = Lex::Double,
                    b'#' if self.php => self.lex = Lex::LineComment,
                    b'/' if self.php && next == Some(b'/') => self.lex = Lex::LineComment,
                    b'/' if self.php && next == Some(b'*') => {
                        self.lex = Lex::BlockComment;
                        self.pos += 1;
                    }
                    _ => {}
                },
                Lex::Single => match b {
                    b'\\' if self.php => self.esc = true,
                    b'\'' => self.lex = Lex::Plain,
                    _ => {}
                },
                Lex::Double => match b {
                    b'\\' => self.esc = true,
                    b'"' => self.lex = Lex::Plain,
                    _ => {}
                },
                Lex::LineComment => {
                    if b == b'\n' {
                        self.lex = Lex::Plain;
                    }
                }
                Lex::BlockComment => {
                    if b == b'*' && next == Some(b'/') {
                        self.lex = Lex::Plain;
                        self.pos += 1;
                    }
                }
            }
        }
        // A block-comment skip can step one past `p`; that byte is `/`.
        match self.lex {
            Lex::Single => Quote::Single,
            Lex::Double => Quote::Double,
            _ => Quote::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem(vals: &[(Source, &str)]) -> InputMemory {
        let mut m = InputMemory::new();
        for (s, v) in vals {
            m.remember(*s, v.as_bytes(), CORR_DEFAULT_MIN_VALUE_BYTES);
        }
        m
    }

    fn kind(m: &InputMemory, arg: &str, c: SinkClass) -> Option<MatchKind> {
        m.find(arg.as_bytes(), c).map(|h| h.kind)
    }

    #[test]
    fn short_values_are_not_remembered() {
        let m = mem(&[(Source::Get, "1"), (Source::Get, "en"), (Source::Get, "1234567")]);
        assert!(m.is_empty());
        assert_eq!(kind(&m, "echo 1234567", SinkClass::Command), None);
        let mut m = InputMemory::new();
        m.remember(Source::Get, b"abc", 0); // never below the gram size
        assert!(m.is_empty());
        m.remember(Source::Get, b"abcd", 0);
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn whole_argument_matches_every_class_and_reports_the_source() {
        let m = mem(&[(Source::Post, "echo MARKER_12345"), (Source::Cookie, "/srv/app/tpl/a.php")]);
        for c in [SinkClass::Command, SinkClass::Code, SinkClass::Path] {
            let h = m.find(b"echo MARKER_12345", c).unwrap();
            assert_eq!((h.source, h.kind), (Source::Post, MatchKind::Whole), "{c:?}");
        }
        let h = m.find(b"/srv/app/tpl/a.php", SinkClass::Path).unwrap();
        assert_eq!((h.source, h.kind), (Source::Cookie, MatchKind::Whole));
    }

    #[test]
    fn start_of_argument_counts_for_command_and_code_only() {
        let m = mem(&[(Source::Get, "whoami_x")]);
        assert_eq!(kind(&m, "whoami_x 2>&1", SinkClass::Command), Some(MatchKind::Start));
        assert_eq!(kind(&m, "whoami_x();", SinkClass::Code), Some(MatchKind::Start));
        assert_eq!(kind(&m, "whoami_x.php", SinkClass::Path), None);
    }

    #[test]
    fn path_sinks_never_match_inside() {
        // The "template name" shape: a value concatenated into a longer path.
        let m = mem(&[(Source::Get, "dashboard"), (Source::Get, "../../etc/passwd")]);
        assert_eq!(kind(&m, "/srv/app/tpl/dashboard.php", SinkClass::Path), None);
        assert_eq!(kind(&m, "tpl/../../etc/passwd", SinkClass::Path), None);
    }

    #[test]
    fn plain_word_inside_a_command_is_not_a_match() {
        let m = mem(&[(Source::Get, "status_nginx"), (Source::Get, "hello world"), (Source::Get, "photo-1.jpeg")]);
        assert_eq!(kind(&m, "systemctl show status_nginx", SinkClass::Command), None);
        assert_eq!(kind(&m, "grep -r hello world /data", SinkClass::Command), None);
        assert_eq!(kind(&m, "convert /up/photo-1.jpeg out.png", SinkClass::Command), None);
    }

    #[test]
    fn shell_operators_inside_a_command_match() {
        let m = mem(&[(Source::Get, "8.8.8.8; echo MARKER_1")]);
        assert_eq!(kind(&m, "ping -c1 8.8.8.8; echo MARKER_1", SinkClass::Command), Some(MatchKind::Inside));
        let m = mem(&[(Source::Get, "a$(echo MARKER)")]);
        assert_eq!(kind(&m, "ls a$(echo MARKER)", SinkClass::Command), Some(MatchKind::Inside));
    }

    #[test]
    fn escapeshellarg_shape_is_inert() {
        // escapeshellarg wraps in single quotes; a value with no quote of its
        // own is then pure data, whatever else it contains.
        let m = mem(&[(Source::Get, "foo; echo MARKER_1"), (Source::Post, "report (final).pdf")]);
        assert_eq!(kind(&m, "grep -r 'foo; echo MARKER_1' /data", SinkClass::Command), None);
        assert_eq!(kind(&m, "pdfinfo 'report (final).pdf' 2>&1", SinkClass::Command), None);
        // The same bytes outside the quotes do count.
        assert_eq!(kind(&m, "grep -r 'x' foo; echo MARKER_1", SinkClass::Command), Some(MatchKind::Inside));
        // A closing quote right before the value means it is NOT quoted.
        assert_eq!(kind(&m, "echo 'a'foo; echo MARKER_1", SinkClass::Command), Some(MatchKind::Inside));
        // A backslash-escaped quote outside quotes does not open a literal.
        assert_eq!(kind(&m, "echo \\'foo; echo MARKER_1", SinkClass::Command), Some(MatchKind::Inside));
    }

    #[test]
    fn value_with_its_own_quote_is_not_exempt_inside_single_quotes() {
        let m = mem(&[(Source::Get, "a'; echo MARKER; '")]);
        assert_eq!(kind(&m, "grep 'a'; echo MARKER; '' f", SinkClass::Command), Some(MatchKind::Inside));
    }

    #[test]
    fn double_quoted_shell_word_needs_an_active_character() {
        let m = mem(&[(Source::Get, "Tom & Jerry"), (Source::Get, "x$(echo MARK)")]);
        assert_eq!(kind(&m, "grep \"Tom & Jerry\" f", SinkClass::Command), None);
        assert_eq!(kind(&m, "grep \"x$(echo MARK)\" f", SinkClass::Command), Some(MatchKind::Inside));
    }

    #[test]
    fn code_inside_rules() {
        let m = mem(&[
            (Source::Post, "define('MARKER_1', 1);"),
            (Source::Get, "user_name"),
            (Source::Get, "1234.5678"),
            (Source::Get, "Hello (world)"),
        ]);
        // Unquoted code position with syntax characters: match.
        assert_eq!(kind(&m, "$x = 1; define('MARKER_1', 1);", SinkClass::Code), Some(MatchKind::Inside));
        // An identifier or a number spliced into code: not a match.
        assert_eq!(kind(&m, "return $row->user_name;", SinkClass::Code), None);
        assert_eq!(kind(&m, "return 2 * 1234.5678;", SinkClass::Code), None);
        // var_export / addslashes shape: inert inside a '...' literal.
        assert_eq!(kind(&m, "$t = 'Hello (world)';", SinkClass::Code), None);
        // ... inert inside "..." too (no $, quote or backslash in the value).
        assert_eq!(kind(&m, "$t = \"Hello (world)\";", SinkClass::Code), None);
        // ... but syntax when unquoted.
        assert_eq!(kind(&m, "$t = Hello (world);", SinkClass::Code), Some(MatchKind::Inside));
    }

    #[test]
    fn php_comments_do_not_flip_the_quote_state() {
        let m = mem(&[(Source::Get, "Hello (world)")]);
        assert_eq!(kind(&m, "// it's fine\n$t = 'Hello (world)';", SinkClass::Code), None);
        assert_eq!(kind(&m, "/* it's */ $t = 'Hello (world)';", SinkClass::Code), None);
        assert_eq!(kind(&m, "# it's\n$t = Hello (world);", SinkClass::Code), Some(MatchKind::Inside));
        // An escaped quote inside a literal does not end it.
        assert_eq!(kind(&m, "$t = 'it\\'s Hello (world)';", SinkClass::Code), None);
    }

    #[test]
    fn dollar_in_a_double_quoted_php_string_matches() {
        let m = mem(&[(Source::Get, "{${define(1,2)}}")]);
        assert_eq!(kind(&m, "$t = \"{${define(1,2)}}\";", SinkClass::Code), Some(MatchKind::Inside));
    }

    #[test]
    fn long_values_match_by_prefix_and_length() {
        let long = "echo MARKER; ".repeat(40); // 520 bytes
        let m = mem(&[(Source::Post, &long)]);
        assert_eq!(kind(&m, &long, SinkClass::Code), Some(MatchKind::Whole));
        assert_eq!(kind(&m, &format!("{long} extra"), SinkClass::Code), Some(MatchKind::Start));
        assert_eq!(kind(&m, &format!("$a=1; {long}"), SinkClass::Code), Some(MatchKind::Inside));
        // A value longer than the classify window is never quote-exempt.
        let huge = "a".repeat(CORR_MAX_CLASSIFY_BYTES + 1);
        let m = mem(&[(Source::Post, &huge)]);
        assert_eq!(kind(&m, &format!("$t = '{huge}';"), SinkClass::Code), Some(MatchKind::Inside));
    }

    #[test]
    fn capacity_is_bounded_and_first_come() {
        let mut m = InputMemory::new();
        for i in 0..(CORR_MAX_VALUES + 10) {
            m.remember(Source::Get, format!("value-number-{i:04}").as_bytes(), 8);
        }
        assert_eq!(m.len(), CORR_MAX_VALUES);
        assert!(m.find(b"value-number-0000", SinkClass::Command).is_some());
        assert!(m.find(format!("value-number-{:04}", CORR_MAX_VALUES + 5).as_bytes(), SinkClass::Command).is_none());
    }

    #[test]
    fn clear_zeroes_the_buffer() {
        let mut m = mem(&[(Source::Get, "echo MARKER_12345")]);
        assert!(m.buf.iter().any(|&b| b != 0));
        m.clear();
        assert!(m.is_empty());
        assert!(m.buf.iter().all(|&b| b == 0));
        assert!(m.filter.iter().all(|&w| w == 0));
        assert_eq!(kind(&m, "echo MARKER_12345", SinkClass::Command), None);
    }

    #[test]
    fn scan_is_capped_and_adversarial_input_is_bounded() {
        let m = mem(&[(Source::Get, "echo MARKER_12345")]);
        let mut big = vec![b'x'; CORR_MAX_SCAN_BYTES];
        big.extend_from_slice(b"; echo MARKER_12345");
        assert!(m.find(&big, SinkClass::Command).is_none(), "past the scan cap");
        // Many near-miss candidates: must return quickly (verify budget).
        let mut m = InputMemory::new();
        let v = [b'a'; CORR_MAX_VALUE_BYTES];
        for _ in 0..CORR_MAX_VALUES {
            let mut x = v;
            x[CORR_MAX_VALUE_BYTES - 1] = b'b';
            m.remember(Source::Get, &x, 8);
        }
        let arg = vec![b'a'; 4 * 1024 * 1024];
        let t = std::time::Instant::now();
        assert!(m.find(&arg, SinkClass::Code).is_none());
        assert!(t.elapsed().as_secs() < 2);
    }

    #[test]
    fn binary_and_tiny_arguments_are_safe() {
        let m = mem(&[(Source::Get, "\0\0\0\0\0\0\0\0"), (Source::Get, "\u{e9}t\u{e9} \u{e0} Paris")]);
        assert_eq!(kind(&m, "", SinkClass::Command), None);
        assert_eq!(kind(&m, "abc", SinkClass::Command), None);
        assert_eq!(kind(&m, "x \0\0\0\0\0\0\0\0", SinkClass::Command), None);
        assert_eq!(kind(&m, "grep \u{e9}t\u{e9} \u{e0} Paris", SinkClass::Command), None);
    }
}
