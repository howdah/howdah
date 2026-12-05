//! Bounded, streaming extractor of the STRING VALUES in a JSON request body.
//!
//! Design: `docs/superpowers/specs/2026-12-06-howdah-correlation-sources-design.md`.
//!
//! This is a lexer, not a parser, and not a validator. It is fed the body in
//! whatever chunks the SAPI reads it in and reports each string value (never
//! an object key) once, decoded the way `json_decode` would hand it to the
//! script: `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t` and `\uXXXX`
//! (surrogate pairs included) are resolved.
//!
//! * A string is a key exactly when the next byte that is not whitespace is a
//!   `:`. That needs no stack, so nesting depth costs nothing and there is no
//!   depth past which values are skipped.
//! * Bounds: the first [`JSON_MAX_SCAN_BYTES`] bytes of the body are read, the
//!   rest is ignored (`capped()` says so); the first [`JSON_VALUE_BYTES`]
//!   decoded bytes of a value are kept (its full decoded length is counted).
//!   One pass, constant work per byte, no allocation.
//! * Malformed input never panics and never fails: unknown escapes yield the
//!   escaped byte, a lone surrogate yields U+FFFD, a bad `\u` is dropped, and
//!   text outside strings is skipped. Being lenient only ever means reporting
//!   a string that a strict parser would have refused.
//!
//! Pure and wasm-compatible like the rest of the core.

/// Bytes of a body that are lexed. A string that starts or ends past this is
/// not reported.
pub const JSON_MAX_SCAN_BYTES: usize = 256 * 1024;
/// Decoded bytes kept of one string value (the Layer 2 default
/// `max_value_bytes`). A longer value is reported by this prefix.
pub const JSON_VALUE_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    /// Outside any string.
    Out,
    /// Inside a string.
    Str,
    /// Just after a backslash inside a string.
    Esc,
    /// Inside `\uXXXX`: hex digits still expected.
    Hex(u8),
    /// A string inside a container has ended; the next byte that is not
    /// whitespace says whether it was a key (`:`) or a value.
    After,
}

/// The streaming state. About 16 KiB (the value buffer); keep one per worker.
pub struct JsonStrings {
    st: St,
    depth: u32,
    scanned: usize,
    capped: bool,
    /// Stored bytes of the current string.
    len: usize,
    /// Decoded length of the current string (saturating).
    full: usize,
    /// Code unit being read by `Hex`.
    unit: u16,
    /// A high surrogate waiting for its low half (0 = none).
    hi: u16,
    buf: [u8; JSON_VALUE_BYTES],
}

impl Default for JsonStrings {
    fn default() -> Self {
        Self::new()
    }
}

/// True when a `Content-Type` names JSON: `application/json`, `text/json`,
/// or any `+json` structured suffix. Parameters and case are ignored.
pub fn content_type_is_json(ct: &[u8]) -> bool {
    let end = ct.iter().position(|&b| b == b';').unwrap_or(ct.len());
    let t = ct[..end].trim_ascii();
    if t.len() > 128 {
        return false;
    }
    let ends = |s: &[u8]| t.len() >= s.len() && t[t.len() - s.len()..].eq_ignore_ascii_case(s);
    t.eq_ignore_ascii_case(b"application/json") || t.eq_ignore_ascii_case(b"text/json") || ends(b"+json")
}

/// True when the first byte of a body that is not JSON whitespace opens a
/// JSON container. `None` when `head` is all whitespace (undecided).
pub fn looks_like_json(head: &[u8]) -> Option<bool> {
    head.iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        .map(|b| matches!(b, b'{' | b'['))
}

impl JsonStrings {
    pub fn new() -> Self {
        JsonStrings {
            st: St::Out,
            depth: 0,
            scanned: 0,
            capped: false,
            len: 0,
            full: 0,
            unit: 0,
            hi: 0,
            buf: [0; JSON_VALUE_BYTES],
        }
    }

    /// The scan cap was reached: later strings were not reported.
    pub fn capped(&self) -> bool {
        self.capped
    }

    /// Start over for a new body and zero the bytes that were used.
    pub fn reset(&mut self) {
        self.buf.fill(0);
        self.st = St::Out;
        self.depth = 0;
        self.scanned = 0;
        self.capped = false;
        self.len = 0;
        self.full = 0;
        self.unit = 0;
        self.hi = 0;
    }

    fn push(&mut self, b: u8) {
        if self.len < JSON_VALUE_BYTES {
            self.buf[self.len] = b;
            self.len += 1;
        }
        self.full = self.full.saturating_add(1);
    }

    fn push_char(&mut self, c: u32) {
        let ch = char::from_u32(c).unwrap_or('\u{FFFD}');
        let mut tmp = [0u8; 4];
        for &b in ch.encode_utf8(&mut tmp).as_bytes() {
            self.push(b);
        }
    }

    /// A pending high surrogate was not followed by its low half.
    fn flush_hi(&mut self) {
        if self.hi != 0 {
            self.hi = 0;
            self.push_char(0xFFFD);
        }
    }

    fn unit_done(&mut self) {
        let u = self.unit as u32;
        if self.hi != 0 {
            let hi = self.hi as u32;
            self.hi = 0;
            if (0xDC00..0xE000).contains(&u) {
                self.push_char(0x10000 + ((hi - 0xD800) << 10) + (u - 0xDC00));
                return;
            }
            self.push_char(0xFFFD);
        }
        if (0xD800..0xDC00).contains(&u) {
            self.hi = self.unit;
        } else {
            // A lone low surrogate is not a scalar value: push_char maps it
            // to U+FFFD.
            self.push_char(u);
        }
    }

    fn emit(&mut self, on_value: &mut dyn FnMut(&[u8], usize)) {
        on_value(&self.buf[..self.len], self.full);
    }

    /// Lex the next chunk of the body. `on_value(prefix, full_len)` is called
    /// once per completed string value: `prefix` is its first
    /// [`JSON_VALUE_BYTES`] decoded bytes, `full_len` its decoded length.
    pub fn feed(&mut self, chunk: &[u8], on_value: &mut dyn FnMut(&[u8], usize)) {
        if self.capped {
            return;
        }
        let room = JSON_MAX_SCAN_BYTES - self.scanned;
        let take = chunk.len().min(room);
        for &b in &chunk[..take] {
            self.step(b, on_value);
        }
        self.scanned += take;
        if take < chunk.len() || self.scanned >= JSON_MAX_SCAN_BYTES {
            // Past the cap. A string that is complete and only waiting to
            // learn whether it was a key is dropped with everything else: the
            // flag tells the caller the report is incomplete.
            self.capped = true;
            self.st = St::Out;
        }
    }

    /// The body has ended: report a string that was complete but still
    /// waiting for the byte after it. Idempotent.
    pub fn finish(&mut self, on_value: &mut dyn FnMut(&[u8], usize)) {
        if self.st == St::After {
            self.st = St::Out;
            self.emit(on_value);
        }
    }

    fn step(&mut self, b: u8, on_value: &mut dyn FnMut(&[u8], usize)) {
        match self.st {
            St::After => match b {
                b' ' | b'\t' | b'\n' | b'\r' => {}
                b':' => self.st = St::Out, // it was a key
                _ => {
                    self.st = St::Out;
                    self.emit(on_value);
                    self.out(b);
                }
            },
            St::Out => self.out(b),
            St::Str => match b {
                b'"' => {
                    self.flush_hi();
                    if self.depth == 0 {
                        // A top-level string: there are no keys out here.
                        self.st = St::Out;
                        self.emit(on_value);
                    } else {
                        self.st = St::After;
                    }
                }
                b'\\' => self.st = St::Esc,
                _ => {
                    self.flush_hi();
                    self.push(b);
                }
            },
            St::Esc => {
                self.st = St::Str;
                if b == b'u' {
                    self.unit = 0;
                    self.st = St::Hex(4);
                    return;
                }
                self.flush_hi();
                self.push(match b {
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    other => other, // `"`, `\`, `/`, and anything unknown
                });
            }
            St::Hex(left) => {
                let d = match b {
                    b'0'..=b'9' => b - b'0',
                    b'a'..=b'f' => b - b'a' + 10,
                    b'A'..=b'F' => b - b'A' + 10,
                    _ => {
                        // Not a \uXXXX after all: drop it, re-read this byte.
                        self.st = St::Str;
                        self.step(b, on_value);
                        return;
                    }
                };
                self.unit = (self.unit << 4) | d as u16;
                if left == 1 {
                    self.st = St::Str;
                    self.unit_done();
                } else {
                    self.st = St::Hex(left - 1);
                }
            }
        }
    }

    fn out(&mut self, b: u8) {
        match b {
            b'"' => {
                self.len = 0;
                self.full = 0;
                self.hi = 0;
                self.st = St::Str;
            }
            b'{' | b'[' => self.depth = self.depth.saturating_add(1),
            b'}' | b']' => self.depth = self.depth.saturating_sub(1),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values_chunked(doc: &[u8], step: usize) -> (Vec<(Vec<u8>, usize)>, bool) {
        let mut j = JsonStrings::new();
        let mut out = Vec::new();
        let mut cb = |v: &[u8], n: usize| out.push((v.to_vec(), n));
        for c in doc.chunks(step.max(1)) {
            j.feed(c, &mut cb);
        }
        j.finish(&mut cb);
        (out, j.capped())
    }

    /// Test documents spell a JSON unicode escape as `~XXXX`.
    fn strings(doc: &str) -> Vec<String> {
        let doc = doc.replace('~', "\\u");
        values_chunked(doc.as_bytes(), usize::MAX)
            .0
            .into_iter()
            .map(|(v, _)| String::from_utf8_lossy(&v).into_owned())
            .collect()
    }

    #[test]
    fn values_not_keys() {
        assert_eq!(strings(r#"{"cmd":"echo MARKER_12345","n":5,"ok":true,"x":null}"#), ["echo MARKER_12345"]);
        assert_eq!(strings(r#"{"a" : "one", "b":["two","three"],"c":{"d":"four"}}"#), ["one", "two", "three", "four"]);
        assert_eq!(strings(r#"["a","b"]"#), ["a", "b"]);
        // A top-level string is a value; so is a string that ends the body.
        assert_eq!(strings(r#""alone""#), ["alone"]);
        assert_eq!(strings(r#"["cut off""#), ["cut off"]);
        assert!(strings("").is_empty() && strings("12345").is_empty() && strings("{}").is_empty());
    }

    #[test]
    fn escapes_are_decoded_like_json_decode() {
        assert_eq!(strings(r#"["a\"b\\c\/d\n\r\t\b\f"]"#), ["a\"b\\c/d\n\r\t\u{8}\u{c}"]);
        assert_eq!(strings(r#"["~0041~00e9~20ac"]"#), ["A\u{e9}\u{20ac}"]);
        assert_eq!(strings(r#"["~00E9~20AC"]"#), ["\u{e9}\u{20ac}"]);
        assert_eq!(strings(r#"["~d83d~de00 ok"]"#), ["\u{1F600} ok"]);
        assert_eq!(strings(r#"["echo~0020MARKER"]"#), ["echo MARKER"]);
        // An escaped quote does not end the string; a colon in a string is data.
        assert_eq!(strings(r#"{"k":"a\":b"}"#), ["a\":b"]);
        // NUL is a byte like any other.
        assert_eq!(strings(r#"["a~0000b"]"#), ["a\0b"]);
    }

    #[test]
    fn malformed_input_is_tolerated() {
        // Lone surrogates become U+FFFD; a pair split by text is two lone ones.
        assert_eq!(strings(r#"["~d83d"]"#), ["\u{FFFD}"]);
        assert_eq!(strings(r#"["~de00x"]"#), ["\u{FFFD}x"]);
        assert_eq!(strings(r#"["~d83dx~de00"]"#), ["\u{FFFD}x\u{FFFD}"]);
        assert_eq!(strings(r#"["~d83d\n"]"#), ["\u{FFFD}\n"]);
        assert_eq!(strings(r#"["~d83d~0041"]"#), ["\u{FFFD}A"]);
        assert_eq!(strings(r#"["~d83d~d83d~de00"]"#), ["\u{FFFD}\u{1F600}"]);
        // A bad escape is dropped and the bytes after it are kept.
        assert_eq!(strings(r#"["a~12zz"]"#), ["azz"]);
        assert_eq!(strings(r#"["a~"]"#), ["a"]);
        // Unknown escape: the escaped byte.
        assert_eq!(strings(r#"["a\qb"]"#), ["aqb"]);
        // Unbalanced brackets, garbage between tokens, an unterminated string.
        assert_eq!(strings(r#"}}]] "x" {{{ "k":"v" junk "w""#), ["x", "v", "w"]);
        assert!(strings(r#"["never closed"#).is_empty());
        // Invalid UTF-8 passes through as bytes.
        assert_eq!(values_chunked(b"[\"\xff\xfe ok\"]", 99).0[0].0, b"\xff\xfe ok");
    }

    #[test]
    fn chunk_boundaries_do_not_matter() {
        let doc = r#"{"a":"one ~00e9~d83d~de00\\\" two","b":[ "x" , {"k" : "deep value"}], "c":"end"}"#.replace('~', "\\u");
        let whole = values_chunked(doc.as_bytes(), usize::MAX);
        assert_eq!(whole.0.len(), 4);
        assert_eq!(whole.0[0].0, "one \u{e9}\u{1F600}\\\" two".as_bytes());
        for step in 1..12 {
            assert_eq!(values_chunked(doc.as_bytes(), step), whole, "step {step}");
        }
    }

    #[test]
    fn nesting_needs_no_depth_limit() {
        let mut doc = "[".repeat(5000);
        doc.push_str("\"deep one\"");
        doc.push_str(&"]".repeat(5000));
        assert_eq!(strings(&doc), ["deep one"]);
        let mut doc = "{\"k\":".repeat(3000);
        doc.push_str("\"deep two\"");
        doc.push_str(&"}".repeat(3000));
        assert_eq!(strings(&doc), ["deep two"]);
    }

    #[test]
    fn long_values_are_reported_by_prefix_and_length() {
        let long = "x".repeat(JSON_VALUE_BYTES + 500);
        let (v, capped) = values_chunked(format!("[\"{long}\",\"next\"]").as_bytes(), 4096);
        assert!(!capped);
        assert_eq!(v[0].0.len(), JSON_VALUE_BYTES);
        assert_eq!(v[0].1, JSON_VALUE_BYTES + 500);
        assert_eq!(v[1], (b"next".to_vec(), 4));
    }

    #[test]
    fn the_scan_cap_is_a_hard_stop() {
        let mut doc = b"[\"first value\",".to_vec();
        doc.resize(JSON_MAX_SCAN_BYTES, b' ');
        doc.extend_from_slice(b"\"past the cap\"]");
        for step in [1 << 20, 8192, 4097] {
            let (v, capped) = values_chunked(&doc, step);
            assert!(capped, "step {step}");
            assert_eq!(v, vec![(b"first value".to_vec(), 11)], "step {step}");
        }
        // A string cut by the cap is not reported, and nothing is afterwards.
        let mut doc = vec![b' '; JSON_MAX_SCAN_BYTES - 6];
        doc.extend_from_slice(b"[\"abcdefgh\",\"later\"]");
        let (v, capped) = values_chunked(&doc, 8192);
        assert!(capped && v.is_empty(), "{v:?}");
        // Exactly at the cap with a complete document: everything reported.
        let mut doc = b"[\"edge\"]".to_vec();
        doc.resize(JSON_MAX_SCAN_BYTES - 1, b' ');
        assert_eq!(values_chunked(&doc, 8192), (vec![(b"edge".to_vec(), 4)], false));
    }

    #[test]
    fn reset_zeroes_the_buffer() {
        let mut j = JsonStrings::new();
        j.feed(b"[\"echo MARKER_12345\"", &mut |_, _| {});
        assert!(j.buf.iter().any(|&b| b != 0));
        j.reset();
        assert!(j.buf.iter().all(|&b| b == 0));
        let mut seen = 0;
        j.finish(&mut |_, _| seen += 1);
        assert_eq!(seen, 0, "a pending string does not survive reset");
    }

    #[test]
    fn content_type_and_sniffing() {
        for ct in ["application/json", "Application/JSON; charset=utf-8", " text/json", "application/vnd.api+json", "application/problem+JSON;x=1"] {
            assert!(content_type_is_json(ct.as_bytes()), "{ct}");
        }
        for ct in ["", "text/plain", "application/jsonp", "application/x-www-form-urlencoded", "json", "application/json-seq"] {
            assert!(!content_type_is_json(ct.as_bytes()), "{ct}");
        }
        assert_eq!(looks_like_json(b"  \r\n{\"a\":1}"), Some(true));
        assert_eq!(looks_like_json(b"[1]"), Some(true));
        assert_eq!(looks_like_json(b"a=1&b=2"), Some(false));
        assert_eq!(looks_like_json(b"\"text\""), Some(false));
        assert_eq!(looks_like_json(b" \n"), None);
    }
}
