//! A small SQL lexer and the span judgment behind `sql_injection_at_query`.
//!
//! Design: `docs/superpowers/specs/2026-12-06-howdah-sqli-final-query-design.md`.
//!
//! The question asked here is narrow: given the query text an application is
//! about to send and the byte span `[s, e)` that a request value occupies in
//! it, did the value stay inside one literal, one comment, one token or a
//! plain list of tokens, or did it become query structure?
//!
//! * [`Lexer`] is hand written, never fails, never allocates and only moves
//!   forward: unknown bytes are punctuation, an unterminated literal or comment
//!   runs to the end of the text.
//! * [`SpanJudge`] answers for spans whose starts do not decrease, so judging
//!   every occurrence in a query is one pass plus a bounded walk per
//!   occurrence that sits outside a literal.
//! * Two readings ([`Dialect`]): MySQL (backslash escapes, `#` comments,
//!   `/*! */` is code) and ANSI (everything else).
//!
//! Pure and wasm-compatible like the rest of the core.

/// Which SQL the text will be read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    /// MySQL / MariaDB: `\` escapes inside string literals, `#` starts a
    /// comment, `-- ` needs whitespace after it, `/*! ... */` is executed.
    MySql,
    /// SQLite, PostgreSQL and the rest: `\` is an ordinary byte in a literal
    /// (except a PostgreSQL `E'...'` literal), `--` always starts a comment.
    Ansi,
    /// Not known: only what is an event under both readings is reported.
    Unknown,
}

/// How a request value changed the query. Carries nothing of either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlKind {
    /// The value is the entire statement.
    WholeQuery,
    /// It started inside a `'...'` or `"..."` literal and ended it.
    BreaksString,
    /// It started inside a `` `...` `` identifier and ended it.
    BreaksQuotedIdent,
    /// It opened a comment, or started inside one and left it.
    CommentBoundary,
    /// Outside any literal, starting with a number, and more than a number.
    NumericTokens,
    /// Outside any literal, and more than a word or a plain list.
    Tokens,
}

impl SqlKind {
    pub fn label(self) -> &'static str {
        match self {
            SqlKind::WholeQuery => "is the whole query",
            SqlKind::BreaksString => "breaks out of a string literal",
            SqlKind::BreaksQuotedIdent => "breaks out of a quoted identifier",
            SqlKind::CommentBoundary => "spans a comment boundary",
            SqlKind::NumericTokens => "adds tokens in a numeric context",
            SqlKind::Tokens => "adds tokens outside a literal",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tok {
    Ws,
    Word,
    Num,
    /// `'...'` or `"..."`.
    Str,
    /// `` `...` ``.
    QIdent,
    Comment,
    /// One byte of anything else; also MySQL's `/*!` marker (`exec`).
    Punct,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Token {
    pub kind: Tok,
    pub start: usize,
    pub end: usize,
    /// `Str`/`QIdent`/block `Comment`: its terminator was found.
    pub closed: bool,
    /// `Punct` only: this is MySQL's `/*!` executable-comment opener.
    pub exec: bool,
    /// `Str` only: a backslash escapes the next byte in this literal.
    pub bs: bool,
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

fn is_word_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$' || b >= 0x80
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// The tokenizer. `Copy` so a judgment can walk ahead on a copy.
#[derive(Clone, Copy)]
pub(crate) struct Lexer<'a> {
    s: &'a [u8],
    pos: usize,
    mysql: bool,
}

impl<'a> Lexer<'a> {
    pub(crate) fn new(s: &'a [u8], mysql: bool) -> Self {
        Lexer { s, pos: 0, mysql }
    }

    fn at(&self, i: usize) -> Option<u8> {
        self.s.get(i).copied()
    }

    /// The next token, or `None` at the end. Tokens tile the text: each starts
    /// where the previous one ended, and every token is at least one byte.
    pub(crate) fn next_token(&mut self) -> Option<Token> {
        let s = self.s;
        let start = self.pos;
        let b = *s.get(start)?;
        let mut tok = Token { kind: Tok::Punct, start, end: start + 1, closed: true, exec: false, bs: false };
        let mut i = start + 1;
        match b {
            _ if is_ws(b) => {
                while i < s.len() && is_ws(s[i]) {
                    i += 1;
                }
                tok.kind = Tok::Ws;
            }
            b'\'' | b'"' => {
                // PostgreSQL `E'...'`: backslash escapes in an otherwise ANSI text.
                let e_prefix = b == b'\''
                    && start >= 1
                    && matches!(s[start - 1], b'E' | b'e')
                    && (start < 2 || !is_word(s[start - 2]));
                let bs = self.mysql || e_prefix;
                tok.kind = Tok::Str;
                tok.bs = bs;
                tok.closed = false;
                while i < s.len() {
                    let c = s[i];
                    if bs && c == b'\\' {
                        i += 2;
                    } else if c == b {
                        if self.at(i + 1) == Some(b) {
                            i += 2;
                        } else {
                            i += 1;
                            tok.closed = true;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                i = i.min(s.len());
            }
            b'`' => {
                tok.kind = Tok::QIdent;
                tok.closed = false;
                while i < s.len() {
                    if s[i] == b'`' {
                        if self.at(i + 1) == Some(b'`') {
                            i += 2;
                        } else {
                            i += 1;
                            tok.closed = true;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                i = i.min(s.len());
            }
            b'-' if self.at(i) == Some(b'-') && (!self.mysql || self.at(i + 1).is_none_or(|c| c <= b' ')) => {
                tok.kind = Tok::Comment;
                while i < s.len() && s[i] != b'\n' {
                    i += 1;
                }
            }
            b'#' if self.mysql => {
                tok.kind = Tok::Comment;
                while i < s.len() && s[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if self.at(i) == Some(b'*') => {
                if self.mysql && self.at(i + 1) == Some(b'!') {
                    // Executed by MySQL: the body is code. Swallow the opener
                    // and its optional version digits as one marker token.
                    i += 2;
                    while i < s.len() && s[i].is_ascii_digit() {
                        i += 1;
                    }
                    tok.exec = true;
                } else {
                    tok.kind = Tok::Comment;
                    tok.closed = false;
                    i += 1;
                    while i < s.len() {
                        if s[i] == b'*' && self.at(i + 1) == Some(b'/') {
                            i += 2;
                            tok.closed = true;
                            break;
                        }
                        i += 1;
                    }
                }
            }
            b'0'..=b'9' => {
                i = self.number(start);
                tok.kind = Tok::Num;
            }
            b'.' if self.at(i).is_some_and(|c| c.is_ascii_digit()) => {
                i = self.number(start);
                tok.kind = Tok::Num;
            }
            _ if is_word_start(b) => {
                while i < s.len() && is_word(s[i]) {
                    i += 1;
                }
                tok.kind = Tok::Word;
            }
            _ => {}
        }
        tok.end = i;
        self.pos = i;
        Some(tok)
    }

    /// End of the number that starts at `start`: digits, letters, `_`, `.`,
    /// and a sign directly after an exponent `e` that follows only digits and
    /// dots and is followed by a digit (`1e-5`, not `0xe-1`).
    fn number(&self, start: usize) -> usize {
        let s = self.s;
        let mut i = start;
        let mut plain = true; // only digits and dots so far
        while i < s.len() {
            let c = s[i];
            if c.is_ascii_digit() || c == b'.' {
                i += 1;
            } else if is_word(c) {
                let exp = plain && matches!(c, b'e' | b'E') && i > start;
                plain = false;
                i += 1;
                if exp
                    && matches!(self.at(i), Some(b'+' | b'-'))
                    && self.at(i + 1).is_some_and(|d| d.is_ascii_digit())
                {
                    i += 1;
                }
            } else {
                break;
            }
        }
        i
    }
}

/// What [`SpanJudge::judge`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The value became query structure.
    Event(SqlKind),
    /// The span lies inside the content of a string literal whose quote
    /// character is the payload. Not an event under this reading.
    InString(u8),
    /// Not an event: one token, a plain list, inside a comment or a quoted
    /// identifier, or out of range.
    Clear,
}

/// Bytes of token walking (outside literals) one [`SpanJudge`] will do before
/// it gives up and answers [`Verdict::Clear`] for everything.
pub const SQL_WALK_BUDGET: usize = 1024 * 1024;

/// Judges spans of one query text under one reading. Starts must not
/// decrease from call to call (a start before the previous one is answered
/// `Clear`).
pub struct SpanJudge<'a> {
    q: &'a [u8],
    lx: Lexer<'a>,
    cur: Option<Token>,
    /// First and one-past-last byte of the statement proper (no surrounding
    /// whitespace, no final `;`). `None` when the text was cut short.
    body: Option<(usize, usize)>,
    walk: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListState {
    /// At the start, or after a comma.
    Item,
    Sign,
    Num,
    Word,
    Dot,
    /// After ASC / DESC.
    Dir,
}

impl<'a> SpanJudge<'a> {
    /// `truncated`: `q` is only the head of a longer text (the whole-query
    /// check is then off).
    pub fn new(q: &'a [u8], mysql: bool, truncated: bool) -> Self {
        let mut lx = Lexer::new(q, mysql);
        let cur = lx.next_token();
        let body = if truncated {
            None
        } else {
            let a = q.iter().position(|&b| !is_ws(b)).unwrap_or(q.len());
            let mut z = q.len();
            while z > a && (is_ws(q[z - 1]) || q[z - 1] == b';') {
                z -= 1;
            }
            (z > a).then_some((a, z))
        };
        SpanJudge { q, lx, cur, body, walk: SQL_WALK_BUDGET }
    }

    /// Judge the span `[s, e)`, the whole of a value.
    pub fn judge(&mut self, s: usize, e: usize) -> Verdict {
        self.judge_ex(s, e, true)
    }

    /// Judge the span `[s, e)`. `whole`: the span's end is the value's end
    /// (false for the stored first bytes of a longer value, whose last byte
    /// says nothing about what the value does next).
    pub fn judge_ex(&mut self, s: usize, e: usize, whole: bool) -> Verdict {
        if s >= e || e > self.q.len() || self.walk == 0 {
            return Verdict::Clear;
        }
        while let Some(t) = self.cur {
            if t.end > s {
                break;
            }
            self.cur = self.lx.next_token();
        }
        let Some(t0) = self.cur else {
            return Verdict::Clear;
        };
        if t0.start > s {
            return Verdict::Clear; // a start before the previous call's
        }
        if let Some((a, z)) = self.body {
            if s <= a && e >= z {
                return Verdict::Event(SqlKind::WholeQuery);
            }
        }
        if s > t0.start {
            match t0.kind {
                Tok::Str | Tok::QIdent => {
                    let content_end = if t0.closed { t0.end - 1 } else { t0.end };
                    return if e <= content_end {
                        if t0.kind == Tok::Str && whole {
                            self.in_string(&t0, e)
                        } else if t0.kind == Tok::Str {
                            Verdict::InString(self.q[t0.start])
                        } else {
                            Verdict::Clear
                        }
                    } else if t0.kind == Tok::Str {
                        Verdict::Event(SqlKind::BreaksString)
                    } else {
                        Verdict::Event(SqlKind::BreaksQuotedIdent)
                    };
                }
                Tok::Comment => {
                    return if e <= t0.end { Verdict::Clear } else { Verdict::Event(SqlKind::CommentBoundary) };
                }
                _ => {}
            }
        }
        // A value that is nothing but quote characters, correctly doubled, is
        // found again one byte early, on the application's opening quote
        // (`'` + `''''` holds `''''` twice). Quotes alone add no token but a
        // literal, so a span of them inside one literal is never an event.
        if t0.kind == Tok::Str && e <= t0.end && self.q[s..e].iter().all(|&b| b == self.q[t0.start]) {
            return Verdict::Clear;
        }
        // In code: read the tokens the span touches.
        let mut lx = self.lx;
        let mut tok = Some(t0);
        let mut st = ListState::Item;
        let mut numeric: Option<bool> = None;
        let mut bad = false;
        while let Some(t) = tok {
            if t.start >= e {
                break;
            }
            let cost = t.end - t.start.max(s);
            if self.walk <= cost {
                self.walk = 0;
                return Verdict::Clear;
            }
            self.walk -= cost;
            match t.kind {
                Tok::Ws => {}
                Tok::Comment => return Verdict::Event(SqlKind::CommentBoundary),
                Tok::Punct if t.exec => return Verdict::Event(SqlKind::CommentBoundary),
                Tok::Str | Tok::QIdent => {
                    numeric.get_or_insert(false);
                    bad = true;
                }
                Tok::Num => {
                    numeric.get_or_insert(true);
                    match st {
                        ListState::Item | ListState::Sign => st = ListState::Num,
                        _ => bad = true,
                    }
                }
                Tok::Word => {
                    numeric.get_or_insert(false);
                    match st {
                        ListState::Item | ListState::Dot => st = ListState::Word,
                        ListState::Num | ListState::Word if is_dir(&self.q[t.start..t.end]) => st = ListState::Dir,
                        _ => bad = true,
                    }
                }
                Tok::Punct => {
                    let c = self.q[t.start];
                    numeric.get_or_insert(matches!(c, b'+' | b'-'));
                    match (c, st) {
                        (b',', ListState::Item | ListState::Num | ListState::Word | ListState::Dir) => {
                            st = ListState::Item
                        }
                        (b'+' | b'-', ListState::Item) => st = ListState::Sign,
                        (b'.', ListState::Word) => st = ListState::Dot,
                        _ => bad = true,
                    }
                }
            }
            if t.end >= e {
                break;
            }
            tok = lx.next_token();
        }
        // A sign with nothing after it is an operator left for the
        // application's text to complete.
        if bad || st == ListState::Sign {
            return Verdict::Event(if numeric == Some(true) { SqlKind::NumericTokens } else { SqlKind::Tokens });
        }
        Verdict::Clear
    }

    /// The span ends inside the content of the string literal `t`. It is
    /// still an event when its LAST byte reaches past the span: a backslash
    /// (MySQL reading) that escapes the application's closing quote. That
    /// cannot come out of correct escaping, which leaves a doubled backslash
    /// there, never a backslash in front of a quote.
    ///
    /// A value whose last byte is the QUOTE is deliberately not an event
    /// here. `'abc''` + the rest is what an unescaped `abc'` produces, and
    /// `'abc'''` is what a correctly doubled `abc'` produces; in both the
    /// value's bytes are followed by a quote, and telling them apart means
    /// guessing at the application's template. The fuzz target found the
    /// false positive; the miss is a value that ends exactly on its quote.
    fn in_string(&mut self, t: &Token, e: usize) -> Verdict {
        let q = self.q;
        let quote = q[t.start];
        let last = q[e - 1];
        if !(t.bs && last == b'\\') {
            return Verdict::InString(quote);
        }
        // Re-read the literal up to the span's end to learn whether that
        // last byte is fresh or the second half of a pair or an escape.
        let cost = e - t.start;
        if self.walk <= cost {
            self.walk = 0;
            return Verdict::Clear;
        }
        self.walk -= cost;
        let mut i = t.start + 1;
        while i < e {
            let c = q[i];
            if (t.bs && c == b'\\') || c == quote {
                if i == e - 1 {
                    // A fresh backslash at the span's last byte matters
                    // when it eats the quote behind it.
                    return if c == b'\\' && q.get(e) == Some(&quote) {
                        Verdict::Event(SqlKind::BreaksString)
                    } else {
                        Verdict::InString(quote)
                    };
                }
                i += 2;
            } else {
                i += 1;
            }
        }
        Verdict::InString(quote)
    }

    /// The token walk budget ran out: every further answer is `Clear`.
    pub fn exhausted(&self) -> bool {
        self.walk == 0
    }
}

fn is_dir(w: &[u8]) -> bool {
    w.eq_ignore_ascii_case(b"asc") || w.eq_ignore_ascii_case(b"desc")
}

/// MySQL reading only. The span sits inside a literal quoted with `quote`,
/// but would it still on a server running with `NO_BACKSLASH_ESCAPES`? True
/// when the span holds a quote that only the value's OWN backslash keeps from
/// closing the literal.
///
/// A span with a backslash right in front of it is never judged here. In
/// correctly escaped text every quote has an odd run of backslashes in front
/// of it and every backslash of the value is doubled, so the value can sit
/// verbatim inside its own escaped form only at an offset that cuts such a
/// run (`\'abc` inside `\\\'abc`, `\\'` inside `\\\\''`); the byte before
/// the span is then a backslash. An unescaped value sits behind the
/// application's own text, which does not end in one.
pub fn own_backslash_quote(q: &[u8], s: usize, e: usize, quote: u8) -> bool {
    let e = e.min(q.len());
    if s > 0 && s < e && q[s - 1] == b'\\' {
        return false;
    }
    let mut i = s;
    while i < e {
        match q[i] {
            b'\\' => {
                if i + 1 < e && q[i + 1] == quote {
                    return true;
                }
                i += 2;
            }
            c if c == quote => i += 2, // a doubled quote, in every reading
            _ => i += 1,
        }
    }
    false
}

/// Judges spans of one query under a [`Dialect`]: one reading, or both for
/// [`Dialect::Unknown`] (an event only when both agree).
pub struct QueryJudge<'a> {
    q: &'a [u8],
    dialect: Dialect,
    a: SpanJudge<'a>,
    b: Option<SpanJudge<'a>>,
}

impl<'a> QueryJudge<'a> {
    pub fn new(q: &'a [u8], dialect: Dialect, truncated: bool) -> Self {
        QueryJudge {
            q,
            dialect,
            a: SpanJudge::new(q, dialect != Dialect::Ansi, truncated),
            b: (dialect == Dialect::Unknown).then(|| SpanJudge::new(q, false, truncated)),
        }
    }

    /// Is the span `[s, e)` an event? `own_bslash`: the value holds a
    /// backslash (so the `NO_BACKSLASH_ESCAPES` question is worth asking).
    /// Starts must not decrease from call to call.
    pub fn judge(&mut self, s: usize, e: usize, own_bslash: bool) -> Option<SqlKind> {
        self.judge_ex(s, e, own_bslash, true)
    }

    /// The span is the stored first bytes of a longer value: only what the
    /// tokens say counts. The two rules that read meaning into a value's own
    /// backslashes need the value's true end and its true alignment, and a
    /// cut value has neither (the first 128 bytes of a long run of
    /// backslashes sit at every offset of its own escaped form).
    pub fn judge_cut(&mut self, s: usize, e: usize) -> Option<SqlKind> {
        self.judge_ex(s, e, false, false)
    }

    fn judge_ex(&mut self, s: usize, e: usize, own_bslash: bool, whole: bool) -> Option<SqlKind> {
        let va = self.a.judge_ex(s, e, whole);
        if let Some(b) = self.b.as_mut() {
            return match (va, b.judge_ex(s, e, whole)) {
                (Verdict::Event(k), Verdict::Event(_)) => Some(k),
                _ => None,
            };
        }
        match va {
            Verdict::Event(k) => Some(k),
            Verdict::InString(quote)
                if self.dialect == Dialect::MySql && own_bslash && own_backslash_quote(self.q, s, e, quote) =>
            {
                Some(SqlKind::BreaksString)
            }
            _ => None,
        }
    }

    pub fn exhausted(&self) -> bool {
        self.a.exhausted() || self.b.as_ref().is_some_and(SpanJudge::exhausted)
    }
}

/// Judge one occurrence: the bytes `[s, e)` of `query`, read as `dialect`.
/// The entry point for tests and the fuzz target; the rule itself goes
/// through `InputMemory::find_sql`.
pub fn judge_span(query: &[u8], s: usize, e: usize, dialect: Dialect) -> Option<SqlKind> {
    let own_bslash = query.get(s..e).is_some_and(|v| v.contains(&b'\\'));
    QueryJudge::new(query, dialect, false).judge(s, e, own_bslash)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(s: &str, mysql: bool) -> Vec<(Tok, &str)> {
        let mut lx = Lexer::new(s.as_bytes(), mysql);
        let mut v = Vec::new();
        let mut at = 0;
        while let Some(t) = lx.next_token() {
            assert_eq!(t.start, at, "tokens tile the text");
            assert!(t.end > t.start);
            at = t.end;
            if t.kind != Tok::Ws {
                v.push((t.kind, &s[t.start..t.end]));
            }
        }
        assert_eq!(at, s.len());
        v
    }

    /// Judge the first occurrence of `val` in `q`.
    fn j(q: &str, val: &str, d: Dialect) -> Option<SqlKind> {
        let s = q.find(val).unwrap_or_else(|| panic!("{val:?} not in {q:?}"));
        judge_span(q.as_bytes(), s, s + val.len(), d)
    }

    const BOTH: [Dialect; 3] = [Dialect::MySql, Dialect::Ansi, Dialect::Unknown];

    #[test]
    fn lexes_the_basic_token_kinds() {
        use Tok::*;
        assert_eq!(
            toks("SELECT a.b, `c d` FROM t1 WHERE x = 'it''s' AND y >= 1.5e-3", true),
            vec![
                (Word, "SELECT"), (Word, "a"), (Punct, "."), (Word, "b"), (Punct, ","), (QIdent, "`c d`"),
                (Word, "FROM"), (Word, "t1"), (Word, "WHERE"), (Word, "x"), (Punct, "="), (Str, "'it''s'"),
                (Word, "AND"), (Word, "y"), (Punct, ">"), (Punct, "="), (Num, "1.5e-3"),
            ]
        );
        assert_eq!(toks("192.168.1.10 0x1F .5 1abc 0xe-1", true), vec![
            (Num, "192.168.1.10"), (Num, "0x1F"), (Num, ".5"), (Num, "1abc"), (Num, "0xe"), (Punct, "-"), (Num, "1"),
        ]);
    }

    #[test]
    fn backslash_escapes_depend_on_the_reading() {
        use Tok::*;
        let q = r"a='it\'s', 'x'";
        assert_eq!(toks(q, true), vec![(Word, "a"), (Punct, "="), (Str, r"'it\'s'"), (Punct, ","), (Str, "'x'")]);
        assert_eq!(
            toks(q, false),
            vec![(Word, "a"), (Punct, "="), (Str, r"'it\'"), (Word, "s"), (Str, "', '"), (Word, "x"), (Str, "'")]
        );
        // PostgreSQL E'' strings take backslash escapes in the ANSI reading.
        assert_eq!(toks(r"SELECT E'a\'b', 'c\'", false), vec![
            (Word, "SELECT"), (Word, "E"), (Str, r"'a\'b'"), (Punct, ","), (Str, r"'c\'"),
        ]);
        // ...but a word that merely ends in E does not make one.
        assert_eq!(toks(r"NAME'a\'", false)[1], (Str, r"'a\'"));
    }

    #[test]
    fn comments_depend_on_the_reading() {
        use Tok::*;
        assert_eq!(toks("1 -- x\n2", true), vec![(Num, "1"), (Comment, "-- x"), (Num, "2")]);
        assert_eq!(toks("1 --x\n2", true), vec![(Num, "1"), (Punct, "-"), (Punct, "-"), (Word, "x"), (Num, "2")]);
        assert_eq!(toks("1 --x\n2", false), vec![(Num, "1"), (Comment, "--x"), (Num, "2")]);
        assert_eq!(toks("1 # x\n2", true), vec![(Num, "1"), (Comment, "# x"), (Num, "2")]);
        assert_eq!(toks("1 # x", false), vec![(Num, "1"), (Punct, "#"), (Word, "x")]);
        assert_eq!(toks("a /* b ' c */ d", true), vec![(Word, "a"), (Comment, "/* b ' c */"), (Word, "d")]);
        assert_eq!(toks("a /* b", true), vec![(Word, "a"), (Comment, "/* b")]);
        assert_eq!(toks("a--", true), vec![(Word, "a"), (Comment, "--")]);
        // MySQL runs /*! */ bodies: code there, a comment elsewhere.
        assert_eq!(toks("/*!50000 x */", true), vec![(Punct, "/*!50000"), (Word, "x"), (Punct, "*"), (Punct, "/")]);
        assert_eq!(toks("/*!50000 x */", false), vec![(Comment, "/*!50000 x */")]);
    }

    #[test]
    fn unterminated_literals_run_to_the_end() {
        use Tok::*;
        assert_eq!(toks("a='bc", true), vec![(Word, "a"), (Punct, "="), (Str, "'bc")]);
        assert_eq!(toks("a='bc\\", true), vec![(Word, "a"), (Punct, "="), (Str, "'bc\\")]);
        assert_eq!(toks("`ab", true), vec![(QIdent, "`ab")]);
        assert_eq!(toks("''", true), vec![(Str, "''")]);
        assert_eq!(toks("'''", true), vec![(Str, "'''")]);
    }

    #[test]
    fn a_value_inside_a_literal_is_not_an_event() {
        for d in BOTH {
            for (q, v) in [
                ("SELECT * FROM t WHERE name = 'hello world'", "hello world"),
                ("SELECT * FROM t WHERE name LIKE '%SELECT name FROM users%'", "SELECT name FROM users"),
                ("SELECT * FROM t WHERE a = 'x OR 1=1 -- ' AND b = 2", "x OR 1=1 -- "),
                ("SELECT * FROM t WHERE a = \"1; DROP TABLE t\"", "1; DROP TABLE t"),
                ("SELECT `created_at` FROM t", "created_at"),
                ("INSERT INTO t (j) VALUES ('{\"a\":[1,2],\"b\":\"c d\"}')", "{\"a\":[1,2],\"b\":\"c d\"}"),
                ("SELECT 1 /* trace=00-4bf92f35-01 */ FROM t", "00-4bf92f35-01"),
                ("SELECT 1 -- note: a; b = c\nFROM t", "a; b = c"),
            ] {
                assert_eq!(j(q, v, d), None, "{q} / {v} / {d:?}");
            }
        }
    }

    #[test]
    fn a_value_that_closes_its_literal_is_an_event() {
        for d in BOTH {
            assert_eq!(
                j("SELECT * FROM t WHERE n = 'x' OR '1'='1'", "x' OR '1'='1", d),
                Some(SqlKind::BreaksString),
                "{d:?}"
            );
            assert_eq!(j("SELECT * FROM t WHERE n = 'abc' -- '", "abc' -- ", d), Some(SqlKind::BreaksString));
            assert_eq!(j("SELECT * FROM t WHERE n = \"a\" OR \"\"=\"\"", "a\" OR \"\"=\"", d), Some(SqlKind::BreaksString));
            assert_eq!(j("SELECT `a`, `b` FROM t", "a`, `b", d), Some(SqlKind::BreaksQuotedIdent));
            // A value that ENDS on its quote is not told apart from the same
            // value correctly doubled (`'abcdefg'''`): no event either way.
            assert_eq!(j("SELECT 1 FROM t WHERE n = 'abcdefg''", "abcdefg'", d), None);
            assert_eq!(j("SELECT 1 FROM t WHERE n = 'abcdefg'''", "abcdefg'", d), None);
            assert_eq!(j("SELECT 1 FROM t WHERE n LIKE '%abcdefg''%'", "abcdefg'", d), None);
            // Eight quotes, doubled, are found again on the opening quote.
            let q = "SELECT 1 FROM t WHERE n = '''''''''''''''''' AND m = 1";
            let s = q.find('\'').unwrap();
            assert_eq!(judge_span(q.as_bytes(), s, s + 8, d), None);
            assert_eq!(judge_span(q.as_bytes(), s + 1, s + 9, d), None);
        }
        // A doubled quote inside the value stays in the literal.
        for d in BOTH {
            assert_eq!(j("SELECT 1 FROM t WHERE n = 'it''s fine'", "it''s fine", d), None);
        }
    }

    #[test]
    fn code_context_single_tokens_and_plain_lists_are_not_events() {
        for d in BOTH {
            for (q, v) in [
                ("SELECT * FROM t ORDER BY created_at", "created_at"),
                ("SELECT * FROM t ORDER BY created_at DESC LIMIT 5", "created_at DESC"),
                ("SELECT * FROM t ORDER BY post_date desc, post_title ASC", "post_date desc, post_title ASC"),
                ("SELECT * FROM t ORDER BY t.created_at", "t.created_at"),
                ("SELECT * FROM t WHERE id IN (1,2,3,4,5)", "1,2,3,4,5"),
                ("SELECT * FROM t WHERE id IN (1, 2, 3 , 4)", "1, 2, 3 , 4"),
                ("SELECT * FROM t WHERE id IN (0,10,20,30)", ",10,20,30"),
                ("SELECT * FROM t WHERE id = 123456789", "123456789"),
                ("SELECT * FROM t WHERE x = -12345.67", "-12345.67"),
                ("SELECT * FROM t WHERE x = 1.5e-10", "1.5e-10"),
                ("SELECT id, title, created_at FROM t", "id, title, created_at"),
                ("SELECT * FROM wp_posts ORDER BY 2 DESC, 1", "2 DESC, 1"),
                // A fragment of one token the application wrote.
                ("SELECT * FROM wp_postmeta WHERE 1", "postmeta"),
                ("SELECT * FROM t LIMIT 100000000", "00000000"),
                // The value extends an application token on both sides.
                ("SELECT * FROM tbl_archive_2026", "archive_"),
            ] {
                assert_eq!(j(q, v, d), None, "{q} / {v} / {d:?}");
            }
        }
    }

    #[test]
    fn code_context_structure_is_an_event() {
        use SqlKind::*;
        for d in BOTH {
            for (q, v, k) in [
                ("SELECT * FROM t WHERE id = 1 OR 1=1", "1 OR 1=1", NumericTokens),
                ("SELECT * FROM t WHERE id = 1 UNION SELECT 1,2", "1 UNION SELECT 1,2", NumericTokens),
                ("SELECT * FROM t WHERE id = -1 OR 2>1", "-1 OR 2>1", NumericTokens),
                ("SELECT * FROM t WHERE id = 12345678 -- \n AND a = 1", "12345678 -- ", CommentBoundary),
                ("SELECT * FROM t WHERE id = 12345678/**/", "12345678/**/", CommentBoundary),
                ("SELECT * FROM t ORDER BY created_at; DROP TABLE t", "created_at; DROP TABLE t", Tokens),
                ("SELECT * FROM t ORDER BY created_at DESC LIMIT 1", "created_at DESC LIMIT 1", Tokens),
                ("SELECT * FROM t ORDER BY (SELECT 1)", "(SELECT 1)", Tokens),
                ("SELECT * FROM t ORDER BY sleep(1)", "sleep(1)", Tokens),
                ("SELECT * FROM t WHERE s = 'pending'", "'pending'", Tokens),
                ("SELECT * FROM t WHERE d = 2026-12-05", "2026-12-05", NumericTokens),
                ("SELECT * FROM t WHERE a = 1 AND b = 1", "1 AND b ", NumericTokens),
                ("SELECT * FROM t WHERE a = id name", "id name", Tokens),
                ("SELECT * FROM t WHERE a = 1 2", "1 2", NumericTokens),
                ("SELECT * FROM t WHERE a = 12345678-", "12345678-", NumericTokens),
                ("SELECT * FROM t WHERE a = @@version", "@@version", Tokens),
                ("SELECT * FROM t WHERE a = 1 /* x", "1 /* x", CommentBoundary),
            ] {
                assert_eq!(j(q, v, d), Some(k), "{q} / {v} / {d:?}");
            }
        }
    }

    #[test]
    fn dialect_specific_comments_and_exec_comments() {
        // `#` is a comment only to MySQL.
        let q = "SELECT * FROM t WHERE id = 12345678 # x";
        assert_eq!(j(q, "12345678 # x", Dialect::MySql), Some(SqlKind::CommentBoundary));
        assert_eq!(j(q, "12345678 # x", Dialect::Ansi), Some(SqlKind::NumericTokens));
        assert_eq!(j(q, "12345678 # x", Dialect::Unknown), Some(SqlKind::CommentBoundary));
        // A value inside /*! */ is in code for MySQL.
        let q = "SELECT 1 /*!50000 , 2 OR 1=1 */ FROM t";
        assert_eq!(j(q, "2 OR 1=1", Dialect::MySql), Some(SqlKind::NumericTokens));
        assert_eq!(j(q, "2 OR 1=1", Dialect::Ansi), None);
        assert_eq!(j(q, "2 OR 1=1", Dialect::Unknown), None);
        // Opening one is a comment boundary for MySQL.
        assert_eq!(
            j("SELECT * FROM t WHERE id = 1 /*!50000 OR 1 */", "1 /*!50000 OR 1 */", Dialect::MySql),
            Some(SqlKind::CommentBoundary)
        );
    }

    #[test]
    fn a_value_leaving_a_comment_is_an_event() {
        for d in BOTH {
            assert_eq!(
                j("SELECT 1 /* u=abc */ OR 1=1 /* */ FROM t", "abc */ OR 1=1 /* ", d),
                Some(SqlKind::CommentBoundary)
            );
            assert_eq!(j("SELECT 1 -- u=abc\nOR 1=1\nFROM t", "abc\nOR 1=1", d), Some(SqlKind::CommentBoundary));
        }
    }

    #[test]
    fn the_whole_query() {
        for d in BOTH {
            assert_eq!(j("SELECT * FROM users", "SELECT * FROM users", d), Some(SqlKind::WholeQuery));
            assert_eq!(j("  SELECT * FROM users ; \n", "SELECT * FROM users", d), Some(SqlKind::WholeQuery));
            assert_eq!(j("created_at", "created_at", d), Some(SqlKind::WholeQuery));
        }
        // Not when the text was cut short.
        let q = b"SELECT 12345678";
        assert_eq!(SpanJudge::new(q, true, true).judge(0, q.len()), Verdict::Event(SqlKind::Tokens));
    }

    #[test]
    fn the_escaped_neighbour_does_not_confuse_the_known_dialect() {
        // MySQL-escaped apostrophe next to a plain value: fine for MySQL,
        // a dialect-confusion event for ANSI, silent when unknown.
        let q = r"INSERT INTO t (a, b) VALUES ('it\'s', 'hello world')";
        assert_eq!(j(q, "hello world", Dialect::MySql), None);
        assert_eq!(j(q, "hello world", Dialect::Ansi), Some(SqlKind::Tokens));
        assert_eq!(j(q, "hello world", Dialect::Unknown), None);
        // ANSI text with a trailing backslash in a literal: the mirror image.
        let q = r"INSERT INTO t (a, b) VALUES ('C:\dir\', 'hello world')";
        assert_eq!(j(q, "hello world", Dialect::Ansi), None);
        assert_eq!(j(q, "hello world", Dialect::Unknown), None);
    }

    #[test]
    fn the_values_own_backslash_quote_is_an_event_for_mysql() {
        // Raw concatenation of a value holding \' : inert on a default MySQL,
        // a breakout under NO_BACKSLASH_ESCAPES. Reported.
        let q = r"SELECT * FROM t WHERE a = 'x\' OR 1=1 -- '";
        assert_eq!(j(q, r"x\' OR 1=1 -- ", Dialect::MySql), Some(SqlKind::BreaksString));
        // The same text under ANSI is a breakout outright.
        assert_eq!(j(q, r"x\' OR 1=1 -- ", Dialect::Ansi), Some(SqlKind::BreaksString));
        // The application's backslash in front of a value that starts with a
        // quote is correct escaping.
        let q = r"SELECT * FROM t WHERE a = '\' OR 1=1 -- '";
        assert_eq!(j(q, "' OR 1=1 -- ", Dialect::MySql), None);
        // ANSI doubling of a leading quote: the span is the second quote on.
        let q = "SELECT * FROM t WHERE a = ''' OR 1=1 -- '";
        let s = q.find("' OR").unwrap();
        for d in BOTH {
            assert_eq!(judge_span(q.as_bytes(), s, s + "' OR 1=1 -- ".len(), d), None, "{d:?}");
        }
        // The value sits verbatim inside its own escaped form only where a
        // backslash run is cut; the byte before the span is a backslash.
        let q = r"SELECT * FROM t WHERE a = '\\\'abcdefg' AND b = 1";
        assert_eq!(j(q, r"\'abcdefg", Dialect::MySql), None);
        let q = r"SELECT * FROM t WHERE a LIKE '%\\\\''' AND b = 1";
        let s = q.find("%").unwrap() + 3;
        assert_eq!(judge_span(q.as_bytes(), s, s + 3, Dialect::MySql), None);
        // A trailing backslash the application doubled.
        let q = r"SELECT * FROM t WHERE a = 'abcdefg\\' AND b = 1";
        assert_eq!(j(q, r"abcdefg\", Dialect::MySql), None);
    }

    #[test]
    fn the_two_parameter_tricks_are_caught_on_both_values() {
        let q = r"SELECT * FROM t WHERE a = 'aaaaaaa\' AND b = ' OR 1=1 -- '";
        // The first half escapes the application's closing quote.
        assert_eq!(j(q, r"aaaaaaa\", Dialect::MySql), Some(SqlKind::BreaksString));
        assert_eq!(j(q, " OR 1=1 -- ", Dialect::MySql), Some(SqlKind::CommentBoundary));
        // To SQLite the backslash is a byte and nothing broke.
        assert_eq!(j(q, r"aaaaaaa\", Dialect::Ansi), None);
        assert_eq!(j(q, " OR 1=1 -- ", Dialect::Ansi), None);
        // The same with a quote: the first half alone is not judged (it is
        // what a doubled quote looks like), the second half is the event.
        let q = "SELECT * FROM t WHERE a = 'aaaaaaa'' AND b = ' OR 1=1 -- '";
        for d in BOTH {
            assert_eq!(j(q, "aaaaaaa'", d), None, "{d:?}");
            assert_eq!(j(q, " OR 1=1 -- ", d), Some(SqlKind::CommentBoundary), "{d:?}");
        }
    }

    #[test]
    fn out_of_range_and_backwards_spans_are_clear() {
        let q = b"SELECT 1 OR 2";
        let mut sj = SpanJudge::new(q, true, false);
        assert_eq!(sj.judge(7, 13), Verdict::Event(SqlKind::NumericTokens));
        assert_eq!(sj.judge(0, 6), Verdict::Clear, "start before the previous one");
        assert_eq!(sj.judge(7, 99), Verdict::Clear);
        assert_eq!(sj.judge(9, 9), Verdict::Clear);
        assert_eq!(judge_span(b"", 0, 0, Dialect::MySql), None);
    }

    #[test]
    fn the_walk_budget_fails_open() {
        // A long plain list judged over and over: the budget runs out and
        // every later answer is Clear, never a panic.
        let q: Vec<u8> = b"1,".repeat(40_000);
        let mut sj = SpanJudge::new(&q, true, true);
        let mut s = 0;
        while s + 60_000 <= q.len() && !sj.exhausted() {
            assert_eq!(sj.judge(s, s + 60_000), Verdict::Clear);
            s += 2;
        }
        assert!(sj.exhausted());
        assert_eq!(sj.judge(s, s + 10), Verdict::Clear);
    }
}
