//! Input-to-sink correlation (`input_reaches_sink`): remember a bounded set of
//! the request's values (GET, POST, cookies, JSON body strings, request
//! headers, and the raw body as one value), and at a guarded sink ask whether
//! one of them is in the argument verbatim. The same table answers
//! `sql_injection_at_query` ([`InputMemory::find_sql`]): is one of them in
//! the text of a database query in a way that changes the query's structure
//! (`crate::sqllex`)? The table is filled when either rule is on.
//!
//! Design: `docs/superpowers/specs/2026-12-05-howdah-input-sink-correlation-design.md`
//! and `2026-12-06-howdah-correlation-sources-design.md` (sources, table
//! policy, the `unserialize` and outbound-URL targets).
//!
//! * Storage is one fixed, inline table per worker ([`InputMemory`], about
//!   22 KiB): no allocation, ever. It holds the values themselves (their first
//!   [`CORR_MAX_VALUE_BYTES`] bytes), is zeroed when the request ends, and nothing in
//!   it is ever logged.
//! * When the table is full, what stays is decided by a keyed hash the client
//!   cannot predict, with [`CORR_RESERVED_PER_SOURCE`] slots guaranteed to each
//!   source: see [`InputMemory::remember`].
//! * The sink-side search is one linear pass over the argument with a 4-byte
//!   gram filter, so a sink call whose argument contains no remembered value
//!   costs about a load, a multiply and a bit test per byte, and nothing at all
//!   when the request carried no value long enough to remember.
//! * A match is not "any substring": see [`MatchKind`] and [`InputMemory::find`].
//!
//! Pure and wasm-compatible like the rest of the core.

use crate::inspect::Source;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

/// Values remembered per request (the raw body has one more slot of its own).
pub const CORR_MAX_VALUES: usize = 128;
/// Slots each source (GET, POST, cookie, JSON, header) is guaranteed: values
/// of one source can never push another source below this many.
pub const CORR_RESERVED_PER_SOURCE: usize = 16;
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
/// Bytes of an outbound target read to find its authority. A URL whose
/// authority does not end within this many bytes is not correlated.
pub const CORR_MAX_URL_BYTES: usize = 2048;
/// Upper bound on bytes compared while verifying filter hits in one sink call.
/// When it runs out the search stops with no match (fail open).
const VERIFY_BUDGET: usize = 256 * 1024;

const GRAM: usize = 4;
const FILTER_WORDS: usize = 64; // 4096 bits

/// Sources that share the table: get, post, cookie, json, header.
const POOLED: usize = 5;
/// The raw request body is one value in a slot of its own, after the table.
const BODY_SLOT: usize = CORR_MAX_VALUES;
const SLOTS: usize = CORR_MAX_VALUES + 1;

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
    /// The argument of `unserialize`. Whole-argument matches only; the caller
    /// additionally requires object tokens in the argument.
    Serialized,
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

/// How a value sits in the target of an outbound call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlMatch {
    /// The target IS the value, and it is a URL with a scheme.
    WholeUrl,
    /// The value is the target's host: exactly the host, the host with its
    /// port, or everything from the start of the URL to the end of the host or
    /// port (the request chose where the call goes, the script only the path).
    Host,
}

impl UrlMatch {
    pub fn label(self) -> &'static str {
        match self {
            UrlMatch::WholeUrl => "whole URL",
            UrlMatch::Host => "URL host",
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
    /// Keyed hash deciding what stays when the table is full (higher stays).
    /// Only computed once the table has filled.
    prio: u64,
    key: u32,
    /// The value's real length (saturating).
    full_len: u32,
    /// Stored bytes (<= CORR_MAX_VALUE_BYTES).
    len: u8,
    source: u8,
    flags: u8,
    // ---- the SQL view (`find_sql`): the value without the whitespace
    // around it (its "core"), so `trim()` in the application changes nothing.
    /// Leading whitespace bytes in the stored prefix (the core starts here).
    lead: u8,
    /// Stored bytes of the core; 0 when the entry cannot take part (the core
    /// is shorter than a gram, or the prefix is all whitespace).
    core_len: u8,
    /// First four bytes of the core.
    core_key: u32,
    /// The core's real length (saturating).
    core_full: u32,
    /// Keyed hash of the core's bytes past the stored prefix. Meaningful
    /// only with [`F_TAIL`].
    tail: u64,
}

const EMPTY: Entry = Entry {
    prio: 0,
    key: 0,
    full_len: 0,
    len: 0,
    source: 0,
    flags: 0,
    lead: 0,
    core_len: 0,
    core_key: 0,
    core_full: 0,
    tail: 0,
};

/// `Entry::tail` holds the hash of everything past the stored prefix: the
/// whole value was in hand when it was stored and is short enough to be found
/// within [`CORR_MAX_SCAN_BYTES`].
const F_TAIL: u8 = 128;

/// PHP `trim()`'s default set.
fn is_trim(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0 | 0x0B)
}

/// Keyed 64-bit hash of the bytes of a long value that are not stored. Not
/// cryptographic and it need not be: a forged match only makes the judgment
/// of that occurrence stricter (see `find_sql`).
fn tail_hash(seed: u64, data: &[u8]) -> u64 {
    const K: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut h = seed ^ (data.len() as u64).wrapping_mul(K);
    let (words, rest) = data.as_chunks::<8>();
    for c in words {
        h = (h ^ u64::from_le_bytes(*c)).wrapping_mul(K);
        h ^= h >> 29;
    }
    let mut w = 0u64;
    for (i, &b) in rest.iter().enumerate() {
        w |= u64::from(b) << (8 * i);
    }
    h = (h ^ w).wrapping_mul(K);
    h ^ (h >> 32)
}

/// Upper bound on tail bytes hashed while judging one query.
const TAIL_BUDGET: usize = 256 * 1024;

/// A `sql_injection_at_query` match. Carries nothing of the value or query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqlHit {
    pub source: Source,
    pub kind: crate::sqllex::SqlKind,
}

/// The per-request memory of request values. Fixed size, no heap.
pub struct InputMemory {
    count: usize,
    /// Entries held per pooled source.
    src_count: [u16; POOLED],
    /// `prio` is filled in for every entry (done once, when the table fills).
    prio_ready: bool,
    /// `floor` is the lowest `prio` among the entries of sources holding more
    /// than their reserve; a newcomer at or below it cannot displace anything.
    floor_valid: bool,
    floor: u64,
    /// The raw body slot holds at least `GRAM` bytes.
    body_on: bool,
    body_min: u32,
    /// Secret for `prio`, drawn from the OS when the context is created
    /// (forked php-fpm workers share it; no client can read it either way).
    secret: RandomState,
    /// Seed of [`tail_hash`], drawn from `secret` once.
    tail_seed: u64,
    /// Requests this table has been cleared after; mixed into `prio` so that
    /// each request is its own draw (not zeroed: it is not request data).
    epoch: u64,
    entries: [Entry; SLOTS],
    filter: [u64; FILTER_WORDS],
    buf: [u8; SLOTS * CORR_MAX_VALUE_BYTES],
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

const SRC_BODY: u8 = POOLED as u8;

/// Table index of a pooled source; `None` for sources that are not remembered
/// through [`InputMemory::remember`] (the path, and the raw body).
fn pooled(s: Source) -> Option<u8> {
    match s {
        Source::Get => Some(0),
        Source::Post => Some(1),
        Source::Cookie => Some(2),
        Source::Json => Some(3),
        Source::Header => Some(4),
        Source::Body | Source::Path => None,
    }
}

fn source_from(c: u8) -> Source {
    match c {
        0 => Source::Get,
        1 => Source::Post,
        2 => Source::Cookie,
        3 => Source::Json,
        4 => Source::Header,
        _ => Source::Body,
    }
}

fn key_of(v: &[u8]) -> u32 {
    u32::from_le_bytes([v[0], v[1], v[2], v[3]])
}

impl InputMemory {
    pub fn new() -> Self {
        let secret = RandomState::new();
        let mut h = secret.build_hasher();
        h.write_u64(0x7461_696c); // "tail"
        InputMemory {
            count: 0,
            src_count: [0; POOLED],
            prio_ready: false,
            floor_valid: false,
            floor: 0,
            body_on: false,
            body_min: 0,
            tail_seed: h.finish(),
            secret,
            epoch: 0,
            entries: [EMPTY; SLOTS],
            filter: [0; FILTER_WORDS],
            buf: [0; SLOTS * CORR_MAX_VALUE_BYTES],
        }
    }

    /// Nothing is remembered (no value, no body).
    pub fn is_empty(&self) -> bool {
        self.count == 0 && self.entries[BODY_SLOT].full_len == 0
    }

    /// Values in the table (the raw body slot is not counted).
    pub fn len(&self) -> usize {
        self.count
    }

    fn slot(&self, i: usize) -> &[u8] {
        let off = i * CORR_MAX_VALUE_BYTES;
        &self.buf[off..off + self.entries[i].len as usize]
    }

    /// What decides who stays when the table is full: a keyed hash of the
    /// stored prefix, the true length and the request counter. Unpredictable
    /// without the worker's secret; the same for the same value within one
    /// request, and a fresh draw in the next (so a value that lost once is
    /// not a value that always loses on this worker).
    fn prio(&self, prefix: &[u8], full_len: usize) -> u64 {
        let mut h = self.secret.build_hasher();
        h.write_u64(self.epoch);
        h.write(prefix);
        h.write_usize(full_len);
        h.finish()
    }

    fn store(&mut self, i: usize, src: u8, val: &[u8], full: usize, prio: u64) {
        let n = val.len().min(CORR_MAX_VALUE_BYTES);
        let off = i * CORR_MAX_VALUE_BYTES;
        self.buf[off..off + n].copy_from_slice(&val[..n]);
        self.buf[off + n..off + CORR_MAX_VALUE_BYTES].fill(0);
        let key = key_of(val);
        let (w, bit) = filter_slot(key);
        self.filter[w] |= bit;
        // An unread tail could hold anything: never quote-exempt.
        let mut flags = classify(val) | if full > val.len() { F_SQUOTE | F_BSLASH } else { 0 };
        // The SQL view: the core (the value trimmed), and for a long value
        // held whole, the hash of what is not stored.
        let whole = full == val.len();
        let lead = val[..n].iter().take_while(|&&b| is_trim(b)).count();
        let trail = if whole { val[lead..].iter().rev().take_while(|&&b| is_trim(b)).count() } else { 0 };
        let core_end = val.len() - trail; // in `val`
        let core_stored = core_end.min(n).saturating_sub(lead);
        let (mut core_len, mut core_key, mut tail) = (0u8, 0u32, 0u64);
        if core_stored >= GRAM {
            core_len = core_stored as u8;
            core_key = key_of(&val[lead..]);
            let (w, bit) = filter_slot(core_key);
            self.filter[w] |= bit;
            if whole && core_end > n && core_end - lead <= CORR_MAX_SCAN_BYTES {
                tail = tail_hash(self.tail_seed, &val[n..core_end]);
                flags |= F_TAIL;
            }
        }
        self.entries[i] = Entry {
            prio,
            key,
            full_len: u32::try_from(full).unwrap_or(u32::MAX),
            len: n as u8,
            source: src,
            flags,
            lead: lead as u8,
            core_len,
            core_key,
            core_full: u32::try_from(full - lead - trail).unwrap_or(u32::MAX),
            tail,
        };
    }

    /// Remember one request value if it is at least `min_len` bytes (never
    /// less than [`CORR_MIN_VALUE_BYTES_FLOOR`]). No allocation.
    ///
    /// While the table has room this is one copy. Once it is full:
    ///
    /// * a source holding fewer than [`CORR_RESERVED_PER_SOURCE`] entries always
    ///   gets a slot, taken from a source that holds more than its reserve;
    /// * otherwise the newcomer competes on `prio` (a keyed hash, so neither
    ///   arrival order nor length nor content chosen by the client decides)
    ///   with the entries of every source above its reserve and with its own
    ///   source's entries, and replaces the lowest if it is higher.
    ///
    /// The result is a uniform sample of each crowded source, of at least the
    /// reserve: padding a request cannot push a chosen value out for certain,
    /// and padding one source cannot touch another's reserve. Cost when full:
    /// one hash of at most 128 bytes, and a pass over the table only when the
    /// newcomer could win.
    pub fn remember(&mut self, source: Source, val: &[u8], min_len: usize) {
        self.remember_len(source, val, val.len(), min_len);
    }

    /// [`InputMemory::remember`] for a value the caller holds only a prefix
    /// of: `val` is its first bytes, `full` its true length.
    pub fn remember_len(&mut self, source: Source, val: &[u8], full: usize, min_len: usize) {
        let Some(src) = pooled(source) else {
            return;
        };
        let full = full.max(val.len());
        if val.len() < min_len.max(CORR_MIN_VALUE_BYTES_FLOOR) {
            return;
        }
        let s = src as usize;
        if self.count < CORR_MAX_VALUES {
            let i = self.count;
            self.count += 1;
            self.src_count[s] += 1;
            self.store(i, src, val, full, 0);
            return;
        }
        if !self.prio_ready {
            for i in 0..self.count {
                let p = self.prio(self.slot(i), self.entries[i].full_len as usize);
                self.entries[i].prio = p;
            }
            self.prio_ready = true;
        }
        let p = self.prio(&val[..val.len().min(CORR_MAX_VALUE_BYTES)], u32::try_from(full).unwrap_or(u32::MAX) as usize);
        let held = self.src_count[s] as usize;
        let under = held < CORR_RESERVED_PER_SOURCE;
        if held > CORR_RESERVED_PER_SOURCE && self.floor_valid && p <= self.floor {
            return;
        }
        let mut victim: Option<(usize, u64)> = None;
        for (i, e) in self.entries[..self.count].iter().enumerate() {
            let es = e.source as usize;
            let evictable = self.src_count[es] as usize > CORR_RESERVED_PER_SOURCE || (es == s && !under);
            if !evictable {
                continue;
            }
            match victim {
                Some((_, low)) if e.prio >= low => {}
                _ => victim = Some((i, e.prio)),
            }
        }
        let Some((i, low)) = victim else {
            return;
        };
        if !under && p <= low {
            if held > CORR_RESERVED_PER_SOURCE {
                self.floor = low;
                self.floor_valid = true;
            }
            return;
        }
        self.src_count[self.entries[i].source as usize] -= 1;
        self.src_count[s] += 1;
        self.floor_valid = false;
        // The replaced value's filter bit stays set: a stale bit only costs a
        // key comparison that fails.
        self.store(i, src, val, full, p);
    }

    /// Account for the next chunk of the raw request body, remembered as ONE
    /// value (source `body`): its first [`CORR_MAX_VALUE_BYTES`] bytes, its
    /// length so far and its character classes. It takes part in matching once
    /// it is `min_len` bytes long. No allocation.
    pub fn remember_body(&mut self, chunk: &[u8], min_len: usize) {
        if chunk.is_empty() {
            return;
        }
        let off = BODY_SLOT * CORR_MAX_VALUE_BYTES;
        let e = &mut self.entries[BODY_SLOT];
        let seen = e.full_len as usize;
        let have = e.len as usize;
        let take = (CORR_MAX_VALUE_BYTES - have).min(chunk.len());
        self.buf[off + have..off + have + take].copy_from_slice(&chunk[..take]);
        e.len = (have + take) as u8;
        e.source = SRC_BODY;
        if seen < CORR_MAX_CLASSIFY_BYTES {
            e.flags |= classify(&chunk[..chunk.len().min(CORR_MAX_CLASSIFY_BYTES - seen)]);
        }
        e.full_len = u32::try_from(seen.saturating_add(chunk.len())).unwrap_or(u32::MAX);
        if e.full_len as usize > CORR_MAX_CLASSIFY_BYTES {
            e.flags |= F_SQUOTE | F_BSLASH;
        }
        self.body_min = u32::try_from(min_len.max(CORR_MIN_VALUE_BYTES_FLOOR)).unwrap_or(u32::MAX);
        if !self.body_on && e.len as usize >= GRAM {
            let key = key_of(&self.buf[off..off + GRAM]);
            self.entries[BODY_SLOT].key = key;
            let (w, bit) = filter_slot(key);
            self.filter[w] |= bit;
            self.body_on = true;
        }
    }

    /// Forget everything and zero the bytes that were used.
    pub fn clear(&mut self) {
        if self.is_empty() {
            return;
        }
        self.buf[..self.count * CORR_MAX_VALUE_BYTES].fill(0);
        self.buf[BODY_SLOT * CORR_MAX_VALUE_BYTES..].fill(0);
        self.entries[..self.count].fill(EMPTY);
        self.entries[BODY_SLOT] = EMPTY;
        self.epoch = self.epoch.wrapping_add(1);
        self.filter = [0; FILTER_WORDS];
        self.src_count = [0; POOLED];
        self.count = 0;
        self.prio_ready = false;
        self.floor_valid = false;
        self.floor = 0;
        self.body_on = false;
        self.body_min = 0;
    }

    /// Indices of the entries that take part in matching.
    fn live(&self) -> impl Iterator<Item = usize> + '_ {
        let body = self.body_on && self.entries[BODY_SLOT].full_len >= self.body_min;
        (0..self.count).chain(body.then_some(BODY_SLOT))
    }

    /// Is a remembered value in `arg` in a way that counts for `class`?
    ///
    /// Linear in `arg` (first [`CORR_MAX_SCAN_BYTES`]); no allocation. The first
    /// counting occurrence wins.
    pub fn find(&self, arg: &[u8], class: SinkClass) -> Option<Hit> {
        if self.is_empty() || arg.len() < GRAM {
            return None;
        }
        let scan = &arg[..arg.len().min(CORR_MAX_SCAN_BYTES)];
        let head_only = matches!(class, SinkClass::Path | SinkClass::Serialized);
        let mut budget = VERIFY_BUDGET;
        let mut quotes = QuoteTracker::new(class);
        for (p, w) in scan.windows(GRAM).enumerate() {
            let key = key_of(w);
            let (fw, bit) = filter_slot(key);
            if self.filter[fw] & bit != 0 {
                for i in self.live() {
                    let e = &self.entries[i];
                    let l = e.len as usize;
                    if e.key != key || p + l > scan.len() {
                        continue;
                    }
                    if budget < l {
                        return None;
                    }
                    budget -= l;
                    if scan[p..p + l] != *self.slot(i) {
                        continue;
                    }
                    if let Some(kind) = judge(e, p, arg.len(), class, scan, &mut quotes) {
                        return Some(Hit { source: source_from(e.source), kind });
                    }
                }
            }
            // Path and serialized sinks only ever match at offset 0.
            if head_only {
                return None;
            }
        }
        None
    }

    /// The SQL view of entry `i`: where its core sits in the slot, how many
    /// core bytes are stored, the core's real length, and its key. `None`
    /// when the entry takes no part.
    fn sql_view(&self, i: usize) -> Option<(usize, usize, usize, u32)> {
        let e = &self.entries[i];
        if i == BODY_SLOT {
            // The raw body is matched as it is (it grows chunk by chunk, so
            // nothing about its end is known when it is stored).
            return Some((0, e.len as usize, e.full_len as usize, e.key));
        }
        (e.core_len != 0).then_some((e.lead as usize, e.core_len as usize, e.core_full as usize, e.core_key))
    }

    /// Is a remembered value (ignoring the whitespace around it) anywhere in
    /// the first [`CORR_MAX_SCAN_BYTES`] of `query`? The cheap first half of
    /// [`InputMemory::find_sql`]: no lexing, no judgment, no allocation.
    pub fn probe_sql(&self, query: &[u8]) -> bool {
        if self.is_empty() || query.len() < GRAM {
            return false;
        }
        let scan = &query[..query.len().min(CORR_MAX_SCAN_BYTES)];
        let mut budget = VERIFY_BUDGET;
        for (p, w) in scan.windows(GRAM).enumerate() {
            let key = key_of(w);
            let (fw, bit) = filter_slot(key);
            if self.filter[fw] & bit == 0 {
                continue;
            }
            for i in self.live() {
                let Some((lead, l, _, ckey)) = self.sql_view(i) else { continue };
                if ckey != key || p + l > scan.len() {
                    continue;
                }
                if budget < l {
                    return false;
                }
                budget -= l;
                if scan[p..p + l] == self.slot(i)[lead..lead + l] {
                    return true;
                }
            }
        }
        false
    }

    /// `sql_injection_at_query`: is a remembered value in `query` verbatim
    /// (ignoring the whitespace around the value) in a way that changes the
    /// query's structure? See `crate::sqllex` for what counts.
    ///
    /// Every occurrence in the first [`CORR_MAX_SCAN_BYTES`] is judged; the
    /// first event wins. A value of at most [`CORR_MAX_VALUE_BYTES`] bytes is
    /// compared in full. A longer one is compared by its stored prefix; the
    /// prefix alone can be an event, and the whole value's span is an event
    /// only when the hash of its unstored bytes confirms the whole value is
    /// there (so neither padding in front of a payload nor an application
    /// that cut the value short changes the answer). Linear, no allocation;
    /// when a work budget runs out the answer is `None` (fail open).
    pub fn find_sql(&self, query: &[u8], dialect: crate::sqllex::Dialect) -> Option<SqlHit> {
        if self.is_empty() || query.len() < GRAM {
            return None;
        }
        let scan = &query[..query.len().min(CORR_MAX_SCAN_BYTES)];
        let mut judge: Option<crate::sqllex::QueryJudge> = None;
        let mut budget = VERIFY_BUDGET;
        let mut tail_budget = TAIL_BUDGET;
        for (p, w) in scan.windows(GRAM).enumerate() {
            let key = key_of(w);
            let (fw, bit) = filter_slot(key);
            if self.filter[fw] & bit == 0 {
                continue;
            }
            for i in self.live() {
                let Some((lead, l, full, ckey)) = self.sql_view(i) else { continue };
                if ckey != key || p + l > scan.len() {
                    continue;
                }
                if budget < l {
                    return None;
                }
                budget -= l;
                if scan[p..p + l] != self.slot(i)[lead..lead + l] {
                    continue;
                }
                let e = &self.entries[i];
                // Lex only now that a value is really there.
                let j = judge.get_or_insert_with(|| {
                    crate::sqllex::QueryJudge::new(scan, dialect, query.len() > scan.len())
                });
                let bslash = e.flags & F_BSLASH != 0;
                let hit = |kind| Some(SqlHit { source: source_from(e.source), kind });
                // The stored start of a longer value is judged by its tokens
                // alone; a value held whole by every rule.
                let first = if full > l { j.judge_cut(p, p + l) } else { j.judge(p, p + l, bslash) };
                if let Some(kind) = first {
                    return hit(kind);
                }
                if full > l && e.flags & F_TAIL != 0 && i != BODY_SLOT && p + full <= scan.len() {
                    if let Some(kind) = j.judge(p, p + full, bslash) {
                        let rest = &scan[p + l..p + full];
                        if tail_budget >= rest.len() {
                            tail_budget -= rest.len();
                            if tail_hash(self.tail_seed, rest) == e.tail {
                                return hit(kind);
                            }
                        }
                    }
                }
                if j.exhausted() {
                    return None;
                }
            }
        }
        None
    }

    /// The source of a remembered value that is exactly `v` (same length; for
    /// a value longer than [`CORR_MAX_VALUE_BYTES`], same first bytes and same
    /// length). O(1) when no value starts with `v`'s first four bytes.
    fn exact(&self, v: &[u8]) -> Option<Source> {
        if v.len() < GRAM {
            return None;
        }
        let key = key_of(v);
        let (fw, bit) = filter_slot(key);
        if self.filter[fw] & bit == 0 {
            return None;
        }
        self.live().find_map(|i| {
            let e = &self.entries[i];
            (e.key == key && e.full_len as usize == v.len() && v[..e.len as usize] == *self.slot(i))
                .then(|| source_from(e.source))
        })
    }

    /// Is a remembered value the target of an outbound call, or its host?
    ///
    /// `arg` is what the script passed (`file_get_contents`, `fopen`,
    /// `get_headers`, the URL of a curl handle, or the host of `fsockopen` and
    /// friends, for which `bare_host_ok`). A plain file path never matches:
    /// without `bare_host_ok` the argument must start with `scheme://`. No
    /// allocation; reads at most [`CORR_MAX_URL_BYTES`] bytes plus one
    /// comparison per candidate.
    pub fn find_url(&self, arg: &[u8], bare_host_ok: bool) -> Option<(Source, UrlMatch)> {
        if self.is_empty() || arg.len() < GRAM {
            return None;
        }
        let a = authority(arg, bare_host_ok)?;
        if let Some(s) = self.exact(arg) {
            return Some((s, if a.scheme { UrlMatch::WholeUrl } else { UrlMatch::Host }));
        }
        // From the start of the URL to the end of the host, or of the port.
        let mut spans = [(0, a.host_end), (0, a.end), (a.host_start, a.host_end), (a.host_start, a.end)];
        if !a.scheme {
            // A bare target has nothing in front of the host.
            spans[0] = spans[2];
            spans[1] = spans[3];
        }
        spans.iter().find_map(|&(from, to)| self.exact(&arg[from..to])).map(|s| (s, UrlMatch::Host))
    }
}

/// Where the authority of an outbound target sits. Offsets into the argument.
struct Authority {
    /// At least one `scheme://` was in front of it.
    scheme: bool,
    /// The host, without userinfo, port or IPv6 brackets.
    host_start: usize,
    host_end: usize,
    /// End of the authority (after the port, if any).
    end: usize,
}

/// Find the authority of `arg` without allocating: peel up to four
/// `scheme://` prefixes (a nesting wrapper such as `compress.zlib://http://`),
/// stop at the first `/`, `?` or `#`, drop userinfo, split the port. Lenient
/// on purpose: whether the target really is a network target is the SSRF
/// parser's call, made by the caller once something matched.
fn authority(arg: &[u8], bare_host_ok: bool) -> Option<Authority> {
    let a = &arg[..arg.len().min(CORR_MAX_URL_BYTES)];
    let stop = |from: usize| a[from..].iter().position(|b| matches!(b, b'/' | b'?' | b'#')).map(|i| from + i);
    let mut start = 0;
    let mut scheme = false;
    for _ in 0..4 {
        // `scheme://`: the first of `/ ? #` is the first slash of `://`.
        let Some(f) = stop(start) else { break };
        let is_delim = f > start
            && a[f - 1] == b':'
            && a[f] == b'/'
            && a.get(f + 1) == Some(&b'/')
            && f - 1 > start
            && a[start..f - 1].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if !is_delim {
            break;
        }
        scheme = true;
        start = f + 2;
    }
    if !scheme && !bare_host_ok {
        return None;
    }
    let end = match stop(start) {
        Some(e) => e,
        // The authority runs to the end of what was read: only trust it when
        // that is the end of the argument.
        None if a.len() == arg.len() => a.len(),
        None => return None,
    };
    let mut host_start = start;
    if let Some(at) = a[start..end].iter().rposition(|&b| b == b'@') {
        host_start = start + at + 1;
    }
    let auth = &a[host_start..end];
    let (hs, he) = if auth.first() == Some(&b'[') {
        let close = auth.iter().position(|&b| b == b']')?;
        (host_start + 1, host_start + close)
    } else {
        let mut colons = auth.iter().enumerate().filter(|(_, &b)| b == b':');
        match (colons.next(), colons.next()) {
            (Some((c, _)), None) => (host_start, host_start + c),
            _ => (host_start, end),
        }
    };
    (he > hs).then_some(Authority { scheme, host_start: hs, host_end: he, end })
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
        return matches!(class, SinkClass::Command | SinkClass::Code).then_some(MatchKind::Start);
    }
    let f = e.flags;
    match class {
        SinkClass::Path | SinkClass::Serialized => None,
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

    // ---- table policy ------------------------------------------------------

    fn count_of(m: &InputMemory, s: Source) -> usize {
        m.src_count[pooled(s).unwrap() as usize] as usize
    }

    #[test]
    fn capacity_is_bounded_and_everything_fits_until_full() {
        let mut m = InputMemory::new();
        for i in 0..CORR_MAX_VALUES {
            m.remember(Source::Get, format!("value-number-{i:04}").as_bytes(), 8);
        }
        assert_eq!(m.len(), CORR_MAX_VALUES);
        for i in 0..CORR_MAX_VALUES {
            assert!(m.find(format!("value-number-{i:04}").as_bytes(), SinkClass::Command).is_some(), "{i}");
        }
        for i in CORR_MAX_VALUES..(CORR_MAX_VALUES + 500) {
            m.remember(Source::Get, format!("value-number-{i:04}").as_bytes(), 8);
        }
        assert_eq!(m.len(), CORR_MAX_VALUES);
        assert_eq!(count_of(&m, Source::Get), CORR_MAX_VALUES);
        let kept = (0..CORR_MAX_VALUES + 500)
            .filter(|i| m.find(format!("value-number-{i:04}").as_bytes(), SinkClass::Command).is_some())
            .count();
        assert_eq!(kept, CORR_MAX_VALUES, "every slot holds a distinct, findable value");
    }

    #[test]
    fn padding_cannot_evict_a_chosen_value_for_certain() {
        // The 1.8 table kept the first 64 values: junk first, payload last,
        // was a certain miss. Now the payload's chance is slots/values
        // whatever its position or length, because the worker's secret
        // decides. 300 workers, 512 junk values each: expect about a quarter
        // (128/513) to keep the payload; first-come or longest-wins would
        // give 0 or 300.
        for (pos, junk_len) in [(512usize, 40usize), (0, 40), (512, 200), (256, 9)] {
            let mut kept = 0;
            for w in 0..300 {
                let mut m = InputMemory::new();
                for i in 0..=512usize {
                    if i == pos {
                        m.remember(Source::Post, b"echo MARKER_12345", 8);
                    } else {
                        let mut v = format!("junk-{w:03}-{i:04}-").into_bytes();
                        v.resize(junk_len.max(v.len()), b'j');
                        m.remember(Source::Post, &v, 8);
                    }
                }
                kept += usize::from(m.find(b"echo MARKER_12345", SinkClass::Command).is_some());
            }
            assert!((30..=130).contains(&kept), "pos {pos} junk_len {junk_len}: kept {kept} of 300");
        }
    }

    #[test]
    fn each_request_is_its_own_draw() {
        // One worker, the same padded request again and again with the same
        // payload: the payload is kept in some requests and not in others. A
        // per-worker draw alone would make it always or never.
        let mut m = InputMemory::new();
        let mut kept = 0;
        for r in 0..300 {
            for i in 0..512usize {
                m.remember(Source::Post, format!("junk-{r:03}-{i:04}-padding").as_bytes(), 8);
            }
            m.remember(Source::Post, b"echo MARKER_12345", 8);
            kept += usize::from(m.find(b"echo MARKER_12345", SinkClass::Command).is_some());
            m.clear();
        }
        assert!((30..=130).contains(&kept), "kept {kept} of 300");
    }

    #[test]
    fn one_source_cannot_starve_another() {
        // A handful of POST and cookie values, then a flood of JSON strings
        // and headers: the reserve keeps every one of the handful.
        for flood_first in [false, true] {
            let mut m = InputMemory::new();
            let flood = |m: &mut InputMemory| {
                for i in 0..5000 {
                    m.remember(Source::Json, format!("json-junk-{i:05}").as_bytes(), 8);
                    m.remember(Source::Header, format!("header-junk-{i:05}").as_bytes(), 8);
                }
            };
            let few = |m: &mut InputMemory| {
                for i in 0..CORR_RESERVED_PER_SOURCE {
                    m.remember(Source::Post, format!("post-value-{i:02}").as_bytes(), 8);
                    m.remember(Source::Cookie, format!("cookie-value-{i:02}").as_bytes(), 8);
                }
            };
            if flood_first {
                flood(&mut m);
                few(&mut m);
            } else {
                few(&mut m);
                flood(&mut m);
            }
            assert_eq!(m.len(), CORR_MAX_VALUES);
            for i in 0..CORR_RESERVED_PER_SOURCE {
                let h = m.find(format!("post-value-{i:02}").as_bytes(), SinkClass::Command);
                assert_eq!(h.map(|h| h.source), Some(Source::Post), "flood_first {flood_first} post {i}");
                let h = m.find(format!("cookie-value-{i:02}").as_bytes(), SinkClass::Command);
                assert_eq!(h.map(|h| h.source), Some(Source::Cookie), "flood_first {flood_first} cookie {i}");
            }
            assert_eq!(count_of(&m, Source::Post), CORR_RESERVED_PER_SOURCE);
            assert!(count_of(&m, Source::Json) >= CORR_RESERVED_PER_SOURCE);
            assert!(count_of(&m, Source::Header) >= CORR_RESERVED_PER_SOURCE);
            assert_eq!(
                m.src_count.iter().map(|&c| c as usize).sum::<usize>(),
                CORR_MAX_VALUES,
                "per-source counts stay consistent"
            );
        }
    }

    #[test]
    fn a_full_table_stays_fast_under_a_flood() {
        let mut m = InputMemory::new();
        let t = std::time::Instant::now();
        for i in 0..200_000u32 {
            m.remember(Source::Json, format!("flood-{i:08}").as_bytes(), 8);
        }
        assert!(t.elapsed().as_secs() < 5);
        assert_eq!(m.len(), CORR_MAX_VALUES);
    }

    #[test]
    fn replaced_slots_do_not_leak_the_old_value() {
        let mut m = InputMemory::new();
        let long = [b'L'; CORR_MAX_VALUE_BYTES];
        for _ in 0..CORR_MAX_VALUES {
            m.remember(Source::Get, &long, 8);
        }
        for i in 0..20_000 {
            m.remember(Source::Get, format!("short-{i:06}").as_bytes(), 8);
        }
        // A short value that replaced a long one must not match the long
        // value's tail bytes.
        for i in 0..CORR_MAX_VALUES {
            let e = &m.entries[i];
            let off = i * CORR_MAX_VALUE_BYTES;
            assert!(m.buf[off + e.len as usize..off + CORR_MAX_VALUE_BYTES].iter().all(|&b| b == 0), "slot {i}");
        }
    }

    // ---- new sources -------------------------------------------------------

    #[test]
    fn json_and_header_values_report_their_source() {
        let mut m = InputMemory::new();
        m.remember(Source::Json, b"echo MARKER_JSON", 8);
        m.remember(Source::Header, b"echo MARKER_HEADER", 8);
        m.remember(Source::Path, b"/index.php/echo MARKER_PATH", 8);
        m.remember(Source::Body, b"not through this door", 8);
        assert_eq!(m.len(), 2);
        assert_eq!(m.find(b"echo MARKER_JSON", SinkClass::Command).unwrap().source, Source::Json);
        assert_eq!(m.find(b"echo MARKER_HEADER; true", SinkClass::Command).unwrap().source, Source::Header);
    }

    #[test]
    fn raw_body_is_one_value_fed_in_chunks() {
        let body = b"echo MARKER_BODY_12345";
        for step in [1usize, 3, 7, 64] {
            let mut m = InputMemory::new();
            for c in body.chunks(step) {
                m.remember_body(c, 8);
            }
            assert!(!m.is_empty());
            assert_eq!(m.len(), 0, "the body does not take a table slot");
            let h = m.find(body, SinkClass::Command).unwrap();
            assert_eq!((h.source, h.kind), (Source::Body, MatchKind::Whole), "step {step}");
            assert_eq!(kind(&m, "echo MARKER_BODY_12345 2>&1", SinkClass::Command), Some(MatchKind::Start));
            // Half of the body is not the body.
            assert_eq!(kind(&m, "echo MARKER_", SinkClass::Command), None);
        }
        // Under the minimum it does not take part; it does once it has grown.
        let mut m = InputMemory::new();
        m.remember_body(b"uptime", 8);
        assert_eq!(kind(&m, "uptime", SinkClass::Command), None);
        m.remember_body(b" -p", 8);
        assert_eq!(kind(&m, "uptime -p", SinkClass::Command), Some(MatchKind::Whole));
        // A long body: prefix and length; never quote-exempt past the window.
        let mut m = InputMemory::new();
        let long = vec![b'a'; CORR_MAX_CLASSIFY_BYTES + 100];
        for c in long.chunks(1000) {
            m.remember_body(c, 8);
        }
        assert_eq!(m.find(&long, SinkClass::Code).map(|h| h.kind), Some(MatchKind::Whole));
        let mut quoted = b"$t = '".to_vec();
        quoted.extend_from_slice(&long);
        quoted.extend_from_slice(b"';");
        assert_eq!(m.find(&quoted, SinkClass::Code).map(|h| h.kind), Some(MatchKind::Inside));
        m.clear();
        assert!(m.is_empty() && m.buf.iter().all(|&b| b == 0));
        assert_eq!(m.find(&long, SinkClass::Code), None);
    }

    #[test]
    fn body_syntax_is_classified_across_chunks() {
        let mut m = InputMemory::new();
        m.remember_body(b"example.test", 8);
        m.remember_body(b"; echo MARKER_1", 8);
        assert_eq!(kind(&m, "ping example.test; echo MARKER_1", SinkClass::Command), Some(MatchKind::Inside));
    }

    // ---- unserialize -------------------------------------------------------

    #[test]
    fn serialized_sinks_match_the_whole_argument_only() {
        let obj = "O:8:\"stdClass\":0:{}";
        let m = mem(&[(Source::Cookie, obj)]);
        assert_eq!(kind(&m, obj, SinkClass::Serialized), Some(MatchKind::Whole));
        assert_eq!(kind(&m, &format!("{obj}trailing"), SinkClass::Serialized), None);
        assert_eq!(kind(&m, &format!("a:1:{{i:0;{obj}}}"), SinkClass::Serialized), None);
    }

    // ---- outbound URLs -----------------------------------------------------

    fn url(m: &InputMemory, arg: &str, bare: bool) -> Option<(Source, UrlMatch)> {
        m.find_url(arg.as_bytes(), bare)
    }

    #[test]
    fn whole_url_and_host_matches() {
        let m = mem(&[
            (Source::Post, "http://target.example.test/hook?id=1"),
            (Source::Get, "internal.example.test"),
            (Source::Json, "https://base.example.test"),
            (Source::Header, "proxy.example.test:8080"),
        ]);
        assert_eq!(url(&m, "http://target.example.test/hook?id=1", false), Some((Source::Post, UrlMatch::WholeUrl)));
        // The script appended something: not the whole URL, and the value is
        // more than the host, so nothing.
        assert_eq!(url(&m, "http://target.example.test/hook?id=1&x=2", false), None);
        // The request supplied the host.
        assert_eq!(url(&m, "http://internal.example.test/api/v1/status", false), Some((Source::Get, UrlMatch::Host)));
        assert_eq!(url(&m, "https://user:pw@internal.example.test:8443/x", false), Some((Source::Get, UrlMatch::Host)));
        assert_eq!(url(&m, "compress.zlib://http://internal.example.test/x", false), Some((Source::Get, UrlMatch::Host)));
        // ... or the scheme and host, with the path added by the script.
        assert_eq!(url(&m, "https://base.example.test/api/v1", false), Some((Source::Json, UrlMatch::Host)));
        // ... or host:port.
        assert_eq!(url(&m, "http://proxy.example.test:8080/", false), Some((Source::Header, UrlMatch::Host)));
        // Bare targets (fsockopen, curl): the argument is the host.
        assert_eq!(url(&m, "internal.example.test", true), Some((Source::Get, UrlMatch::Host)));
        assert_eq!(url(&m, "internal.example.test:6379", true), Some((Source::Get, UrlMatch::Host)));
        assert_eq!(url(&m, "tcp://internal.example.test:6379", true), Some((Source::Get, UrlMatch::Host)));
        assert_eq!(url(&m, "proxy.example.test:8080", true), Some((Source::Header, UrlMatch::Host)));
    }

    #[test]
    fn url_near_misses_do_not_match() {
        let m = mem(&[
            (Source::Get, "internal.example.test"),
            (Source::Get, "/var/data/report.csv"),
            (Source::Get, "report-2026.csv"),
            (Source::Post, "order-12345678"),
        ]);
        // A file path is not an outbound target, even when it is the value.
        assert_eq!(url(&m, "/var/data/report.csv", false), None);
        assert_eq!(url(&m, "report-2026.csv", false), None);
        // The value is in the path or the query, or only part of the host.
        assert_eq!(url(&m, "https://api.example.test/orders/order-12345678", false), None);
        assert_eq!(url(&m, "https://api.example.test/?host=internal.example.test", false), None);
        assert_eq!(url(&m, "https://sub.internal.example.test/", false), None);
        assert_eq!(url(&m, "https://internal.example.test.evil.example/", false), None);
        // Userinfo is not the host.
        assert_eq!(url(&m, "https://internal.example.test@other.example.test/", false), None);
        // Without a scheme a URL sink is reading a file.
        assert_eq!(url(&m, "internal.example.test", false), None);
        // Empty and tiny arguments.
        assert_eq!(url(&m, "", true), None);
        assert_eq!(url(&m, "://", true), None);
        assert_eq!(url(&m, "http://", false), None);
    }

    #[test]
    fn url_authority_edge_cases_are_safe() {
        let m = mem(&[(Source::Get, "fe80::1234:5678"), (Source::Get, "internal.example.test")]);
        assert_eq!(url(&m, "http://[fe80::1234:5678]:8080/x", false), Some((Source::Get, UrlMatch::Host)));
        assert_eq!(url(&m, "http://[fe80::1234:5678", false), None, "unclosed bracket");
        // An authority that does not end within the read window is not trusted.
        let long = format!("http://{}internal.example.test/", "a".repeat(CORR_MAX_URL_BYTES));
        assert_eq!(url(&m, &long, false), None);
        // Many nested schemes: bounded peeling, no panic.
        let nested = format!("{}internal.example.test/", "a://".repeat(50));
        assert_eq!(url(&m, &nested, false), None);
        for junk in ["a://", "@@@@", "[]", "http://@", "http://:80", "::::", "http://[", "x://y://z://w://v://"] {
            let _ = url(&m, junk, false);
            let _ = url(&m, junk, true);
        }
    }

    // ---- sql_injection_at_query -------------------------------------------

    use crate::sqllex::{Dialect, SqlKind};

    fn sql(m: &InputMemory, q: &str) -> Option<SqlKind> {
        m.find_sql(q.as_bytes(), Dialect::MySql).map(|h| h.kind)
    }

    #[test]
    fn sql_event_names_the_source_and_the_kind() {
        let m = mem(&[(Source::Cookie, "1 OR 1=1"), (Source::Json, "x' OR '1'='1")]);
        let h = m.find_sql(b"SELECT * FROM t WHERE id = 1 OR 1=1", Dialect::MySql).unwrap();
        assert_eq!((h.source, h.kind), (Source::Cookie, SqlKind::NumericTokens));
        let h = m.find_sql(b"SELECT * FROM t WHERE n = 'x' OR '1'='1'", Dialect::Ansi).unwrap();
        assert_eq!((h.source, h.kind), (Source::Json, SqlKind::BreaksString));
        assert!(m.probe_sql(b"SELECT * FROM t WHERE id = 1 OR 1=1"));
        assert!(!m.probe_sql(b"SELECT * FROM t WHERE id = 1"));
        assert_eq!(sql(&m, "SELECT * FROM t WHERE id = 1"), None);
        assert_eq!(sql(&InputMemory::new(), "SELECT * FROM t WHERE id = 1 OR 1=1"), None);
        assert!(!InputMemory::new().probe_sql(b"SELECT 1 OR 1=1"));
    }

    #[test]
    fn sql_escaped_values_are_not_found_or_are_contained() {
        let m = mem(&[
            (Source::Post, "it's a test"),
            (Source::Post, "SELECT name FROM users"),
            (Source::Get, "created_at"),
            (Source::Get, "1,2,3,4,5"),
        ]);
        // addslashes changed the value: not there verbatim.
        assert_eq!(sql(&m, r"INSERT INTO c (body) VALUES ('it\'s a test')"), None);
        assert!(!m.probe_sql(br"INSERT INTO c (body) VALUES ('it\'s a test')"));
        assert_eq!(sql(&m, "SELECT * FROM p WHERE t LIKE '%SELECT name FROM users%' ORDER BY created_at"), None);
        assert_eq!(sql(&m, "SELECT * FROM p WHERE id IN (1,2,3,4,5)"), None);
        // The same words outside the literal are an event.
        assert_eq!(sql(&m, "SELECT 1 UNION SELECT name FROM users"), Some(SqlKind::Tokens));
    }

    #[test]
    fn sql_every_occurrence_is_judged() {
        // Harmless in a literal first, structure later.
        let m = mem(&[(Source::Get, "1 OR 1=1")]);
        assert_eq!(
            sql(&m, "SELECT * FROM t WHERE note = '1 OR 1=1' AND id = 1 OR 1=1"),
            Some(SqlKind::NumericTokens)
        );
    }

    #[test]
    fn sql_match_ignores_whitespace_around_the_value() {
        // The application trimmed the value; the request padded it.
        let m = mem(&[(Source::Get, "  \t1 OR 1=1 \n"), (Source::Get, "   created_at   ")]);
        assert_eq!(sql(&m, "SELECT * FROM t WHERE id=1 OR 1=1"), Some(SqlKind::NumericTokens));
        assert_eq!(sql(&m, "SELECT * FROM t ORDER BY created_at"), None);
        // Untrimmed: the same answers.
        assert_eq!(sql(&m, "SELECT * FROM t WHERE id=  \t1 OR 1=1 \n"), Some(SqlKind::NumericTokens));
        // Whitespace only, or a core shorter than a gram: not matchable.
        let m = mem(&[(Source::Get, "          "), (Source::Get, "    ab    ")]);
        assert_eq!(m.len(), 2);
        assert!(!m.probe_sql(b"SELECT            ab    FROM t"));
        // The other sinks still see the value as it was sent.
        let m = mem(&[(Source::Get, "  echo MARKER_1")]);
        assert_eq!(kind(&m, "  echo MARKER_1", SinkClass::Command), Some(MatchKind::Whole));
        assert_eq!(kind(&m, "echo MARKER_1", SinkClass::Command), None);
    }

    #[test]
    fn sql_long_value_padding_does_not_hide_the_payload() {
        // 200 bytes of padding, then the breakout: the stored prefix is all
        // padding, the tail hash confirms the rest.
        let v = format!("{}' OR '1'='1", "a".repeat(200));
        let mut m = InputMemory::new();
        m.remember(Source::Post, v.as_bytes(), 8);
        let q = format!("SELECT * FROM t WHERE n = '{v}'");
        assert_eq!(sql(&m, &q), Some(SqlKind::BreaksString));
        // Numeric context, zero padded.
        let v = format!("{}1 OR 1=1", "0".repeat(300));
        let mut m = InputMemory::new();
        m.remember(Source::Get, v.as_bytes(), 8);
        assert_eq!(sql(&m, &format!("SELECT * FROM t WHERE id = {v}")), Some(SqlKind::NumericTokens));
        // Trailing whitespace on a long value is trimmed too.
        let mut m = InputMemory::new();
        m.remember(Source::Get, format!("{v}  \n").as_bytes(), 8);
        assert_eq!(sql(&m, &format!("SELECT * FROM t WHERE id = {v}")), Some(SqlKind::NumericTokens));
    }

    #[test]
    fn sql_long_value_changed_by_the_application_is_not_an_event() {
        // A 300-byte comment with an apostrophe at byte 250, escaped: the
        // first 128 bytes are there verbatim, the rest is not.
        let v = format!("{}it's{}", "word ".repeat(50), " more".repeat(10));
        let mut m = InputMemory::new();
        m.remember(Source::Post, v.as_bytes(), 8);
        let q = format!("INSERT INTO c (body) VALUES ('{}')", v.replace('\'', "\\'"));
        assert_eq!(sql(&m, &q), None);
        // Cut short by the application inside a literal (substr): the span
        // the whole value would cover crosses the closing quote, but the
        // tail is not the value's, so nothing is reported.
        let v = "u".repeat(300);
        let mut m = InputMemory::new();
        m.remember(Source::Header, v.as_bytes(), 8);
        let q = format!("INSERT INTO c (agent, ip) VALUES ('{}', '203.0.113.7'), ('x', 'y'){}", &v[..254], " ".repeat(60));
        assert_eq!(sql(&m, &q), None);
        // A long value wholly inside a literal: no hash needed, no event.
        let q = format!("INSERT INTO c (agent) VALUES ('{v}')");
        assert_eq!(sql(&m, &q), None);
    }

    #[test]
    fn sql_long_value_without_a_tail_hash_is_judged_on_its_prefix() {
        // Only the prefix was in hand (a JSON string over the extractor's cap).
        let v = format!("{}' OR '1'='1", "a".repeat(200));
        let mut m = InputMemory::new();
        m.remember_len(Source::Json, &v.as_bytes()[..150], v.len(), 8);
        assert_eq!(sql(&m, &format!("SELECT * FROM t WHERE n = '{v}'")), None, "documented gap");
        // A prefix that is itself structure is still an event.
        let v = format!("1 OR 1=1 OR {}", "1=1 OR ".repeat(40));
        let mut m = InputMemory::new();
        m.remember_len(Source::Json, &v.as_bytes()[..150], v.len(), 8);
        assert_eq!(sql(&m, &format!("SELECT * FROM t WHERE id = {v}")), Some(SqlKind::NumericTokens));
        // The raw body: prefix only.
        let mut m = InputMemory::new();
        m.remember_body(b"1 OR 1=1 OR 2=2", 8);
        let h = m.find_sql(b"SELECT * FROM t WHERE id = 1 OR 1=1 OR 2=2", Dialect::MySql).unwrap();
        assert_eq!((h.source, h.kind), (Source::Body, SqlKind::NumericTokens));
    }

    #[test]
    fn sql_scan_is_capped_and_adversarial_input_is_bounded() {
        let m = mem(&[(Source::Get, "1 OR 1=1"), (Source::Get, "aaaaaaaa"), (Source::Get, "1,1,1,1,1,1,1,1")]);
        // Past the cap: not seen.
        let q = format!("SELECT '{}' FROM t WHERE id = 1 OR 1=1", "x".repeat(CORR_MAX_SCAN_BYTES));
        assert_eq!(sql(&m, &q), None);
        // A filter hit at every position inside one huge literal, a huge word
        // and a huge list: bounded, no event, no panic.
        let t = std::time::Instant::now();
        for q in [
            format!("SELECT '{}'", "a".repeat(200_000)),
            format!("SELECT {}", "a".repeat(200_000)),
            format!("SELECT {}", "1,".repeat(100_000)),
        ] {
            for d in [Dialect::MySql, Dialect::Ansi, Dialect::Unknown] {
                assert_eq!(m.find_sql(q.as_bytes(), d), None);
            }
            assert!(m.probe_sql(q.as_bytes()));
        }
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "{:?}", t.elapsed());
        // Binary and tiny inputs.
        for q in [&b""[..], b"abc", &[0u8; 64], &[0xFFu8; 64], b"'", b"/*", b"\\"] {
            for d in [Dialect::MySql, Dialect::Ansi, Dialect::Unknown] {
                let _ = m.find_sql(q, d);
            }
        }
    }

    #[test]
    fn sql_view_is_wiped_with_the_table() {
        let mut m = mem(&[(Source::Get, "  1 OR 1=1  ")]);
        assert!(m.probe_sql(b"x = 1 OR 1=1"));
        m.clear();
        assert!(!m.probe_sql(b"x = 1 OR 1=1"));
        assert_eq!(sql(&m, "x = 1 OR 1=1"), None);
    }
}
