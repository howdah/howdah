#![no_main]
//! Fuzz the SQL lexer and the `sql_injection_at_query` judgment
//! (`sqllex::judge_span`, `InputMemory::find_sql`).
//!
//! Arbitrary bytes as a query, with arbitrary spans and arbitrary remembered
//! values, must never panic and must do bounded work (the walk budget; the
//! fuzzer's own timeout is the witness), and the cheap probe must never say
//! "nothing here" for a query the full check calls an event.
//!
//! The property: a request value that the application escaped correctly into
//! a single-quoted literal is NEVER an event, whatever bytes it holds: under
//! the dialect whose escaping was used, and under the unknown dialect (an
//! event there needs both readings to agree). Three escapers are modelled:
//! quote doubling read as ANSI (`SQLite3::escapeString`, `pg_escape_string`,
//! `PDO::quote` for those drivers), backslash escaping read as MySQL
//! (`mysqli_real_escape_string`, `addslashes`), and quote doubling plus
//! backslash doubling read as MySQL. An event here is a false positive on
//! code that did the right thing.
use howdah_core::correlate::InputMemory;
use howdah_core::inspect::Source;
use howdah_core::sqllex::{judge_span, Dialect};
use libfuzzer_sys::fuzz_target;

const DIALECTS: [Dialect; 3] = [Dialect::MySql, Dialect::Ansi, Dialect::Unknown];

fn escape(v: &[u8], how: u8, out: &mut Vec<u8>) -> Dialect {
    match how % 3 {
        0 => {
            for &b in v {
                if b == b'\'' {
                    out.push(b'\'');
                }
                out.push(b);
            }
            Dialect::Ansi
        }
        1 => {
            for &b in v {
                match b {
                    b'\'' | b'"' | b'\\' => out.extend_from_slice(&[b'\\', b]),
                    0 => out.extend_from_slice(b"\\0"),
                    b'\n' => out.extend_from_slice(b"\\n"),
                    b'\r' => out.extend_from_slice(b"\\r"),
                    0x1a => out.extend_from_slice(b"\\Z"),
                    _ => out.push(b),
                }
            }
            Dialect::MySql
        }
        _ => {
            for &b in v {
                if b == b'\'' || b == b'\\' {
                    out.push(b);
                }
                out.push(b);
            }
            Dialect::MySql
        }
    }
}

fn trim(v: &[u8]) -> &[u8] {
    let is = |b: &u8| matches!(*b, b' ' | b'\t' | b'\n' | b'\r' | 0 | 0x0b);
    let s = v.iter().position(|b| !is(b)).unwrap_or(v.len());
    let e = v.iter().rposition(|b| !is(b)).map_or(s, |p| p + 1);
    &v[s..e]
}

/// The property. `how` picks the escaper and the template around the literal.
fn escaped_literal_is_never_an_event(how: u8, value: &[u8]) {
    const HEADS: [&[u8]; 4] = [
        b"SELECT a FROM t WHERE c = '",
        b"UPDATE t SET c = '",
        b"SELECT a FROM t WHERE c LIKE '%",
        b"INSERT INTO t (c, d) VALUES (1, '",
    ];
    const TAILS: [&[u8]; 4] = [b"'", b"' AND d = 1 ORDER BY a", b"%' LIMIT 5", b"')"];
    let head = HEADS[(how / 3) as usize % 4];
    let tail = TAILS[(how / 12) as usize % 4];
    let mut q = head.to_vec();
    let dialect = escape(value, how, &mut q);
    let body_end = q.len();
    q.extend_from_slice(tail);

    // Every place the value (and the value without the whitespace around it)
    // sits verbatim inside the literal's body, judged directly. The table
    // keeps the first 128 bytes of a longer value and matches by them: that
    // cut is judged through the table below (it has its own, narrower rule),
    // and here it only decides whether the table check is the property.
    let core = trim(value);
    let n = value.len().min(128);
    let lead = value[..n].iter().take_while(|&&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0 | 0x0b)).count();
    let end = (lead + core.len()).min(n).max(lead);
    let kept = &value[lead..end];
    let mut all_inside = true;
    for (k, needle) in [value, core, kept].into_iter().enumerate() {
        if needle.is_empty() {
            continue;
        }
        let cut = k == 2;
        for (p, w) in q.windows(needle.len()).enumerate() {
            if w != needle {
                continue;
            }
            if p < head.len() || p + needle.len() > body_end {
                // The value happens to spell part of the template itself
                // (`c = `), or the application's quote plus the start of
                // its own escaped form. Not the property; only "no panic".
                all_inside = false;
                let _ = judge_span(&q, p, p + needle.len(), dialect);
                continue;
            }
            if cut {
                continue;
            }
            for d in [dialect, Dialect::Unknown] {
                let got = judge_span(&q, p, p + needle.len(), d);
                assert!(
                    got.is_none(),
                    "escaped value judged {:?} under {:?}: query {:?} span {}..{}",
                    got,
                    d,
                    String::from_utf8_lossy(&q),
                    p,
                    p + needle.len()
                );
            }
        }
    }
    // And through the table, the way the extension asks.
    if all_inside {
        let mut m = InputMemory::new();
        m.remember(Source::Post, value, 4);
        for d in [dialect, Dialect::Unknown] {
            let got = m.find_sql(&q, d);
            assert!(
                got.is_none(),
                "escaped value is an event ({:?}) under {:?}: query {:?}",
                got.map(|h| h.kind),
                d,
                String::from_utf8_lossy(&q)
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&ctl, rest)) = data.split_first() else { return };

    escaped_literal_is_never_an_event(ctl, rest);

    // Arbitrary bytes as the query. Spans from the input, in and out of range.
    let (a, b) = match rest {
        [a, b, ..] => (*a as usize, *b as usize),
        _ => (0, rest.len()),
    };
    for d in DIALECTS {
        let _ = judge_span(rest, 0, rest.len(), d);
        let _ = judge_span(rest, a, a + b, d);
        let _ = judge_span(rest, a.min(rest.len()), rest.len(), d);
        let _ = judge_span(rest, b, a, d);
        let _ = judge_span(rest, usize::MAX - 1, usize::MAX, d);
    }

    // Arbitrary remembered values against an arbitrary query: the input is
    // cut into a query and up to eight values at bytes the control byte picks.
    let cut = (ctl as usize * rest.len()) / 256;
    let (query, vals) = rest.split_at(cut);
    let mut m = InputMemory::new();
    let step = 4 + (ctl as usize % 29);
    for (i, v) in vals.chunks(step).take(8).enumerate() {
        let src = [Source::Get, Source::Post, Source::Cookie, Source::Json, Source::Header][i % 5];
        m.remember(src, v, 4);
    }
    m.remember_body(vals, 4);
    for d in DIALECTS {
        let hit = m.find_sql(query, d);
        if hit.is_some() {
            assert!(m.probe_sql(query), "the probe missed a query the check calls an event");
        }
    }
    // A value that IS the query is found (when it is long enough to be kept).
    if query.len() >= 8 && !query.iter().any(|b| b.is_ascii_whitespace() || *b == 0 || *b == 0x0b) {
        let mut m = InputMemory::new();
        m.remember(Source::Get, query, 4);
        assert!(m.find_sql(query, Dialect::Unknown).is_some(), "a value that is the whole query was not an event");
    }
});
