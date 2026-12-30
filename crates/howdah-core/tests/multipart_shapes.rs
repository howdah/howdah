use howdah_core::multipart::{Event, MalformedBody, MultipartState};

const B: &[u8] = b"XyZ123";

fn three_part_body() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"preamble ignored\r\n");
    v.extend_from_slice(b"--XyZ123\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n");
    v.extend_from_slice(b"--XyZ123\r\nContent-Disposition: form-data; name=\"up\"; filename=\"x.txt\"\r\nContent-Type: text/plain\r\n\r\nfile\r\n--XyZ12 not-a-delim\r\n\r\n");
    v.extend_from_slice(b"\r\n--XyZ123\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n\r\n--XyZ123--\r\nepilogue");
    v
}

/// Run whole-body, returning (events, parts, files).
fn run(chunks: &[&[u8]]) -> Result<(Vec<Event>, u64, u64), MalformedBody> {
    let mut s = MultipartState::new(B);
    let mut ev = Vec::new();
    for c in chunks {
        ev.extend(s.feed(c)?);
    }
    ev.extend(s.finish()?);
    Ok((ev, s.parts(), s.files()))
}

#[test]
fn well_formed_three_parts() {
    let body = three_part_body();
    let (ev, parts, files) = run(&[&body]).unwrap();
    assert_eq!(parts, 3);
    assert_eq!(files, 1);
    assert_eq!(ev.iter().filter(|e| **e == Event::PartStart).count(), 3);
    assert_eq!(ev.iter().filter(|e| **e == Event::PartEnd).count(), 3);
    assert_eq!(ev.last(), Some(&Event::BodyEnd));
    assert!(ev.contains(&Event::FileStart { filename_len: 5 }));
    assert!(ev.contains(&Event::FieldStart { name_len: 1 }));
    // per-part header counts: part 2 has two headers
    let hdrs: Vec<usize> = ev
        .split(|e| *e == Event::PartStart)
        .skip(1)
        .map(|p| p.iter().filter(|e| matches!(e, Event::PartHeader { .. })).count())
        .collect();
    assert_eq!(hdrs, vec![1, 2, 1]);
    assert!(ev.contains(&Event::PartData { len: 5 }));
    assert!(ev.contains(&Event::PartData { len: 29 }));
    assert!(ev.contains(&Event::PartData { len: 0 }));
}

#[test]
fn headers_counter_tracks_current_part() {
    let mut s = MultipartState::new(B);
    s.feed(b"--XyZ123\r\nContent-Disposition: form-data; name=\"a\"\r\nX-A: 1\r\n").unwrap();
    assert_eq!(s.headers_in_current_part(), 2);
    assert_eq!(s.parts(), 1);
}

#[test]
fn one_byte_chunks_equal_whole() {
    let body = three_part_body();
    let whole = run(&[&body]).unwrap();
    let singles: Vec<&[u8]> = body.chunks(1).collect();
    assert_eq!(run(&singles).unwrap(), whole);
    for n in 2..40 {
        let cs: Vec<&[u8]> = body.chunks(n).collect();
        assert_eq!(run(&cs).unwrap(), whole, "chunk size {n}");
    }
}

#[test]
fn truncated_is_malformed() {
    let body = three_part_body();
    let cut = &body[..body.len() - 30];
    assert!(run(&[cut]).is_err());
    assert!(run(&[b"--XyZ123\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nabc"]).is_err());
    assert!(run(&[b""]).is_err());
}

#[test]
fn bad_boundary_is_malformed() {
    // delimiter line followed by garbage
    assert!(run(&[b"--XyZ123garbage\r\n"]).is_err());
    // empty boundary
    let mut s = MultipartState::new(b"");
    assert!(s.feed(b"--\r\n").is_err());
}

#[test]
fn duplicate_boundary_is_malformed() {
    let mut b = three_part_body();
    b.extend_from_slice(b"\r\n--XyZ123\r\nContent-Disposition: form-data; name=\"z\"\r\n\r\nq\r\n--XyZ123--\r\n");
    assert!(run(&[&b]).is_err());
}

#[test]
fn conflicting_content_disposition_is_malformed() {
    let two = b"--XyZ123\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nx\r\n--XyZ123--";
    assert!(run(&[two]).is_err());
    let dup = b"--XyZ123\r\nContent-Disposition: form-data; name=\"a\"; name=\"b\"\r\n\r\nx\r\n--XyZ123--";
    assert!(run(&[dup]).is_err());
    let missing = b"--XyZ123\r\nX-A: b\r\n\r\nx\r\n--XyZ123--";
    assert!(run(&[missing]).is_err());
}

#[test]
fn self_overlapping_boundary_is_chunk_independent() {
    let body: &[u8] = b"--aa\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n\r\n--a\r\n--\r\n-\r\n--aXaa\r\n--a\r\n--aa--";
    let go = |cs: &[&[u8]]| {
        let mut s = MultipartState::new(b"aa");
        let mut ev = Vec::new();
        for c in cs {
            ev.extend(s.feed(c).unwrap());
        }
        ev.extend(s.finish().unwrap());
        ev
    };
    let whole = go(&[body]);
    assert!(whole.iter().any(|e| matches!(e, Event::PartData { len } if *len > 10)));
    let singles: Vec<&[u8]> = body.chunks(1).collect();
    assert_eq!(go(&singles), whole);
}

#[test]
fn errors_are_sticky_and_never_panic() {
    let mut s = MultipartState::new(B);
    assert!(s.feed(b"--XyZ123 x\r\n").is_err());
    assert!(s.feed(b"anything").is_err());
}

// Differential test for the CR search in the parser's fast skip. Byte-by-byte
// feeding never searches ahead more than one byte, so it is the reference for
// whole-body feeding and for chunk sizes around SIMD register widths.

/// Everything the parser reports for one body fed in chunks of `n` bytes.
#[derive(Debug, PartialEq)]
struct Outcome {
    events: Vec<Event>,
    error: Option<MalformedBody>,
    nonfile_bytes: u64,
    fcgi: bool,
    max_part_data: u64,
    total_fed: u64,
}

fn outcome(body: &[u8], n: usize) -> Outcome {
    let mut s = MultipartState::new(B);
    let mut events = Vec::new();
    let mut error = None;
    // The bodies below fail only in `finish`, if at all, so no events are lost
    // inside a failing `feed` and everything can be compared exactly.
    for c in body.chunks(n) {
        events.extend(s.feed(c).expect("framing is valid"));
    }
    match s.finish() {
        Ok(e) => events.extend(e),
        Err(e) => error = Some(e),
    }
    Outcome {
        events,
        error,
        nonfile_bytes: s.total_nonfile_bytes(),
        fcgi: s.fcgi_smuggle(),
        max_part_data: s.max_part_data_seen(),
        total_fed: s.total_fed_bytes(),
    }
}

/// One part: (is a file, data).
fn body_of(preamble: &[u8], parts: &[(bool, &[u8])]) -> Vec<u8> {
    let mut v = preamble.to_vec();
    if !v.is_empty() {
        v.extend_from_slice(b"\r\n");
    }
    for (file, data) in parts {
        v.extend_from_slice(b"--XyZ123\r\nContent-Disposition: form-data; name=\"a\"");
        if *file {
            v.extend_from_slice(b"; filename=\"x\"");
        }
        v.extend_from_slice(b"\r\n\r\n");
        v.extend_from_slice(data);
        v.extend_from_slice(b"\r\n");
    }
    v.extend_from_slice(b"--XyZ123--\r\n");
    v
}

/// xorshift64 with a fixed seed: the same bodies on every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    /// Data rich in CRs, line ends and near-boundaries, never a full delimiter.
    fn data(&mut self, pieces: usize) -> Vec<u8> {
        let mut v = Vec::new();
        for _ in 0..pieces {
            match self.below(8) {
                0 => v.push(b'\r'),
                1 => v.extend_from_slice(b"\r\n"),
                2 => v.extend(std::iter::repeat_n(b'\r', 1 + self.below(40))),
                3 => {
                    // `\r\n--` plus part of the boundary, then a mismatch.
                    let near = b"\r\n--XyZ123";
                    v.extend_from_slice(&near[..1 + self.below(near.len() - 1)]);
                    v.push(b'.');
                }
                4 => v.push([0x00, 0x0C, 0x0E, 0x8D, 0xFF, b'\n', b'-'][self.below(7)]),
                _ => {
                    let run = self.below(70);
                    v.extend(std::iter::repeat_n(b'a', run));
                }
            }
        }
        v
    }
}

#[test]
fn cr_search_is_chunk_independent() {
    let mut bodies: Vec<Vec<u8>> = Vec::new();

    // A CR at every offset of file, field and preamble data.
    for at in 0..=70 {
        let mut d = vec![b'a'; 71];
        d[at] = b'\r';
        bodies.push(body_of(b"", &[(true, &d)]));
        bodies.push(body_of(b"", &[(false, &d)]));
        bodies.push(body_of(&d, &[(true, b"z")]));
    }

    // No CR at all; runs of CR; unusual bytes.
    for len in [0, 1, 31, 32, 33, 64, 65, 500] {
        let plain = vec![b'a'; len];
        let crs = vec![b'\r'; len];
        let odd: Vec<u8> = [0x00, 0x0C, 0x0E, 0x8D, 0xFF]
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect();
        for d in [&plain, &crs, &odd] {
            bodies.push(body_of(d, &[(true, d), (false, d)]));
        }
    }

    // Data over 64 KiB, without a CR and with one only near the end.
    let mut big = vec![b'a'; 70_000];
    bodies.push(body_of(b"", &[(true, &big)]));
    bodies.push(body_of(b"", &[(false, &big)]));
    big[69_990] = b'\r';
    bodies.push(body_of(b"", &[(true, &big)]));

    // FastCGI framing, which must be reported outside file data only.
    let mut fcgi = vec![b'a'; 40];
    fcgi.extend_from_slice(&[1, 4, 0, 1, 0, 20, 0, 0, b'\r', 9, 3]);
    fcgi.extend_from_slice(b"PHP_VALUEx=1");
    bodies.push(body_of(b"", &[(false, &fcgi)]));
    bodies.push(body_of(&fcgi, &[(true, b"z")]));
    bodies.push(body_of(b"", &[(true, &fcgi)]));

    // Generated preambles and parts.
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..200 {
        let n = rng.below(12);
        let preamble = rng.data(n);
        let data: Vec<(bool, Vec<u8>)> = (0..1 + rng.below(3))
            .map(|_| {
                let n = rng.below(30);
                (rng.below(2) == 0, rng.data(n))
            })
            .collect();
        let parts: Vec<(bool, &[u8])> = data.iter().map(|(f, d)| (*f, d.as_slice())).collect();
        bodies.push(body_of(&preamble, &parts));
    }

    // Truncated bodies: cut inside data, inside the closing delimiter and
    // right after a CR.
    let whole = body_of(b"", &[(false, b"abc\rdef"), (true, b"ghi\r\njkl")]);
    for cut in 1..20 {
        bodies.push(whole[..whole.len() - cut].to_vec());
    }
    bodies.push(body_of(b"", &[(false, &vec![b'a'; 300])])[..200].to_vec());

    let (mut failed, mut smuggle) = (0, 0);
    for (b, body) in bodies.iter().enumerate() {
        let reference = outcome(body, 1);
        failed += usize::from(reference.error.is_some());
        smuggle += usize::from(reference.fcgi);
        for n in [body.len(), 15, 16, 17, 31, 32, 33, 63, 64, 65] {
            assert_eq!(outcome(body, n), reference, "body {b}, chunk size {n}");
        }
    }
    // The set really holds both outcomes of each kind.
    assert!(failed > 0 && failed < bodies.len());
    assert!(smuggle > 0 && smuggle < bodies.len());
}

#[test]
fn cr_search_reports_exact_data_lengths() {
    for at in 0..=70 {
        let mut d = vec![b'a'; 71];
        d[at] = b'\r';
        let body = body_of(b"", &[(true, &d), (false, &d)]);
        let got = outcome(&body, body.len());
        let lens: Vec<&Event> = got
            .events
            .iter()
            .filter(|e| matches!(e, Event::PartData { .. }))
            .collect();
        assert_eq!(lens, vec![&Event::PartData { len: 71 }; 2], "CR at {at}");
        assert_eq!(got.nonfile_bytes, 71);
        assert_eq!(got.error, None);
    }
}
