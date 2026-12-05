#![no_main]
//! Fuzz the phar signature-type classifier (`sinks::phar_sig`), which walks
//! native, zip and tar archive structure from an untrusted file. Must never
//! panic, must do work linear in the file size, and an archive whose native
//! trailer declares a keyless digest is always reported `Keyless` (the
//! downgrade the guard refuses), whatever else the bytes can be read as.
use howdah_core::sinks::phar_sig::{classify, verdict, PharSig};
use libfuzzer_sys::fuzz_target;

fn run(bytes: &[u8]) -> (PharSig, usize) {
    let mut reads = 0usize;
    let mut rd = |off: u64, buf: &mut [u8]| {
        reads += 1;
        let Ok(o) = usize::try_from(off) else { return false };
        match o.checked_add(buf.len()) {
            Some(e) if e <= bytes.len() => {
                buf.copy_from_slice(&bytes[o..e]);
                true
            }
            _ => false,
        }
    };
    let sig = classify(bytes.len() as u64, &mut rd);
    (sig, reads)
}

fuzz_target!(|data: &[u8]| {
    let (sig, reads) = run(data);
    assert!(reads <= data.len() + 1024, "{reads} reads for {} bytes", data.len());
    assert_eq!(verdict(sig, false), None);
    let _ = verdict(sig, true);

    // Native trailer: <body><flags u32 LE>"GBMB".
    if data.len() >= 4 {
        let (f, body) = data.split_at(4);
        let flags = u32::from_le_bytes([f[0], f[1], f[2], f[3]]);
        if !matches!(flags, 0x10..=0x12) {
            let mut a = body.to_vec();
            a.extend_from_slice(f);
            a.extend_from_slice(b"GBMB");
            let (sig, _) = run(&a);
            assert!(matches!(sig, PharSig::Keyless(_)), "keyless trailer read as {sig:?}");
            assert_eq!(verdict(sig, true), Some("signature-downgrade"));
        }
    }
});
