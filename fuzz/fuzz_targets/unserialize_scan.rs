#![no_main]
//! Fuzz the serialized-payload class scanner (`sinks::unserialize_classes`)
//! behind the `unserialize` allowlist. Must never panic and must respect its
//! bounds; and for a payload made of well-formed object tokens it must report
//! every class in order, or say it was capped. A missed class would let an
//! unlisted class through the allowlist.
use howdah_core::sinks::{unserialize_classes, MAX_CLASSES, MAX_CLASS_NAME};
use libfuzzer_sys::fuzz_target;

fn structured(data: &[u8]) {
    let Some((&k, rest)) = data.split_first() else { return };
    let k = k as usize % 80;
    let mut payload = format!("a:{k}:{{").into_bytes();
    let mut want: Vec<String> = Vec::new();
    let mut it = rest.iter().copied().chain(std::iter::repeat(7u8));
    for i in 0..k {
        let kind = if it.next().unwrap() & 1 == 1 { 'O' } else { 'C' };
        let len = it.next().unwrap() as usize % 20 + 1;
        let name: String = (0..len)
            .map(|_| b"ABCOabco_\\XYZ019"[it.next().unwrap() as usize % 16] as char)
            .collect();
        payload.extend_from_slice(format!("i:{i};{kind}:{len}:\"{name}\":0:{{}}").as_bytes());
        want.push(name);
    }
    payload.push(b'}');
    let scan = unserialize_classes(&payload);
    assert_eq!(scan.capped, k > MAX_CLASSES, "k={k}");
    want.truncate(MAX_CLASSES);
    assert_eq!(scan.classes, want);
}

fuzz_target!(|data: &[u8]| {
    let scan = unserialize_classes(data);
    assert!(scan.classes.len() <= MAX_CLASSES);
    assert!(scan.classes.iter().all(|c| !c.is_empty() && c.chars().count() <= MAX_CLASS_NAME));
    assert_eq!(scan.has_classes(), !scan.classes.is_empty());
    structured(data);
});
