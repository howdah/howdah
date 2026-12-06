//! Observe mode (`[sinks] observe`): what a Layer 3 `proposed: ` line may say.
//!
//! Each function turns a sink argument into the allowlist entry that would
//! cover the call, or `None` when nothing may be shown. The rules (design:
//! `docs/superpowers/specs/2026-12-06-howdah-observe-l2-l3-design.md`, §3.3):
//!
//! * Only the *identity* of the thing a list names is returned: a program, a
//!   directory, a class name, a host. Never an argument, a file name, a
//!   payload, a URL.
//! * Every returned string is bounded and drawn from bytes that cannot end a
//!   TOML literal string (`'...'`): operators paste these.
//! * Every entry is checked against the real matcher before it is returned.
//!
//! Pure, linear-time, no filesystem access.

use super::ssrf::{decode_literal_ip, host_allowed, valid_allow_entry};
use super::{argv_allowed, command_allowed, include_allowed, normalize, phar_allowed, Argv, UnserializeScan};

/// Most bytes of a proposed program token.
pub const MAX_PROGRAM: usize = 128;
/// Most bytes of a proposed directory.
pub const MAX_DIR: usize = 255;
/// Most class names listed in one proposal.
pub const MAX_CLASSES_SHOWN: usize = 8;
/// Most bytes of one proposed class name.
pub const MAX_CLASS: usize = 128;
/// Most bytes of a proposed host.
pub const MAX_HOST: usize = 253;
/// Directories remembered per worker by [`SeenTable`].
pub const SEEN_SLOTS: usize = 256;

fn is_program_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_.+/-".contains(&b)
}

/// A plain program name: 1 to [`MAX_PROGRAM`] bytes of `[A-Za-z0-9_.+/-]`.
/// The set has no `=` (an environment assignment's value), no quote, no `$`,
/// no shell metacharacter and no `*`.
fn plain_program(tok: &[u8]) -> Option<&str> {
    if tok.is_empty() || tok.len() > MAX_PROGRAM || !tok.iter().all(|&b| is_program_byte(b)) {
        return None;
    }
    std::str::from_utf8(tok).ok()
}

/// The `[sinks.command_exec] allow` pattern that covers the string command
/// `cmd`: the program token alone when that is the whole command, else
/// `<program> *`. `None` when the command does not start with a plain program
/// name, or the token is followed by anything but one space (a tab or a
/// newline: no simple pattern covers that). Nothing after the token is used.
pub fn command_entry(cmd: &[u8]) -> Option<String> {
    let end = cmd.iter().position(|b| b.is_ascii_whitespace()).unwrap_or(cmd.len());
    let tok = plain_program(&cmd[..end])?;
    let pat = match cmd.get(end) {
        None => tok.to_string(),
        Some(b' ') => format!("{tok} *"),
        Some(_) => return None,
    };
    command_allowed(cmd, std::slice::from_ref(&pat)).then_some(pat)
}

/// [`command_entry`] for a `proc_open` array command: `argv[0]` is the
/// program as it stands.
pub fn argv_entry(argv: &Argv<'_>) -> Option<String> {
    let tok = plain_program(argv.elems.first()?)?;
    let pat = if argv.elems.len() == 1 && !argv.truncated { tok.to_string() } else { format!("{tok} *") };
    argv_allowed(argv, std::slice::from_ref(&pat)).then_some(pat)
}

/// `/a/b` for the components `[a, b]`, if it may be shown: not the root, at
/// most [`MAX_DIR`] bytes, printable ASCII with no quote and no backslash.
fn shown_dir(comps: &[&[u8]]) -> Option<String> {
    if comps.is_empty() {
        return None; // the root would allow everything
    }
    let mut out = String::new();
    for c in comps {
        out.push('/');
        if !c.iter().all(|&b| (0x20..0x7f).contains(&b) && !b"'\"\\".contains(&b)) {
            return None;
        }
        out.push_str(std::str::from_utf8(c).ok()?);
        if out.len() > MAX_DIR {
            return None;
        }
    }
    Some(out)
}

/// The `[sinks.include] allow_paths` entry that covers the include target
/// `target`: the directory of the lexically normalized path. `None` for a
/// relative path or a stream wrapper (no entry can cover those), a file
/// directly under `/`, or a directory that may not be shown. The file name is
/// never used.
pub fn include_dir(target: &[u8]) -> Option<String> {
    let comps = normalize(target)?;
    let (_, dir) = comps.split_last()?;
    let d = shown_dir(dir)?;
    include_allowed(target, std::slice::from_ref(&d)).then_some(d)
}

/// The `[sinks.phar] allow_paths` entry that covers a `phar://` URL: the
/// directory that holds the archive (the URL is cut at its first `.phar`
/// segment, as [`phar_allowed`] does). The path inside the archive is never
/// used.
pub fn phar_dir(url: &[u8]) -> Option<String> {
    const SCHEME: &[u8] = b"phar://";
    let rest = if url.len() >= SCHEME.len() && url[..SCHEME.len()].eq_ignore_ascii_case(SCHEME) {
        &url[SCHEME.len()..]
    } else {
        url
    };
    let mut comps = normalize(rest)?;
    if let Some(i) = comps.iter().position(|c| c.len() >= 5 && c[c.len() - 5..].eq_ignore_ascii_case(b".phar")) {
        comps.truncate(i + 1);
    }
    let (_, dir) = comps.split_last()?;
    let d = shown_dir(dir)?;
    phar_allowed(url, std::slice::from_ref(&d)).then_some(d)
}

/// The classes of a scanned payload that are not on `allow`, as text for a
/// `[sinks.unserialize] allow_classes` proposal: `'A', 'B\C'`, at most
/// [`MAX_CLASSES_SHOWN`] names of at most [`MAX_CLASS`] bytes of
/// `[A-Za-z0-9_\]`, then ` and N more` / ` and N not shown`. `None` when the
/// scan was capped (the payload could not be enumerated) or no name may be
/// shown.
pub fn class_list(scan: &UnserializeScan, allow: &[String]) -> Option<String> {
    if scan.capped {
        return None;
    }
    let mut shown: Vec<&str> = Vec::new();
    let (mut more, mut hidden) = (0usize, 0usize);
    for c in &scan.classes {
        if allow.contains(c) || shown.contains(&c.as_str()) {
            continue;
        }
        let ok = !c.is_empty()
            && c.len() <= MAX_CLASS
            && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'\\');
        if !ok {
            hidden += 1;
        } else if shown.len() == MAX_CLASSES_SHOWN {
            more += 1;
        } else {
            shown.push(c);
        }
    }
    if shown.is_empty() {
        return None;
    }
    let mut out = shown.iter().map(|c| format!("'{c}'")).collect::<Vec<_>>().join(", ");
    out = format!("[{out}]");
    if more > 0 {
        out.push_str(&format!(" and {more} more"));
    }
    if hidden > 0 {
        out.push_str(&format!(" and {hidden} not shown"));
    }
    Some(out)
}

/// The `[sinks.ssrf] allow_hosts` entry for `host` (the bare host the detect
/// line already names): the host itself, when it is a valid entry of at most
/// [`MAX_HOST`] bytes of `[A-Za-z0-9._:-]` that the matcher accepts.
pub fn host_entry(host: &str) -> Option<String> {
    let ok = !host.is_empty()
        && host.len() <= MAX_HOST
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        && valid_allow_entry(host);
    if !ok {
        return None;
    }
    let entry = host.to_string();
    host_allowed(host.as_bytes(), &[], decode_literal_ip(host.as_bytes()), std::slice::from_ref(&entry))
        .then_some(entry)
}

/// What [`SeenTable::note`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// First time this key is seen; it is now remembered.
    New,
    /// Seen before.
    Again,
    /// Not seen before, and there is no room to remember it.
    Full,
}

/// A fixed-size set of key hashes, one per worker: the dedupe for proposals
/// that exist only because observe is on (`include` with an empty
/// `allow_paths`). [`SEEN_SLOTS`] 64-bit hashes, no heap, never grows. The
/// hasher is keyed per process, so a request cannot aim two keys at one
/// hash. A full table stays full until the worker ends.
pub struct SeenTable {
    slots: [u64; SEEN_SLOTS],
    len: usize,
    keys: std::collections::hash_map::RandomState,
}

impl Default for SeenTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SeenTable {
    pub fn new() -> Self {
        SeenTable { slots: [0; SEEN_SLOTS], len: 0, keys: std::collections::hash_map::RandomState::new() }
    }

    /// Record `key`; says whether it was new.
    pub fn note(&mut self, key: &[u8]) -> Seen {
        use std::hash::{BuildHasher, Hasher};
        let mut h = self.keys.build_hasher();
        h.write(key);
        let v = h.finish().max(1);
        if self.slots[..self.len].contains(&v) {
            return Seen::Again;
        }
        if self.len == SEEN_SLOTS {
            return Seen::Full;
        }
        self.slots[self.len] = v;
        self.len += 1;
        Seen::New
    }

    pub fn is_full(&self) -> bool {
        self.len == SEEN_SLOTS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sinks::{parse_argv, unserialize_classes};

    #[test]
    fn command_entry_is_the_program_token_only() {
        assert_eq!(command_entry(b"/usr/bin/convert in.png -resize 50% out.png").as_deref(), Some("/usr/bin/convert *"));
        assert_eq!(command_entry(b"uptime").as_deref(), Some("uptime"));
        assert_eq!(command_entry(b"ls -la").as_deref(), Some("ls *"));
        // Nothing after the first space is ever in the entry.
        let e = command_entry(b"mysqldump --password=HUNTER2SECRET db").unwrap();
        assert_eq!(e, "mysqldump *");
        assert!(!e.contains("HUNTER2"));
    }

    #[test]
    fn command_entry_withholds_what_is_not_a_plain_program() {
        for cmd in [
            &b""[..],
            b" ls",                        // leading blank: an anchored pattern would need it
            b"PASSWORD=hunter2 backup.sh", // the first token is an environment value
            b"'/opt/my tools/x' a",
            b"$(id)",
            b"`id`",
            b"ls;id",
            b"a|b",
            b"ls\t-la", // token followed by a tab
            b"ls\n",
            b"caf\xc3\xa9 x",
            b"x*",
        ] {
            assert_eq!(command_entry(cmd), None, "{:?}", String::from_utf8_lossy(cmd));
        }
        let long = [b'a'; MAX_PROGRAM + 1];
        assert_eq!(command_entry(&long), None);
        assert!(command_entry(&long[..MAX_PROGRAM]).is_some());
    }

    #[test]
    fn every_command_entry_covers_its_command() {
        for cmd in [&b"a"[..], b"a b", b"/x/y-z.sh  two  spaces", b"php -r 'echo 1;'"] {
            let e = command_entry(cmd).unwrap();
            assert!(command_allowed(cmd, std::slice::from_ref(&e)), "{e}");
            // And is a pattern the config accepts: `*` only as the last byte.
            assert!(!e[..e.len() - 1].contains('*'));
        }
    }

    #[test]
    fn argv_entry_uses_argv0_as_it_stands() {
        let a = parse_argv(b"\0/usr/bin/convert\0a b\0c\0").unwrap();
        assert_eq!(argv_entry(&a).as_deref(), Some("/usr/bin/convert *"));
        let one = parse_argv(b"\0uptime\0").unwrap();
        assert_eq!(argv_entry(&one).as_deref(), Some("uptime"));
        // A truncated single element: `uptime` cannot be shown to be the whole
        // command and `uptime *` does not match what was seen. Nothing covers it.
        let cut = parse_argv(b"\x01uptime\0").unwrap();
        assert_eq!(argv_entry(&cut), None);
        let cut2 = parse_argv(b"\x01uptime\0-p\0").unwrap();
        assert_eq!(argv_entry(&cut2).as_deref(), Some("uptime *"));
        // A program with a space is quoted by the matcher: not a plain name.
        let sp = parse_argv(b"\0/opt/my tools/x\0a\0").unwrap();
        assert_eq!(argv_entry(&sp), None);
        let env = parse_argv(b"\0A=b\0").unwrap();
        assert_eq!(argv_entry(&env), None);
    }

    #[test]
    fn include_dir_is_the_directory_never_the_file() {
        assert_eq!(include_dir(b"/var/www/html/wp-includes/plugin.php").as_deref(), Some("/var/www/html/wp-includes"));
        assert_eq!(include_dir(b"/var/www/./a/../b/sess_SECRETID.php").as_deref(), Some("/var/www/b"));
        assert!(!include_dir(b"/var/www/b/sess_SECRETID.php").unwrap().contains("SECRET"));
        assert_eq!(include_dir(b"/srv/my app/tpl/x.php").as_deref(), Some("/srv/my app/tpl"));
    }

    #[test]
    fn include_dir_withholds_relative_wrapper_root_and_odd_bytes() {
        for t in [
            &b"tpl/x.php"[..],
            b"php://filter/resource=x",
            b"/x.php",              // a file under /: the entry would be the root
            b"/",
            b"/var/o'brien/x.php",  // would end a TOML literal string
            b"/var/a\"b/x.php",
            b"/var/a\\b/x.php",
            b"/var/a\x1bb/x.php",
            b"/var/caf\xc3\xa9/x.php",
        ] {
            assert_eq!(include_dir(t), None, "{:?}", String::from_utf8_lossy(t));
        }
        let deep = format!("/{}/x.php", "d".repeat(MAX_DIR));
        assert_eq!(include_dir(deep.as_bytes()), None);
    }

    #[test]
    fn phar_dir_is_the_archive_directory() {
        assert_eq!(phar_dir(b"phar:///var/www/vendor/tool.phar/src/Secret.php").as_deref(), Some("/var/www/vendor"));
        assert_eq!(phar_dir(b"PHAR:///opt/a.phar").as_deref(), Some("/opt"));
        assert_eq!(phar_dir(b"phar://relative/a.phar"), None);
        assert_eq!(phar_dir(b"phar:///a.phar/x"), None);
        let d = phar_dir(b"phar:///up/loads/img.jpg/x").unwrap();
        assert_eq!(d, "/up/loads/img.jpg"); // no .phar segment: the matcher sees the whole path
        assert!(phar_allowed(b"phar:///up/loads/img.jpg/x", &[d]));
    }

    #[test]
    fn class_list_names_only_unlisted_showable_classes() {
        let scan = unserialize_classes(b"a:3:{i:0;O:3:\"Foo\":0:{}i:1;O:7:\"App\\Bar\":0:{}i:2;O:3:\"Foo\":0:{}}");
        assert_eq!(class_list(&scan, &[]).as_deref(), Some("['Foo', 'App\\Bar']"));
        assert_eq!(class_list(&scan, &["Foo".to_string()]).as_deref(), Some("['App\\Bar']"));
        assert_eq!(class_list(&scan, &["Foo".to_string(), "App\\Bar".to_string()]), None);
        // The payload's values are not class names and never appear.
        let scan = unserialize_classes(b"O:1:\"A\":1:{s:1:\"p\";s:6:\"SECRET\";}");
        assert_eq!(class_list(&scan, &[]).as_deref(), Some("['A']"));
    }

    #[test]
    fn class_list_caps_and_hides() {
        let mut p = Vec::new();
        for i in 0..11 {
            p.extend_from_slice(format!("O:3:\"C{i:02}\":0:{{}}").as_bytes());
        }
        let l = class_list(&unserialize_classes(&p), &[]).unwrap();
        assert!(l.starts_with("['C00', ") && l.ends_with("'C07'] and 3 more"), "{l}");
        // A name with a byte outside [A-Za-z0-9_\] is counted, not shown.
        let scan = UnserializeScan { classes: vec!["Ok".into(), "caf\u{e9}".into(), "x".repeat(MAX_CLASS + 1)], capped: false };
        assert_eq!(class_list(&scan, &[]).as_deref(), Some("['Ok'] and 2 not shown"));
        let capped = UnserializeScan { classes: vec!["A".into()], capped: true };
        assert_eq!(class_list(&capped, &[]), None);
    }

    #[test]
    fn host_entry_is_a_valid_allow_entry() {
        assert_eq!(host_entry("internal.example").as_deref(), Some("internal.example"));
        assert_eq!(host_entry("10.0.0.5").as_deref(), Some("10.0.0.5"));
        assert_eq!(host_entry("::1").as_deref(), Some("::1"));
        for h in ["", "a b", "*.example", "a'b", "x/24", &"h".repeat(MAX_HOST + 1)] {
            assert_eq!(host_entry(h), None, "{h}");
        }
    }

    #[test]
    fn seen_table_is_fixed_size() {
        let mut t = SeenTable::new();
        assert_eq!(t.note(b"/a"), Seen::New);
        assert_eq!(t.note(b"/a"), Seen::Again);
        assert_eq!(t.note(b"/b"), Seen::New);
        for i in 0..SEEN_SLOTS * 4 {
            t.note(format!("/d{i}").as_bytes());
        }
        assert!(t.is_full());
        assert_eq!(t.note(b"/never-seen"), Seen::Full);
        assert_eq!(t.note(b"/a"), Seen::Again, "what was remembered stays remembered");
        assert_eq!(std::mem::size_of::<SeenTable>(), SEEN_SLOTS * 8 + 8 + 16);
    }
}
