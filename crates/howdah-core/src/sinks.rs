//! Layer-3 sink policy: pure, hand-written, strictly linear-time checks.
//!
//! No regex, no backtracking, no filesystem access (wasm-compatible like the
//! rest of the core). Each function answers only "is this sink use benign /
//! allowlisted?"; the caller resolves the outcome against the configured mode.

pub mod gb18030;
pub mod legacy;
pub mod phar_sig;
pub mod propose;
pub mod scheme;
pub mod soap;
pub mod ssrf;
pub mod wrapper;

/// Dangerous PHP sinks guarded by Layer 3. The variants after `Ssrf` are the
/// legacy-era sinks (see `legacy.rs`): cheap checks on functions or
/// behaviours PHP removed in 7.0/8.0 (`preg_eval`, `create_function`,
/// string `assert`) or kept (`mail`, string callbacks, XML external
/// entities, curl TLS verification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkId {
    CommandExec,
    Include,
    Eval,
    Unserialize,
    Phar,
    Ssrf,
    Mail,
    PregEval,
    CreateFunction,
    Assert,
    Callback,
    Xml,
    Tls,
    /// Mixed-case `HTTPS://`/`FTPS://` scheme normalization (CVE-2026-128064).
    SchemeCase,
    /// Phar signature downgrade with a pinned `.pubkey` (CVE-2026-128090).
    PharSig,
    /// gb18030 escaping corrected or reported (CVE-2026-151070).
    MysqlEscape,
}

/// Policy outcome before mode resolution. `Allow` = allowlisted / benign;
/// `Log`/`Block` = matched, caller resolves against mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkOutcome {
    Allow,
    Log,
    Block,
}

/// Maximum number of class names reported by `unserialize_classes`.
pub const MAX_CLASSES: usize = 64;
/// Maximum bytes of a single reported class name.
pub const MAX_CLASS_NAME: usize = 256;
/// Maximum digits accepted in a serialized length prefix.
const MAX_LEN_DIGITS: usize = 10;

/// True iff `cmd` matches one allowlist pattern.
///
/// A pattern is an anchored literal matched against the WHOLE command, unless
/// it ends in a single `*`, which matches any suffix. The trailing `*` is the
/// only metacharacter. Empty patterns never match.
///
/// A trailing `*` means ANY suffix: `"cmd *"` matches `cmd a; rm -rf /` by
/// design, and a bare `"*"` allows every command. This is intentional; the
/// operator chooses how loose a pattern is. A `*` elsewhere is literal.
pub fn command_allowed(cmd: &[u8], allow: &[String]) -> bool {
    allow.iter().any(|pat| {
        let p = pat.as_bytes();
        if p.is_empty() {
            return false;
        }
        match p.split_last() {
            Some((b'*', prefix)) => cmd.starts_with(prefix),
            _ => cmd == p,
        }
    })
}

/// Most elements of a `proc_open` array command that are looked at.
pub const ARGV_MAX_ELEMS: usize = 64;
/// Most bytes of a packed array command (flag byte, elements, separators).
pub const ARGV_MAX_BYTES: usize = 8192;
/// Flag bit in a packed array command: elements or bytes were left out.
pub const ARGV_FLAG_TRUNCATED: u8 = 1;

/// A `proc_open` array command (PHP 7.4+): PHP runs `elems[0]` directly with
/// the rest as its arguments, no shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Argv<'a> {
    /// At least one element, at most [`ARGV_MAX_ELEMS`]. Never logged.
    pub elems: Vec<&'a [u8]>,
    /// The command has more elements or bytes than were packed.
    pub truncated: bool,
}

/// Parse the form `sink_hook.c` packs an array command into: one flag byte
/// ([`ARGV_FLAG_TRUNCATED`]), then each element followed by a NUL. `None` when
/// there is no element. An unterminated tail is kept and marks the command
/// truncated; elements past [`ARGV_MAX_ELEMS`] are dropped the same way.
pub fn parse_argv(packed: &[u8]) -> Option<Argv<'_>> {
    let (&flags, body) = packed.split_first()?;
    let mut truncated = flags & ARGV_FLAG_TRUNCATED != 0;
    let body = match body.split_last() {
        None => return None,
        Some((0, rest)) => rest,
        Some(_) => {
            truncated = true;
            body
        }
    };
    let mut elems = Vec::new();
    for e in body.split(|&b| b == 0) {
        if elems.len() == ARGV_MAX_ELEMS {
            truncated = true;
            break;
        }
        elems.push(e);
    }
    Some(Argv { elems, truncated })
}

fn is_plain_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b)
}

/// The command line an operator would type for `argv`: elements joined by one
/// space, an element that is empty or holds a byte outside
/// `[A-Za-z0-9_@%+=:,./-]` wrapped in single quotes (`'` written `'\''`). The
/// quoting keeps the join unambiguous: a program called `git status` joins as
/// `'git status'` and cannot pass for `git` with an argument.
pub fn argv_command_line(argv: &Argv<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(argv.elems.iter().map(|e| e.len() + 3).sum());
    for (i, e) in argv.elems.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        if !e.is_empty() && e.iter().all(|&b| is_plain_word_byte(b)) {
            out.extend_from_slice(e);
            continue;
        }
        out.push(b'\'');
        for &b in e.iter() {
            if b == b'\'' {
                out.extend_from_slice(b"'\\''");
            } else {
                out.push(b);
            }
        }
        out.push(b'\'');
    }
    out
}

/// [`command_allowed`] for an array command, on its [`argv_command_line`].
/// Patterns are anchored at the start, so the program PHP will run (`argv[0]`)
/// is what every pattern is matched against first. A truncated command can
/// only be allowed by a `*` pattern whose prefix lies inside the part that was
/// seen: an exact pattern cannot be shown to match the whole command.
pub fn argv_allowed(argv: &Argv<'_>, allow: &[String]) -> bool {
    let line = argv_command_line(argv);
    allow.iter().any(|pat| {
        let p = pat.as_bytes();
        match p.split_last() {
            None => false,
            Some((b'*', prefix)) => line.starts_with(prefix),
            _ => !argv.truncated && line == p,
        }
    })
}

/// When an array command runs a shell with `-c` (`['sh', '-c', CMD]`), the
/// command line that shell will parse; else `None`. Only the plain form is
/// recognised: `argv[0]` named `sh`, `bash`, `dash`, `ash`, `ksh` or `zsh`
/// (any directory) and `argv[1]` exactly `-c`.
pub fn argv_shell_command<'a>(argv: &Argv<'a>) -> Option<&'a [u8]> {
    let prog = argv.elems.first()?;
    let base = prog.rsplit(|&b| b == b'/').next().unwrap_or(prog);
    let shell = [&b"sh"[..], b"bash", b"dash", b"ash", b"ksh", b"zsh"].contains(&base);
    if shell && argv.elems.get(1) == Some(&&b"-c"[..]) {
        argv.elems.get(2).copied()
    } else {
        None
    }
}

/// Lexically normalize an absolute path into components (`.` and empty
/// components dropped, `..` pops, clamped at root). Returns `None` for
/// relative paths.
fn normalize(path: &[u8]) -> Option<Vec<&[u8]>> {
    if path.first() != Some(&b'/') {
        return None;
    }
    let mut out: Vec<&[u8]> = Vec::new();
    for comp in path.split(|&b| b == b'/') {
        match comp {
            b"" | b"." => {}
            b".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    Some(out)
}

/// True iff the lexically normalized `path` lies under one of `allow_paths`
/// (component-wise prefix). Relative paths are never allowed. An empty
/// `allow_paths` returns false; the caller treats that as "sink inert".
pub fn include_allowed(path: &[u8], allow_paths: &[String]) -> bool {
    let Some(p) = normalize(path) else {
        return false;
    };
    allow_paths.iter().any(|a| match normalize(a.as_bytes()) {
        Some(base) => p.len() >= base.len() && p[..base.len()] == base[..],
        None => false,
    })
}

/// True iff a `phar://` URL names an archive under one of `allow_paths`.
/// The scheme is matched ASCII-case-insensitively; the remainder must be
/// absolute, is lexically normalized, and is truncated after the first
/// `.phar` segment (the in-archive path is irrelevant) before the
/// component-wise prefix compare. Empty `allow_paths` returns false.
pub fn phar_allowed(url: &[u8], allow_paths: &[String]) -> bool {
    const SCHEME: &[u8] = b"phar://";
    let rest = if url.len() >= SCHEME.len() && url[..SCHEME.len()].eq_ignore_ascii_case(SCHEME) {
        &url[SCHEME.len()..]
    } else {
        url
    };
    let Some(mut p) = normalize(rest) else {
        return false;
    };
    if let Some(i) = p
        .iter()
        .position(|c| c.len() >= 5 && c[c.len() - 5..].eq_ignore_ascii_case(b".phar"))
    {
        p.truncate(i + 1);
    }
    allow_paths.iter().any(|a| match normalize(a.as_bytes()) {
        Some(base) => p.len() >= base.len() && p[..base.len()] == base[..],
        None => false,
    })
}

/// Result of scanning a serialized payload for object/class tokens.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnserializeScan {
    /// Class names found (at most `MAX_CLASSES`, each at most `MAX_CLASS_NAME` bytes).
    pub classes: Vec<String>,
    /// True when more than `MAX_CLASSES` class tokens were present, so
    /// `classes` is incomplete. An allowlist check MUST FAIL CLOSED when this
    /// is set: a payload we could not fully enumerate is not "all allowed".
    pub capped: bool,
}

impl UnserializeScan {
    pub fn has_classes(&self) -> bool {
        !self.classes.is_empty()
    }
}

fn is_class_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'\\' || b >= 0x80
}

/// Bounded forward scan for `O:<len>:"Name"` / `C:<len>:"Name"` tokens.
/// Not a deserializer. A token must sit at the start or follow one of
/// `; { } :`. Reports at most `MAX_CLASSES` names and sets `capped` if more
/// exist; per-position work is bounded.
pub fn unserialize_classes(payload: &[u8]) -> UnserializeScan {
    let mut scan = UnserializeScan::default();
    let n = payload.len();
    let mut i = 0;
    while i + 1 < n {
        let at_boundary = i == 0 || matches!(payload[i - 1], b';' | b'{' | b'}' | b':');
        if at_boundary && matches!(payload[i], b'O' | b'C') && payload[i + 1] == b':' {
            if let Some((name, next)) = parse_class_token(payload, i + 2) {
                if scan.classes.len() >= MAX_CLASSES {
                    scan.capped = true;
                    break;
                }
                scan.classes.push(name);
                i = next;
                continue;
            }
        }
        i += 1;
    }
    scan
}

/// Parse `<digits>:"Name` starting at `pos`; returns the name and the index
/// just past it.
fn parse_class_token(p: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let start = pos;
    let mut len: usize = 0;
    while pos < p.len() && p[pos].is_ascii_digit() && pos - start < MAX_LEN_DIGITS {
        // Saturating: wasm32 has a 32-bit usize; 10 digits can overflow it.
        len = len.saturating_mul(10).saturating_add((p[pos] - b'0') as usize);
        pos += 1;
    }
    if pos == start || p.get(pos) != Some(&b':') || p.get(pos + 1) != Some(&b'"') {
        return None;
    }
    pos += 2;
    let take = len.min(MAX_CLASS_NAME);
    let mut end = pos;
    while end < p.len() && end - pos < take && is_class_byte(p[end]) {
        end += 1;
    }
    if end == pos {
        return None;
    }
    Some((String::from_utf8_lossy(&p[pos..end]).into_owned(), end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    fn argv(packed: &[u8]) -> Argv<'_> {
        parse_argv(packed).expect("argv")
    }

    #[test]
    fn parse_argv_splits_elements_and_keeps_empty_ones() {
        let a = argv(b"\0/bin/echo\0MARKER\0\0");
        assert_eq!(a.elems, vec![&b"/bin/echo"[..], b"MARKER", b""]);
        assert!(!a.truncated);
        assert!(parse_argv(b"").is_none());
        assert!(parse_argv(b"\0").is_none(), "no element");
        // One empty element is still an element (PHP would try to run "").
        assert_eq!(argv(b"\0\0").elems, vec![&b""[..]]);
    }

    #[test]
    fn parse_argv_marks_truncation() {
        assert!(argv(b"\x01true\0").truncated, "flag byte");
        let a = argv(b"\0true\0unterminated");
        assert!(a.truncated, "unterminated tail");
        assert_eq!(a.elems.len(), 2);
        let mut many = vec![0u8];
        for _ in 0..(ARGV_MAX_ELEMS + 5) {
            many.extend_from_slice(b"a\0");
        }
        let a = argv(&many);
        assert_eq!(a.elems.len(), ARGV_MAX_ELEMS);
        assert!(a.truncated);
    }

    #[test]
    fn argv_command_line_quotes_only_what_needs_it() {
        assert_eq!(argv_command_line(&argv(b"\0true\0")), b"true");
        assert_eq!(argv_command_line(&argv(b"\0/bin/echo\0MARKER\0")), b"/bin/echo MARKER");
        assert_eq!(
            argv_command_line(&argv(b"\0convert\0a b.png\0\0it's\0")),
            b"convert 'a b.png' '' 'it'\\''s'"
        );
    }

    #[test]
    fn argv_allowed_judges_the_program_first() {
        let allow = s(&["true", "/usr/bin/convert *"]);
        assert!(argv_allowed(&argv(b"\0true\0"), &allow));
        assert!(!argv_allowed(&argv(b"\0true\0--version\0"), &allow), "exact pattern, extra argument");
        assert!(argv_allowed(&argv(b"\0/usr/bin/convert\0a b.png\0out.png\0"), &allow));
        assert!(!argv_allowed(&argv(b"\0/bin/echo\0MARKER\0"), &allow));
        assert!(!argv_allowed(&argv(b"\0/bin/echo\0true\0"), &allow), "a later element is not the program");
        // A program whose NAME holds a space cannot pass for program + argument.
        assert!(!argv_allowed(&argv(b"\0/usr/bin/convert x\0"), &allow));
        assert!(!argv_allowed(&argv(b"\0true\0"), &[]));
        assert!(!argv_allowed(&argv(b"\0true\0"), &s(&[""])));
    }

    #[test]
    fn argv_allowed_truncated_needs_a_prefix_pattern() {
        assert!(!argv_allowed(&argv(b"\x01true\0"), &s(&["true"])));
        assert!(argv_allowed(&argv(b"\x01true\0"), &s(&["true*"])));
    }

    #[test]
    fn argv_shell_command_only_for_plain_dash_c() {
        assert_eq!(argv_shell_command(&argv(b"\0/bin/sh\0-c\0echo hi\0")), Some(&b"echo hi"[..]));
        assert_eq!(argv_shell_command(&argv(b"\0bash\0-c\0x\0")), Some(&b"x"[..]));
        assert_eq!(argv_shell_command(&argv(b"\0sh\0-c\0")), None);
        assert_eq!(argv_shell_command(&argv(b"\0/bin/echo\0-c\0x\0")), None);
        assert_eq!(argv_shell_command(&argv(b"\0bash\0-lc\0x\0")), None);
    }

    #[test]
    fn phar_allowed_strips_scheme() {
        assert!(phar_allowed(b"phar:///srv/app/a.phar/x.php", &s(&["/srv/app"])));
        assert!(!phar_allowed(b"phar:///tmp/a.phar/x.php", &s(&["/srv/app"])));
    }

    #[test]
    fn phar_allowed_uppercase_scheme() {
        assert!(phar_allowed(b"PHAR:///srv/app/a.phar", &s(&["/srv/app"])));
        assert!(phar_allowed(b"PhAr:///srv/app/a.phar", &s(&["/srv/app"])));
    }

    #[test]
    fn phar_allowed_prefix_under_allow() {
        assert!(phar_allowed(b"phar:///srv/app/sub/../lib/a.phar/in", &s(&["/srv/app/lib"])));
        assert!(!phar_allowed(b"phar:///srv/application/a.phar", &s(&["/srv/app"])));
    }

    #[test]
    fn phar_allowed_relative_false() {
        assert!(!phar_allowed(b"phar://a.phar", &s(&["/srv/app"])));
        assert!(!phar_allowed(b"phar://srv/app/a.phar", &s(&["/srv/app"])));
    }

    #[test]
    fn phar_allowed_in_archive_dotdot_false() {
        assert!(!phar_allowed(b"phar:///srv/app/a.phar/../../evil.phar", &s(&["/srv/app"])));
        assert!(!phar_allowed(b"phar:///srv/app/../../tmp/a.phar", &s(&["/srv/app"])));
    }

    #[test]
    fn phar_allowed_empty_allow_false() {
        assert!(!phar_allowed(b"phar:///srv/app/a.phar", &[]));
    }

    #[test]
    fn command_allow_is_anchored_whole_string() {
        let allow = s(&["id", "/usr/bin/convert *"]);
        assert!(command_allowed(b"id", &allow));
        assert!(!command_allowed(b"id; rm -rf /", &allow));
        assert!(command_allowed(b"/usr/bin/convert a b", &allow));
        assert!(!command_allowed(b"x/usr/bin/convert a", &allow));
        assert!(!command_allowed(b"/usr/bin/convert", &allow));
    }

    #[test]
    fn include_under_allow_paths() {
        let allow = s(&["/var/www/app"]);
        assert!(include_allowed(b"/var/www/app/tpl/x.php", &allow));
        assert!(!include_allowed(b"/var/www/app/../../etc/passwd", &allow));
        assert!(!include_allowed(b"/tmp/x.php", &allow));
        assert!(!include_allowed(b"/var/www/application/x.php", &allow));
    }

    #[test]
    fn unserialize_plain_data_is_allow() {
        assert!(unserialize_classes(b"a:1:{i:0;s:3:\"abc\";}").classes.is_empty());
        let o = unserialize_classes(b"O:8:\"stdClass\":0:{}");
        assert_eq!(o.classes, vec!["stdClass".to_string()]);
        assert!(o.has_classes());
        let c = unserialize_classes(b"C:3:\"Foo\":0:{}");
        assert_eq!(c.classes, vec!["Foo".to_string()]);
    }

    #[test]
    fn command_adversarial() {
        let id = s(&["id"]);
        assert!(!command_allowed(b"id ", &id));
        assert!(!command_allowed(b"", &id));
        let mid = s(&["a*b"]);
        assert!(command_allowed(b"a*b", &mid));
        assert!(!command_allowed(b"axb", &mid));
        assert!(!command_allowed(b"ab", &mid));
        let any = s(&["*"]);
        assert!(command_allowed(b"rm -rf /", &any));
        assert!(command_allowed(b"", &any));
        let sfx = s(&["cmd *"]);
        assert!(command_allowed(b"cmd a; rm -rf /", &sfx));
    }

    #[test]
    fn include_adversarial() {
        let allow = s(&["/var/www/app"]);
        assert!(include_allowed(b"/var/www/app", &allow));
        assert!(include_allowed(b"/var/www/app/", &allow));
        assert!(include_allowed(b"/var/www/./app//x.php", &allow));
        assert!(!include_allowed(b"var/www/app/x.php", &allow));
        assert!(!include_allowed(b"", &allow));
        assert!(!include_allowed(b"/var/www/app/x.php", &[]));
    }

    #[test]
    fn unserialize_adversarial() {
        let r = unserialize_classes(b"O:9999999999:\"A\":0:{}");
        assert_eq!(r.classes, vec!["A".to_string()]);
        assert!(!r.capped);
        assert!(unserialize_classes(b"O:5:\"").classes.is_empty());
        assert!(unserialize_classes(b"O:").classes.is_empty());
        assert!(unserialize_classes(b"O:99999999999999999999:\"A\"").classes.is_empty());
        let mut long = b"O:400:\"".to_vec();
        long.resize(long.len() + 400, b'a'); // 400 'a' bytes (clippy: not repeat().take())
        long.extend_from_slice(b"\":0:{}");
        let r = unserialize_classes(&long);
        assert_eq!(r.classes.len(), 1);
        assert_eq!(r.classes[0].len(), MAX_CLASS_NAME);
    }

    #[test]
    fn unserialize_cap_sets_capped() {
        let mut p = Vec::new();
        for _ in 0..MAX_CLASSES {
            p.extend_from_slice(b"O:1:\"A\":0:{}");
        }
        let r = unserialize_classes(&p);
        assert_eq!(r.classes.len(), MAX_CLASSES);
        assert!(!r.capped);
        p.extend_from_slice(b"O:1:\"B\":0:{}");
        let r = unserialize_classes(&p);
        assert_eq!(r.classes.len(), MAX_CLASSES);
        assert!(r.capped);
    }

    #[test]
    fn unserialize_scan_is_bounded() {
        let mut big = Vec::new();
        while big.len() < 4 * 1024 * 1024 {
            big.extend_from_slice(b"O:1:\"A\":0:{}");
        }
        let t = std::time::Instant::now();
        let r = unserialize_classes(&big);
        assert!(t.elapsed().as_secs() < 5);
        assert!(r.classes.len() <= MAX_CLASSES);
        assert!(r.has_classes());
        assert!(r.capped);
    }
}
