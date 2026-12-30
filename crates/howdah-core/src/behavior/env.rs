//! `risky_env`: environment variables that change what a child process (or
//! glibc inside it) loads or runs. Pure matching on bytes; only the variable
//! name is ever returned, never its value.

use super::{BehaviorHit, Origin};
use crate::config::BehaviorConfig;
use crate::limits::RuleId;

/// The reported variables. `LANG`, `LC_*`, `PATH` and `LD_LIBRARY_PATH` are
/// left out on purpose: ordinary sites set them.
pub const RISKY_ENV: [&str; 7] = [
    "LD_PRELOAD",
    "LD_AUDIT",
    "GCONV_PATH",
    "OUTPUT_CHARSET",
    "GLIBC_TUNABLES",
    "LOCPATH",
    "BASH_ENV",
];

/// How much of a command text is scanned.
const COMMAND_SCAN_BYTES: usize = 8192;

/// The listed variable called exactly `name`.
pub fn risky_name(name: &[u8]) -> Option<&'static str> {
    RISKY_ENV.iter().copied().find(|v| v.as_bytes() == name)
}

/// The listed variable that `NAME=value` sets.
pub fn risky_assignment(arg: &[u8]) -> Option<&'static str> {
    RISKY_ENV
        .iter()
        .copied()
        .find(|v| arg.strip_prefix(v.as_bytes()).is_some_and(|rest| rest.first() == Some(&b'=')))
}

/// Bytes after which a new word of a command starts.
pub(super) fn is_word_break(b: u8) -> bool {
    b.is_ascii_whitespace() || b"\0;&|(){}\"'`".contains(&b)
}

/// The first listed `NAME=` that starts a word of the command text.
pub fn risky_in_command(cmd: &[u8]) -> Option<&'static str> {
    let cmd = &cmd[..cmd.len().min(COMMAND_SCAN_BYTES)];
    (0..cmd.len())
        .filter(|&i| i == 0 || is_word_break(cmd[i - 1]))
        .find_map(|i| risky_assignment(&cmd[i..]))
}

/// The finding for `func` setting `var` (a name from [`RISKY_ENV`]), under
/// `[behavior] risky_env`.
pub fn env_hit(origin: Origin<'_>, func: &str, var: &'static str, cfg: &BehaviorConfig) -> BehaviorHit {
    let detail = format!("{func} sets {var}{}", origin.suffix());
    BehaviorHit { rule: RuleId::RiskyEnv, detail, mode: Some(cfg.risky_env) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignment_needs_the_exact_name_and_an_equals_sign() {
        assert_eq!(risky_assignment(b"OUTPUT_CHARSET=UTF-7"), Some("OUTPUT_CHARSET"));
        assert_eq!(risky_assignment(b"LD_PRELOAD="), Some("LD_PRELOAD"));
        for ok in [&b"LD_PRELOAD"[..], b"ld_preload=x", b"XLD_PRELOAD=x", b"LANGUAGE=de",
                   b"LD_LIBRARY_PATH=/opt", b"PATH=/bin", b"", b"=x"] {
            assert_eq!(risky_assignment(ok), None, "{ok:?}");
        }
    }

    #[test]
    fn command_match_is_at_the_start_of_a_word() {
        for hit in [&b"LD_PRELOAD=/x.so id"[..], b"env LD_PRELOAD=/x.so id", b"cd /;LD_PRELOAD=x id",
                    b"sh -c \"LD_PRELOAD=x id\"", b"\0/bin/sh\0-c\0LD_PRELOAD=x id\0"] {
            assert_eq!(risky_in_command(hit), Some("LD_PRELOAD"), "{hit:?}");
        }
        for ok in [&b"echo MY_LD_PRELOAD=1"[..], b"grep OUTPUT_CHARSET file", b"id --LD_PRELOAD=x", b""] {
            assert_eq!(risky_in_command(ok), None, "{ok:?}");
        }
        let mut far = vec![b' '; 8192];
        far.extend_from_slice(b"LD_PRELOAD=x");
        assert_eq!(risky_in_command(&far), None);
    }

    #[test]
    fn every_listed_name_matches_and_the_first_in_the_command_wins() {
        for n in RISKY_ENV {
            assert_eq!(risky_name(n.as_bytes()), Some(n));
            assert_eq!(risky_in_command(format!("{n}=x id").as_bytes()), Some(n));
        }
        assert_eq!(risky_name(b"LD_PRELOAD=x"), None);
        for sep in "\t\n;&|(){}\"'`".chars() {
            let cmd = format!("x{sep}BASH_ENV=y");
            assert_eq!(risky_in_command(cmd.as_bytes()), Some("BASH_ENV"), "{sep:?}");
        }
        assert_eq!(risky_in_command(b"LOCPATH=a LD_AUDIT=b id"), Some("LOCPATH"));
    }
}
