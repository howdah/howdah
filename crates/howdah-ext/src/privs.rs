//! `no_new_privs`: set the kernel flag that stops programs started by PHP from
//! gaining rights, and say in phpinfo() what is really in force.
//!
//! When it is set depends on the SAPI. `apache2handler`: at MINIT, in the Apache
//! parent, because an Apache worker also starts CGI programs, and those would
//! change behaviour after the worker's first PHP page. The other web SAPIs: when
//! each worker's first real request starts, so the FPM master stays clean and a
//! reload can turn it off again. `opcache.preload` runs a request in the master
//! before any worker exists; that one does not count.
//!
//! Mail programs often need such rights, and Postfix's then retries forever. So
//! `mail()`, `mb_send_mail()` and `error_log()` of type 1 are refused with a PHP
//! warning when the program in `sendmail_path` would lack them.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[cfg(any(feature = "php5", feature = "php7", feature = "php8"))]
pub(crate) use glue::{at_minit, at_rinit, describe, install_mail_guard};

#[cfg(any(feature = "php5", feature = "php7", feature = "php8"))]
mod glue {
    use std::ffi::{c_int, CStr, CString};
    use std::os::unix::ffi::OsStringExt;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};

    use howdah_core::ffi as core;
    use howdah_sys as sys;

    use super::{lacks_rights, mail_program, needs_rights, Worker, MAIL_HELPERS};
    use crate::module::{ini_string, is_backstop_sapi, sapi_name, CTX};

    const MOD_PHP: &str = "apache2handler";

    /// Something other than Howdah had set the flag before Howdah would.
    static mut BEFORE: bool = false;

    /// # Safety
    /// Called from `minit`, after `CTX` is set. Apache calls it again in the same
    /// process after a graceful restart.
    pub(crate) unsafe fn at_minit(sapi: &str) {
        let set = sys::howdah_nnp_get() == 1;
        // After a graceful restart the flag can be the one Howdah set earlier.
        BEFORE = set && !(sapi == MOD_PHP && sys::howdah_nnp_apache_noted() != 0);
        if sapi == MOD_PHP && !set && core::howdah_no_new_privs_armed(CTX) != 0 && turn_on() {
            sys::howdah_nnp_apache_note();
        }
        warn_at_startup(sapi);
    }

    /// One line in PHP's error log when the mail program known at startup needs
    /// rights. Judged by the files alone: this process is not the worker.
    unsafe fn warn_at_startup(sapi: &str) {
        // Plain CGI starts a process for each request, so this would come with every
        // one. The web server then puts the request in the environment; a FastCGI
        // server does not have it there.
        let plain_cgi = sapi == "cgi-fcgi" && std::env::var_os("GATEWAY_INTERFACE").is_some();
        // -1: the kernel does not have the flag, so it will not be on.
        if plain_cgi || !guard_wanted(sapi) || sys::howdah_nnp_get() < 0 {
            return;
        }
        let Some(program) = configured_program() else {
            return;
        };
        if needs_rights(&program, &MAIL_HELPERS.map(Path::new)) {
            let line = CString::new(format!(
                "howdah: no_new_privs is on and {} needs extra rights: mail() fails in every worker that does not \
                 have them already. Use SMTP or another mail program",
                program.display()
            ));
            sys::howdah_sys_log_err(line.unwrap_or_default().as_ptr());
        }
    }

    unsafe fn guard_wanted(sapi: &str) -> bool {
        is_backstop_sapi(sapi) && core::howdah_no_new_privs_armed(CTX) != 0
    }

    /// Swap the functions that send mail. This also happens in the request that
    /// `opcache.preload` runs in the master, before the flag is on: the JIT keeps
    /// the address of the function it compiled into a preloaded script. Whether to
    /// refuse is decided at each call.
    ///
    /// # Safety
    /// Called from the first `rinit`; `CTX` is set.
    pub(crate) unsafe fn install_mail_guard() {
        if guard_wanted(&sapi_name()) {
            sys::howdah_install_mail_guard(refuse_mail);
        }
    }

    /// The program last refused: the warning reads its name after `refuse_mail` returned.
    static mut REFUSED: Option<CString> = None;

    /// The C guard's question: 1 to refuse this mail, with the program's name in
    /// `howdah_g_mail_program`. Judged anew for every mail: `sendmail_path` can
    /// differ per pool and virtual host, and the files can change under a worker.
    ///
    /// # Safety
    /// Called during a call that sends mail.
    unsafe extern "C" fn refuse_mail() -> c_int {
        catch_unwind(AssertUnwindSafe(|| {
            if sys::howdah_nnp_get() != 1 {
                return 0;
            }
            let program = configured_program()
                .filter(|p| lacks_rights(p, &MAIL_HELPERS.map(Path::new), &worker()))
                .and_then(|p| CString::new(p.into_os_string().into_vec()).ok());
            let Some(program) = program else {
                return 0;
            };
            let refused = &mut *ptr::addr_of_mut!(REFUSED);
            sys::howdah_g_mail_program = refused.insert(program).as_ptr();
            1
        }))
        .unwrap_or(0) // fail open
    }

    /// The program in `sendmail_path` as it is set now.
    unsafe fn configured_program() -> Option<PathBuf> {
        mail_program(ini_string(b"sendmail_path\0")?.as_bytes(), &path_env())
    }

    /// `PATH`, or what the shell uses without one (php-fpm clears the environment).
    fn path_env() -> Vec<u8> {
        std::env::var_os("PATH").map_or_else(
            || b"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_vec(),
            |p| p.into_vec(),
        )
    }

    unsafe fn worker() -> Worker {
        let mut groups = vec![libc::getegid()];
        let n = libc::getgroups(0, ptr::null_mut());
        if n > 0 {
            let mut more = vec![0; n as usize];
            let n = libc::getgroups(n, more.as_mut_ptr());
            more.truncate(n.max(0) as usize);
            groups.append(&mut more);
        }
        Worker { uid: libc::geteuid(), groups }
    }

    /// # Safety
    /// Called from every `rinit`; acts once per process.
    pub(crate) unsafe fn at_rinit() {
        static DONE: AtomicBool = AtomicBool::new(false);
        if DONE.load(Ordering::Relaxed) || is_preload() {
            return;
        }
        DONE.store(true, Ordering::Relaxed);
        let sapi = sapi_name();
        if sapi == MOD_PHP || !is_backstop_sapi(&sapi) {
            return;
        }
        BEFORE = sys::howdah_nnp_get() == 1;
        if !BEFORE && core::howdah_no_new_privs_armed(CTX) != 0 {
            turn_on();
        }
    }

    /// Whether this is the request that `opcache.preload` runs at startup (PHP 7.4+).
    /// For it, opcache takes the SAPI's `activate` hook away, and there is no
    /// server context. php-fpm, php-cgi and LiteSpeed set both for every real
    /// request. Both must be missing: a real request taken for this one would leave the
    /// flag off without a word (and `php-fpm -i` has no context either).
    unsafe fn is_preload() -> bool {
        sys::PHP_VERSION_ID >= 70400
            && (*ptr::addr_of!(sys::sapi_module)).activate.is_none()
            && (*ptr::addr_of!(sys::sapi_globals)).server_context.is_null()
    }

    /// Set the flag, or say in PHP's error log why not. Serving goes on either way.
    unsafe fn turn_on() -> bool {
        let errno = sys::howdah_nnp_set();
        if errno != 0 {
            let why = CStr::from_ptr(libc::strerror(errno)).to_string_lossy();
            let line = CString::new(format!("howdah: no_new_privs could not be set: {why}")).unwrap_or_default();
            sys::howdah_sys_log_err(line.as_ptr());
        }
        errno == 0
    }

    /// The phpinfo row, from what the kernel says now.
    ///
    /// # Safety
    /// Called during a request or `php --ri`.
    pub(crate) unsafe fn describe() -> &'static str {
        super::label(
            core::howdah_no_new_privs(CTX) != 0,
            core::howdah_mode_off(CTX) != 0,
            is_backstop_sapi(&sapi_name()),
            BEFORE,
            sys::howdah_nnp_get() == 1,
        )
    }
}

/// The `No new privileges` phpinfo row. `key` is the config key alone, `before`
/// whether something other than Howdah had set the flag, `now` what the kernel says.
pub fn label(key: bool, mode_off: bool, web: bool, before: bool, now: bool) -> &'static str {
    match (now, key) {
        (true, _) if before => "on (set outside Howdah)",
        (true, _) => "on",
        (false, false) => "off",
        (false, true) if mode_off => "off (mode = off)",
        (false, true) if !web => "off (not a web SAPI)",
        (false, true) => "FAILED",
    }
}

/// Programs that a `sendmail` without rights of its own starts to reach the queue.
pub const MAIL_HELPERS: [&str; 3] = ["/usr/sbin/postdrop", "/usr/sbin/nullmailer-queue", "/var/qmail/bin/qmail-queue"];

/// The effective user of a worker process, and its effective and other groups.
pub struct Worker {
    pub uid: u32,
    pub groups: Vec<u32>,
}

/// The program a `sendmail_path` starts, with links resolved: its first word,
/// looked up in `path_env` when it has no slash. `None` when that is not clear:
/// a quoted word, no such file, or a place relative to the current directory.
pub fn mail_program(sendmail_path: &[u8], path_env: &[u8]) -> Option<PathBuf> {
    let word = sendmail_path.split(u8::is_ascii_whitespace).find(|w| !w.is_empty())?;
    let name = Path::new(OsStr::from_bytes(word));
    let file = if word.contains(&b'/') {
        name.is_absolute().then(|| name.to_path_buf())?
    } else {
        path_env
            .split(|&b| b == b':')
            .map(|dir| Path::new(OsStr::from_bytes(dir)))
            .find(|dir| !dir.is_absolute() || is_executable(&dir.join(name)))
            .filter(|dir| dir.is_absolute())?
            .join(name)
    };
    file.canonicalize().ok().filter(|p| p.is_file())
}

fn is_executable(p: &Path) -> bool {
    fs::metadata(p).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
}

/// The owner and the group a file's setuid and setgid bits give; `None` without
/// such a bit, or when the file cannot be read.
struct Given {
    uid: Option<u32>,
    gid: Option<u32>,
}

fn given(file: &Path, count_setgid: bool) -> Option<Given> {
    let m = fs::metadata(file).ok().filter(|m| m.is_file())?;
    let uid = (m.mode() & 0o4000 != 0).then(|| m.uid());
    let gid = (count_setgid && m.mode() & 0o2000 != 0).then(|| m.gid());
    (uid.is_some() || gid.is_some()).then_some(Given { uid, gid })
}

/// What the program itself gives, else what each of its helpers gives. Setgid only
/// counts for `sendmail`, `sendmail.*` and `dma`: others, such as Debian's msmtp,
/// have it to read a private config file and can work without.
fn rights(program: &Path, helpers: &[&Path]) -> Vec<Given> {
    let name = program.file_name().unwrap_or_default().as_bytes();
    let sendmail = name == b"sendmail" || name.starts_with(b"sendmail.");
    match given(program, sendmail || name == b"dma") {
        Some(own) => vec![own],
        None if sendmail => helpers.iter().filter_map(|h| given(h, true)).collect(),
        None => Vec::new(),
    }
}

/// Whether a mail program depends on a setuid or setgid bit, by the files alone.
pub fn needs_rights(program: &Path, helpers: &[&Path]) -> bool {
    !rights(program, helpers).is_empty()
}

/// Whether it depends on rights that `worker` does not have already. With several
/// helpers it is not known which one is used, so one that works is enough.
pub fn lacks_rights(program: &Path, helpers: &[&Path], worker: &Worker) -> bool {
    let has = |g: &Given| {
        g.uid.is_none_or(|u| u == worker.uid) && g.gid.is_none_or(|g| worker.groups.contains(&g))
    };
    let rights = rights(program, helpers);
    worker.uid != 0 && !rights.is_empty() && !rights.iter().any(has)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use super::{label, lacks_rights, mail_program, needs_rights, Worker};

    // label(key, mode_off, web, before, now)
    #[test]
    fn label_says_what_the_kernel_says_and_who_set_it() {
        assert_eq!(label(true, false, true, false, true), "on");
        assert_eq!(label(true, false, true, true, true), "on (set outside Howdah)");
        assert_eq!(label(false, false, true, true, true), "on (set outside Howdah)");
        assert_eq!(label(true, true, true, true, true), "on (set outside Howdah)");
        assert_eq!(label(true, false, false, true, true), "on (set outside Howdah)");
        assert_eq!(label(false, false, true, false, false), "off");
        // With the key off, the mode is not the reason.
        assert_eq!(label(false, true, true, false, false), "off");
        assert_eq!(label(true, false, false, false, false), "off (not a web SAPI)");
        assert_eq!(label(true, true, true, false, false), "off (mode = off)");
        assert_eq!(label(true, false, true, false, false), "FAILED");
        // The key was removed, and Apache reloaded gracefully: Howdah's flag stays.
        assert_eq!(label(false, false, true, false, true), "on");
    }

    /// A fresh directory with files of the given names and modes.
    fn files(test: &str, list: &[(&str, u32)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("howdah-privs-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for (name, mode) in list {
            let p = dir.join(name);
            fs::write(&p, "").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(*mode)).unwrap();
        }
        dir.canonicalize().unwrap()
    }

    #[test]
    fn needs_rights_by_bit_name_and_helper() {
        let d = files(
            "needs",
            &[
                ("plain", 0o755),
                ("suid", 0o4755),
                ("foo", 0o2755),
                ("msmtp", 0o2755),
                ("dma", 0o2755),
                ("dma-x", 0o2755),
                ("sendmail", 0o755),
                ("sendmail.postfix", 0o755),
                ("sendmail.sgid", 0o2755),
                ("sendmail-smtp.php", 0o755),
                ("sendmail-sgid", 0o2755),
                ("sendmailer", 0o755),
                ("postdrop", 0o2755),
                ("queue", 0o4755),
            ],
        );
        let (gone, postdrop, queue) = (d.join("gone"), d.join("postdrop"), d.join("queue"));
        let (off, sgid, suid): ([&Path; 1], [&Path; 2], [&Path; 2]) = ([&gone], [&gone, &postdrop], [&gone, &queue]);
        for (name, alone, with_helper) in [
            ("plain", false, false),
            ("suid", true, true),
            ("foo", false, false),
            ("msmtp", false, false),
            ("dma", true, true),
            ("dma-x", false, false),
            ("sendmail", false, true),
            ("sendmail.postfix", false, true),
            ("sendmail.sgid", true, true),
            ("sendmail-smtp.php", false, false),
            ("sendmail-sgid", false, false),
            ("sendmailer", false, false),
            ("gone", false, false),
        ] {
            let p = d.join(name);
            assert_eq!(needs_rights(&p, &off), alone, "{name}, no helper");
            assert_eq!(needs_rights(&p, &sgid), with_helper, "{name}, setgid helper");
            assert_eq!(needs_rights(&p, &suid), with_helper, "{name}, setuid helper");
        }
        // Directories often have the setgid bit.
        fs::create_dir(d.join("sendmail.d")).unwrap();
        fs::set_permissions(d.join("sendmail.d"), fs::Permissions::from_mode(0o2755)).unwrap();
        assert!(!needs_rights(&d.join("sendmail.d"), &off));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_worker_that_has_the_rights_is_not_refused() {
        let d = files(
            "worker",
            &[("suid", 0o4755), ("sendmail.both", 0o6755), ("dma", 0o2755), ("sendmail", 0o755), ("postdrop", 0o2755), ("queue", 0o4755)],
        );
        let m = fs::metadata(d.join("suid")).unwrap();
        let (uid, gid) = (m.uid(), m.gid());
        let worker = |uid, groups: &[u32]| Worker { uid, groups: groups.to_vec() };
        let stranger = worker(uid + 1, &[gid + 1]);
        let (postdrop, queue) = (d.join("postdrop"), d.join("queue"));
        let sgid: [&Path; 1] = [&postdrop];
        let suid: [&Path; 1] = [&queue];
        let lacks = |name: &str, helpers: &[&Path], w: &Worker| lacks_rights(&d.join(name), helpers, w);

        assert!(lacks("suid", &[], &stranger));
        assert!(lacks("suid", &[], &worker(uid + 1, &[gid])), "a group does not replace the owner");
        assert!(!lacks("suid", &[], &worker(uid, &[])));
        assert!(lacks("dma", &[], &stranger));
        assert!(lacks("dma", &[], &worker(uid, &[gid + 1])), "owning a setgid file does not give its group");
        assert!(!lacks("dma", &[], &worker(uid + 1, &[gid + 1, gid])));
        assert!(lacks("sendmail.both", &[], &worker(uid, &[])));
        assert!(!lacks("sendmail.both", &[], &worker(uid, &[gid])));
        // The need comes from the helper: its owner and group count.
        assert!(lacks("sendmail", &sgid, &stranger));
        assert!(!lacks("sendmail", &sgid, &worker(uid + 1, &[gid])));
        assert!(lacks("sendmail", &suid, &worker(uid + 1, &[gid])));
        assert!(!lacks("sendmail", &suid, &worker(uid, &[])));
        // Two helpers: nobody knows which one is used, so one that works is enough.
        assert!(!lacks("sendmail", &[&postdrop, &queue], &worker(uid, &[])));
        for name in ["suid", "dma", "sendmail.both", "sendmail"] {
            assert!(!lacks(name, &sgid, &worker(0, &[])), "root, {name}");
        }
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn mail_program_finds_what_the_shell_would_start() {
        let d = files("find", &[("sendmail", 0o755), ("real", 0o4755), ("noexec", 0o644)]);
        symlink("real", d.join("link")).unwrap();
        fs::create_dir(d.join("sub")).unwrap();
        let empty = d.join("sub");
        let (dir, sub) = (d.to_str().unwrap(), empty.to_str().unwrap());
        let find = |cmd: &str, path: &str| mail_program(cmd.as_bytes(), path.as_bytes());

        assert_eq!(find(&format!("{dir}/sendmail -t -i"), ""), Some(d.join("sendmail")));
        assert_eq!(find(&format!("  {dir}/sendmail\t-t"), ""), Some(d.join("sendmail")));
        assert_eq!(find("sendmail", &format!("/nonexistent:{sub}:{dir}")), Some(d.join("sendmail")));
        let link = find(&format!("{dir}/link -t"), "").unwrap();
        assert_eq!(link, d.join("real"));
        assert!(needs_rights(&link, &[]));

        for cmd in ["", "   ", "sendmail", &format!("{dir}/gone -t"), &format!("\"{dir}/sendmail\" -t"), sub] {
            assert_eq!(find(cmd, sub), None, "{cmd:?}");
        }
        assert_eq!(find("noexec", dir), None);
        // Relative to the script's current directory: not judged.
        assert_eq!(find("./sendmail", dir), None);
        assert_eq!(find("bin/sendmail", dir), None);
        assert_eq!(find("sendmail", &format!(":{dir}")), None);
        assert_eq!(find("sendmail", &format!("bin:{dir}")), None);
        fs::remove_dir_all(d).unwrap();
    }
}
