# `no_new_privs` under SELinux and AppArmor

`no_new_privs = true` sets a kernel flag in each PHP worker. From then on, setuid and
setgid bits have no effect on programs that PHP starts. SELinux and AppArmor look at the
same flag: normally they can give a program its own, separate permissions when it
starts, and under the flag they may refuse to.

Containers share the host's kernel and its security module, so this was tested in
virtual machines, on 2026-12-30, with Howdah built from commit `b515db2`. Everything here
is for PHP 8.3 with php-fpm. mod_php was not tested on either system.

## Result

- Pages, MariaDB, uploads, sessions and ordinary programs work the same with the key off
  and on, with SELinux enforcing and with an AppArmor profile enforced on php-fpm.
- **SELinux:** a program that normally moves to its own domain still starts, but stays in
  PHP's domain, `httpd_t`.
- **AppArmor:** if php-fpm itself has a profile, a program that this profile sends to
  another profile **does not start** ("Operation not permitted"). If php-fpm has no
  profile, which is how Ubuntu ships it, AppArmor adds no further change: programs still
  get their own profiles.
- `mail()` through Postfix fails at once with Howdah's warning. `mail()` through msmtp
  works on both.

## AlmaLinux 9, SELinux enforcing

AlmaLinux 9.9, kernel 5.14.0-741.27.1.el9_9, selinux-policy-targeted 38.1.86-1.el9,
PHP 8.3.38 (module stream `php:8.3`), nginx 1.20.1, Postfix 3.5.25, MariaDB 10.5.29,
msmtp 1.8.25 (EPEL).

Booleans, the same for both runs: `httpd_can_sendmail` and
`httpd_can_network_connect_db` on. The upload folder has the label
`httpd_sys_rw_content_t`, and Howdah's log folder `httpd_log_t`.

| Check | Key off | Key on |
|---|---|---|
| `NoNewPrivs`, FPM master | 0 | 0 |
| `NoNewPrivs`, worker | 0 | 1 |
| `phpinfo()` row | `off` | `on` |
| Static page, PHP page | served | served |
| `exec('id -Z')` | `httpd_t` | `httpd_t` |
| `exec` of a pipe of three programs | works | works |
| MariaDB by socket, and by TCP | works | works |
| File upload, session | work | work |
| Setuid copy of `id` | `euid=0` | no extra rights |
| Program labelled `httpd_sys_script_exec_t` | runs in `httpd_sys_script_t` | runs in `httpd_t` |
| `mail()`, Postfix | delivered | `false` in under 3 s, with Howdah's warning |
| Postfix's `sendmail` started with `popen()` | runs in `system_mail_t`, delivered | runs in `httpd_t`, exit code 75 in under 3 s, not delivered |
| `mail()`, msmtp | runs in `system_mail_t`, delivered | runs in `httpd_t`, delivered |
| Denials: change of domain | none | 3, one per start of a program that has its own domain |
| Denials: mail programs | 3, for reading the PHP file they inherited; harmless | 1, `sendmail` reading `/etc/postfix/main.cf` |
| Denials: anything else | none | none |

- The policy has no rule that lets `httpd_t` change domain under the flag. The kernel then
  keeps the old domain and logs the refusal as `denied { nnp_transition }`, with a second
  record, `security_bounded_transition`. These lines do not mean that the program was
  stopped.
- Staying in `httpd_t` can matter both ways. The program loses access that only its own
  domain had: Postfix's `sendmail` may not read `/etc/postfix/main.cf` from `httpd_t`,
  which is why it fails quickly here and hangs on Ubuntu. It also keeps whatever PHP may
  do and its own domain may not.
- The policy's silent (`dontaudit`) denials were not logged, so they are not counted.
- AlmaLinux's repositories have no mod_php package with `php:8.3` enabled.

### Giving programs their domains back

An administrator can allow the change of domain with a small policy module. Save this as
`local_nnp.te`:

```
module local_nnp 1.0;
require {
  type httpd_t; type httpd_sys_script_t; type system_mail_t;
  class process2 nnp_transition;
}
allow httpd_t httpd_sys_script_t:process2 nnp_transition;
allow httpd_t system_mail_t:process2 nnp_transition;
```

Build and load it as root (`checkmodule` is in the package `checkpolicy`). The last line
removes it again.

```
checkmodule -M -m -o local_nnp.mod local_nnp.te
semodule_package -o local_nnp.pp -m local_nnp.mod
semodule -i local_nnp.pp
semodule -r local_nnp
```

With the module loaded and the key on, the labelled program ran in `httpd_sys_script_t`
again, and msmtp ran in `system_mail_t` and delivered. It does not help Postfix: `mail()`
still fails with Howdah's warning, and a `sendmail` started with `popen()` now hangs
(stopped after 25 seconds), because `postdrop` still lacks its setgid right.

## Ubuntu 24.04, AppArmor

Ubuntu 24.04.5, kernel 6.8.0-155, AppArmor 4.0.1, PHP 8.3.6, nginx 1.24.0, Postfix 3.8.6,
MariaDB 10.11.14, msmtp 1.8.24.

Ubuntu has no profile for php-fpm. For the first part of the test, php-fpm ran under this
one, in enforce mode. It is wide open on purpose: only the change of profile is being
tested. Do not use it to protect a server.

```
abi <abi/4.0>,
include <tunables/global>
profile php-fpm-lab /usr/sbin/php-fpm8.3 flags=(attach_disconnected) {
  include <abstractions/base>
  capability, network, unix, signal, ptrace,
  / rwm,
  /** rwkl,
  /**.so* mr,
  /usr/sbin/php-fpm8.3 mr,
  /{,usr/}{,s}bin/* mrix,
  /usr/lib/postfix/** mrix,
  /usr/local/bin/{plain-cat,suid-id} mrix,
  /usr/local/bin/child-cat Cx -> child,
  /usr/local/bin/own-cat Px -> own-lab,
  /usr/local/bin/stack-cat Pix -> &own-lab,
  /usr/local/bin/cstack-cat Cx -> &child,
  profile child {
    include <abstractions/base>
    signal, unix,
    /usr/local/bin/*-cat mr,
    /proc/** r,
  }
}
```

The `*-cat` programs are copies of `cat` that print the profile they run under. This is
the separate profile, `own-lab`:

```
abi <abi/4.0>,
include <tunables/global>
profile own-lab /usr/local/bin/own-cat {
  include <abstractions/base>
  signal, unix,
  /usr/local/bin/*-cat mr,
  /proc/** r,
}
```

| php-fpm confined | Key off | Key on |
|---|---|---|
| `NoNewPrivs`, FPM master | 0 | 0 |
| `NoNewPrivs`, worker | 0 | 1 |
| Static page, PHP page | served | served |
| `exec` of a pipe of three programs | works | works |
| MariaDB by socket, and by TCP | works | works |
| File upload, session | work | work |
| Setuid copy of `id` | `euid=0` | no extra rights |
| `ix` (stay in php-fpm's profile) | runs | runs |
| `Cx` (child profile) | runs in the child profile | **does not start**, exit code 126 |
| `Px` (separate profile) | runs in `own-lab` | **does not start**, exit code 126 |
| `Pix -> &own-lab` (stacked) | runs in `own-lab//&php-fpm-lab` | the same |
| `Pix -> &own-lab`, with `own-lab` not loaded | runs in `php-fpm-lab` alone | the same |
| `Cx -> &child` (stacked child) | does not start, exit code 126 | the same |
| `mail()`, Postfix | delivered | `false` in under 3 s, with Howdah's warning |
| Postfix's `sendmail` started with `popen()` | delivered | hangs; stopped after 25 s, not delivered |
| `mail()`, msmtp (`ix`) | delivered | delivered |

| php-fpm without a profile | Key off | Key on |
|---|---|---|
| `NoNewPrivs`, worker | 0 | 1 |
| Program with its own profile | runs in `own-lab` | the same |
| msmtp, with Ubuntu's msmtp profile switched on (it is off by default) | runs in `msmtp`, delivered | the same |

- The kernel log names the cause: `apparmor="DENIED" operation="exec" info="no new privs"`.
- **What works instead** of `Px` is a stacked rule, `Pix -> &own-lab`: the program runs
  under both profiles at once, so both must allow what it does. If `own-lab` is not
  loaded, the program still starts, under php-fpm's profile alone.
- A stacked child, `Cx -> &child`, does not work with the key off either ("profile
  transition not found"). Give the program a separate profile.

## Repeat it

```
lab/vm/selinux.sh AlmaLinux-9-GenericCloud-9.9-20261130.x86_64.qcow2 howdah.so
lab/vm/apparmor.sh ubuntu-24.04-server-cloudimg-amd64.img howdah.so
```

- Images: <https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/> (check against
  `CHECKSUM` and `CHECKSUM.asc`) and
  <https://cloud-images.ubuntu.com/releases/noble/release/> (`SHA256SUMS` and
  `SHA256SUMS.gpg`).
- `howdah.so` is a build for PHP 8.3, NTS. `packaging/build-release.sh 8.3` writes a
  tarball into `packaging/out/`, and `howdah.so` is inside it.
- The scripts need QEMU, `cloud-localds` and SSH, and no root. They install the packages
  from the distribution, so later runs can get newer versions. They remove the VM at the
  end; `KEEP_VM=1` keeps it.
