# Howdah

**An open-source, defensive web application firewall for PHP, built as a native
extension.**

**Website: [howdah.org](https://howdah.org)** ·
[Download](https://github.com/howdah/howdah/releases/latest)

Howdah loads into PHP itself and inspects requests before PHP processes them,
so it can stop abuse that a network-level WAF never sees. It is a *defensive*
tool: it recognizes and blocks abusive input. It is not a hacking tool, and it
is not a replacement for patching PHP. Upgrade when you can; use Howdah when you
can't, or until you can.

> **Status: 1.11.0 is released** — Layer 1 (request-parsing limits), Layer 2 (input
> inspection, log-only), Layer 3 (sink hardening, log-first) and Layer 4
> (after-breach behaviour, log-first). 1.11 adds `no_new_privs` (off by default),
> which stops programs that PHP starts for a web request from gaining rights
> through a setuid or setgid bit, and `[behavior] risky_env` (on by default, log
> only), which logs PHP code that sets variables such as `LD_PRELOAD`. 1.10 adds
> guards around PHP itself: on
> Apache mod_php it ends a worker before PHP can go on in a damaged state
> (`nested_request`, `aborted_include`; both on by default), an opt-in body gate
> names the only paths that may receive file uploads, and `input_encoding` logs
> input that is not valid text in the site's charset. 1.9 sharpens detection
> inside PHP: a log-only Layer 3 rule that judges SQL injection at the query the application
> actually sends (`sql_injection_at_query`), `input_reaches_sink` extended to
> JSON bodies, raw bodies and request headers, sink guards that can no longer
> be walked past with a non-string argument or a `proc_open` array command,
> and an observe mode that proposes Layer 3 allowlist entries from real
> traffic. 1.9.1 corrects the MySQL string escaping of unpatched PHP on `gb18030`
> connections (CVE-2026-151070), on by default. 1.8 added tools for the aftermath of a
> compromise: a log-only Layer 3 rule that flags a request value reaching a
> command, code or include sink verbatim (`input_reaches_sink`), the acting
> script's SHA-256, mtime and owner on Layer 4 event lines, and `howdah-check
> scan` with a restorable `quarantine`. 1.7 added a wave of new detections across
> all four layers. On and enforcing by default: a Layer 2 signature for php-cgi
> argument injection (CVE-2012-1823, CVE-2024-4577), a Layer 3 include/open
> wrapper-scheme firewall (LFI-to-RCE, RFI, log/session/proc poisoning) and XXE
> flag-awareness. Layer 4 gains file guards — a delete guard and a widened
> dangerous-write facet that block by default, plus an opt-in secret-read guard.
> Opt-in and off by default: SSRF hardening (resolve-at-connect against DNS
> rebinding, egress-scheme denial, a curl redirect guard) and a Layer 1 facet
> that recycles the worker after a poisoning-class fatal (CVE-2026-109619). 1.6
> targeted the out-of-memory class the PHP2Shell advisories describe
> (CVE-2026-109618) with a last-resort backstop that logs and exits the worker
> cleanly, plus preventive Layer-1 multipart limits; against a vulnerable PHP
> build the PHP2Shell exploit can no longer land with Howdah active. Signed
> tarballs for PHP 5.4 to 8.6 are on the
> [v1.11.0 release page](https://github.com/howdah/howdah/releases/tag/v1.11.0).
> See the [changelog](CHANGELOG.md).
> Defaults may still change.
> Start in `detect` mode. Not every PHP version has been tested:
> see [docs/coverage.md](docs/coverage.md). Install, verify and rollback steps
> are on the project site (built from `site/`).

## What Layer 1 does

Layer 1 has one job: refuse abusive request shapes, starting with `multipart/form-data`
requests that carry a flood of parts or files (the *shape* of the PHP2Shell attack, and of
older issues such as CVE-2023-0662) before they exhaust worker memory.

- Counts parts and files as PHP parses the body and refuses the request once a
  limit is crossed. Runaway shapes are always blocked; the mode setting
  (`off`, `detect`, `block`) covers the rest.
- The core logic is pure Rust (`howdah-core`) behind a thin glue layer
  (`howdah-ext`), with unwinding panics caught at the FFI boundary.
- Logs are privacy-conscious: shape and counts, not request contents.

From 1.10, Layer 1 also has:

- **A body gate** (`[body_gate]`, off by default): refuse multipart bodies on every
  path you did not list, before PHP parses them. Run `observe` first.
- **Two guards for Apache mod_php**, on by default, that end a worker instead of
  letting it go on with damaged memory: `nested_request` (CVE-2026-151113) and
  `aborted_include` (CVE-2026-150630, PHP 8.0+, `virtual()` only). On PHP without
  the fix, the first can break pages that use `xbithack` with `virtual()`; see
  [docs/config.md](docs/config.md#nested_request).

What it does **not** do: it is not a general-purpose signature WAF, it does not fix the
underlying PHP bug, it does not make PHP memory-safe, and it does not detect XSS. Native code
that runs inside the PHP process can go around every hook Howdah has; limit that from outside,
for example with seccomp or AppArmor/SELinux. Layer 2 (in 1.1, see below) detects and logs
SQL injection, path traversal and command/code injection in request values, but it does not
block by default — Layer 1's request-shape limits and the 1.6 out-of-memory backstop are what act out of the
box. In that default configuration Howdah stops the PHP2Shell exploit (CVE-2026-109618) on unpatched PHP: run
against a vulnerable build with Howdah active, the exploit does not land. See
[docs/coverage.md](docs/coverage.md) for the tested runtimes.

## Layer 2: input inspection (in 1.1)

Layer 2 ships in 1.1. It inspects decoded GET/POST/cookie/path values
for SQL injection, path traversal and command/code injection. It **detects and
logs; it does not block by default**, and the matched value is never logged.
Signature inspection is best-effort and can be bypassed. From 1.10 it also logs request
text that is not valid in the site's charset (`input_encoding`, log only). See the `[inspect]`
section of [docs/config.md](docs/config.md) and the [CHANGELOG](CHANGELOG.md).

## Layer 3: sink hardening (1.2, extended in 1.3)

Layer 3 guards dangerous PHP functions ("sinks") with a flat allowlist policy in
the Snuffleupagus style. It **detects and logs; it does not block by default.**
It has its own `sinks.mode`, which defaults to `detect` and is independent of
the global `howdah.mode`: `howdah.mode = block` does not arm sinks. The sink
argument (the command line, the serialized payload, the URL) is never logged.
This is not XSS or output inspection. It is best-effort virtual patching and can
be bypassed. A sink is judged on the string PHP will actually use: an argument
PHP converts to a string (an int, a float, an object with `__toString`) is
converted once and that result is what both the guard and PHP see, and
`proc_open` with an array command (PHP 7.4+) is judged by the program it runs
(`argv[0]`). The limits that remain are under "Known limitations" in
[`docs/config.md`](docs/config.md).

- `command_exec`, `unserialize` (off by default), `include`/`require` (inert
  until `allow_paths` is set) and `eval`. As of 1.3, include and eval are active
  on PHP 5.x too. On 5.x an `include` served from a warm opcache is not
  re-inspected (`eval` is unaffected).
- **New in 1.3: `phar://` and SSRF guards, both off by default** and armed only
  by an explicit per-sink mode. Phar covers metadata deserialization via the
  wrapper on PHP 5.x/7.x; on 8.x it is detection and denial only. The direct Phar
  API (`new Phar`, `PharData`, `Phar::getMetadata`...) is not covered. SSRF is
  best-effort, resolve-at-check-time detection, not a connection-time boundary
  (DNS rebinding, redirects, `curl_multi_*` and others bypass it), several
  outbound primitives (`copy`, `file`, `readfile`, `SoapClient`...) are not
  hooked, and it adds a DNS lookup with no timeout per distinct outbound host.
  Three more opt-in `[sinks.ssrf]` knobs, each off by default, narrow those
  gaps where PHP allows it: `rebind` (pin the validated address into curl and
  judge the connected address / stream peer), `scheme` (only http/https may
  leave: curl `gopher://`, `dict://`, `file://` are refused) and `redirect` (a curl
  `3xx` to an internal target is not followed). Their residual gaps
  (`file_get_contents` has no peer to check, `curl_multi_*`, PHP 5.4 cannot pin)
  are listed in [docs/config.md](docs/config.md).
- Verified on PHP 5.4, 5.6, 7.4, 8.3 and 8.5; other minors build and are
  expected to work but are not independently verified.

`sinks.observe = true` is the path from `detect` to `block`: the log-first
sinks then never block, and each line says which allowlist entry (the program,
the include directory, the class names, the host) or script-scoped exception
would cover the call, never the argument. `howdah-check rules <logfile>`
summarises the log per rule: counts by action, last seen, `quiet for N days`,
top scripts and proposals. Observe only proposes; off by default.

See the `[sinks]` section of [docs/config.md](docs/config.md) and the
[CHANGELOG](CHANGELOG.md).

## Layer 4: after a breach (1.4)

Layer 4 watches what PHP does once something has gone wrong, such as a webshell
dropped in an upload directory. Its four list-driven facets **detect and log;
they do not block by default**, and do nothing until you fill in their lists.
They share `behavior.mode` (default `detect`), independent of the global
`howdah.mode`. Each facet has its own setting:

- **Execution origin** (`deny_exec_dirs`): PHP run from a denied directory,
  either as the requested script or `require`d by another script.
- **Expected binaries** (`allow_exec_binaries`): `exec`/`system`/`popen`/
  `proc_open`/`shell_exec`/`passthru` to a program not on the list.
- **Expected egress** (`allow_egress_hosts`): an outbound connection to a host
  not on the list.
- **Executable and handler-config writes** (`deny_php_writes`): writing a
  `.php`/`.phtml`/`.pht`/`.php3`-`.php8`/`.phar`/`.inc` file, or an
  `.htaccess`, `.user.ini` or `web.config`, into a denied directory, or from a
  script that lives in one.

Three **file guards** carry their own mode and, unlike the facets above, two of
them are **enforced by default**: the **delete guard** (`delete_guard`) refuses
`unlink`/`rmdir`/`rename`-away of `wp-config.php`, `.env`, private keys, or a
`..` traversal into a system directory (deleting `wp-config.php` resets
WordPress to its installer); the **upload-write guard** (`upload_write`) refuses
`move_uploaded_file` into a PHP-executable or handler-config name (the
`.htaccess`/`.user.ini` re-enable trick). The **secret-read guard**
(`secret_read`) is opt-in: off by default, `detect` observes reads of `.env`,
`wp-config.php` and key files. See [docs/config.md](docs/config.md).

From 1.11, `risky_env` logs PHP code that sets an environment variable that changes how
other programs load code or text, such as `LD_PRELOAD` or `GCONV_PATH`. It logs only,
unless you set it to `block`, which can be bypassed. See
[docs/config.md](docs/config.md#risky_env).

`behavior.observe = true` logs what would have been flagged as `proposed` lines
to help you build the lists; it never blocks and never edits config.

Honest limits: Howdah only sees what PHP itself does, so a detached or forked
process, or a dropper that never touched PHP, is invisible. The main-script
check does not depend on opcache; the `require`d-file case is checked at first
compile and is best-effort. Allowlists can be bypassed. The `.php`-write facet
is scoped by origin and can still flag frameworks that compile templates into
such a directory. Observe only proposes. Verified on PHP 5.4, 5.6, 7.4, 8.3, 8.4
and 8.5.

**OPcache JIT.** PHP turns its JIT off whenever an extension installs a user
opcode handler, and one of Howdah's two `include`/`eval` mechanisms on PHP
7.0+ is one. By default (`[sinks] hook = "auto"`) Howdah uses the
compile-pointer mechanism when only `eval` needs guarding (the shipped
default), so **a default install keeps the JIT on**; it switches to the opcode
handler only when `[sinks.include] allow_paths` or `[behavior] deny_exec_dirs`
is set, where an include served from a warm opcache matters, and then writes
one startup line naming `hook = "compile"` as the way to keep the JIT on.
`php --ri howdah` shows which mechanism is in use and why. See `hook` in
[docs/config.md](docs/config.md).

See the `[behavior]` section of [docs/config.md](docs/config.md) and the
[CHANGELOG](CHANGELOG.md).

## Stop programs from gaining rights (1.11)

`no_new_privs = true` (off by default) makes the Linux kernel ignore setuid and setgid
bits on every program that PHP starts for a web request. That closes one way from a
hacked PHP site to root. `sudo` and most local mail programs stop working, so switch
mail to SMTP first. It does not fix bugs in other software: for CVE-2026-136270, update
glibc. `NoNewPrivileges=yes` in the php-fpm systemd unit and Docker's
`--security-opt no-new-privileges` give the same protection. On Apache
mod_php it covers the whole server, and turning it off needs a full stop and start. See
[docs/config.md](docs/config.md#no_new_privs).

## Scoped exceptions

`[[exceptions]]` turns one rule off for one executing script (path, glob or
SHA-256), one request parameter, one URI prefix or one client network, with a
mandatory `reason` that is the decision record. Critical Layer 1 rules can
never be excepted. An exception never arms anything and never widens an
allowlist. Starting points for WordPress, Drupal 7, Magento 1 and 2, Joomla
and PrestaShop 1.6 are in [`profiles/`](profiles/README.md). See
[docs/exceptions.md](docs/exceptions.md).

## PHP versions

Built to target PHP 5.4 through 8.5 on Linux (NTS builds; CLI, FPM and Apache
mod_php). Release tarballs ship for **x86_64 and aarch64** on a glibc-2.17
baseline. x86_64 covers all 14 minors. aarch64 builds every minor from PHP
source in CI on native arm64 runners (Remi has no aarch64 EL7 packages); the
release assets are the definitive per-arch list. The core is arch-agnostic
pure Rust. The full scenario matrix has run on x86_64 alone; on arm64 only the
self-test and block-shaped scripts have run. Not every minor is tested yet.
[docs/coverage.md](docs/coverage.md) is the source of truth for which versions,
SAPIs and runtimes have been exercised (LiteSpeed LSAPI and the Docker images
are in its Table 5).

Also: Docker images on the official `php` images
([docs/install-docker.md](docs/install-docker.md)), musl builds for Alpine
from the release after 1.4.0 (x86_64), and LiteSpeed lsphp through the
tarball. There is no ZTS build, so no FrankenPHP or threaded Apache
([docs/zts.md](docs/zts.md)).

## Quickstart

Build and unit-test the pure-Rust parts on any host:

```sh
cargo test --locked -p howdah-core -p howdah-ext
```

The extension itself needs a PHP's headers, so it is built inside a lab dev
image (Rust plus one PHP minor):

```sh
# Shaped-upload block test and EICAR-style self-test on PHP 7.3
lab/integration/block_shaped.sh
lab/integration/selftest.sh

# Another minor, e.g. PHP 8.4
IMAGE=howdah-dev-php8.4 FEATURE=php8 BASE=lab-php-8.4 lab/integration/block_shaped.sh

# Cross-version matrix
lab/integration/matrix.sh 5.6 7.3 8.4
```

Lab base images come from `lab/images/php-X.Y.Dockerfile`; build them first
(tag them `lab-php-X.Y`).

`tools/howdah-check` is a helper for installing and verifying Howdah on a
server and for looking at a docroot after a compromise. Every subcommand is
read-only except `quarantine --apply`. End users can download it on its own from the
[latest release](https://github.com/howdah/howdah/releases/latest/download/howdah-check)
(it is also bundled in each tarball):

```sh
tools/howdah-check detect              # list PHP installs, the Howdah package for each, and whether it is loaded
tools/howdah-check web https://host/   # self-test over HTTP
tools/howdah-check ini                 # read-only report of risky php.ini settings
tools/howdah-check scan /var/www/html  # read-only report of files worth a look after a compromise
tools/howdah-check quarantine ...      # move files you name out of the docroot, restorably (dry run unless --apply)
```

`scan` reports structural indicators, not verdicts, and a clean scan is not
proof of a clean site: see [docs/scan.md](docs/scan.md).

## Documentation

- [Coverage](docs/coverage.md): what has been tested, and where
- [After a compromise](docs/scan.md): `howdah-check scan` and `quarantine`, and their limits
- [Package repositories](docs/install-repos.md) and [package layouts](docs/packaging-layouts.md): which package fits Surý, Remi, cPanel, Plesk, CloudLinux, distribution and DirectAdmin PHP
- [Config editor](https://howdah.org/config/): build and validate `howdah.toml` in the browser with the extension's own parser
- [Design document](docs/superpowers/specs/2026-10-22-howdah-design.md)
- [0.1 implementation plan](docs/superpowers/plans/2026-10-22-howdah-0.1-php2shell-shield.md)
- Project site: built from `site/` and published with GitHub Pages

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md). Howdah's own
reproducers only reproduce the harmless request shape, never working exploits.

## License

Dual-licensed under either of [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option.
