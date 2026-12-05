# Looking at the files after a compromise: `howdah-check scan` and `quarantine`

The extension protects a running PHP. It does not tell you what an attacker
already left on disk. `howdah-check scan` is a read-only report of files in a
docroot that are worth a look, and `howdah-check quarantine` moves the ones
you choose out of the docroot in a way you can undo.

`scan` is **not a malware scanner**. It has no signatures and gives no
verdicts. It reports structure: a PHP file where only uploads belong, a
`.htaccess` that makes images run as PHP, a PHP file changed last night in a
directory nobody has touched for years. Read [the limits](#limits) before
you rely on it.

Both subcommands are part of the single `howdah-check` script (POSIX `sh`;
CentOS 7, Debian, Alpine/busybox). They work whether or not the extension is
installed. The design record is
[superpowers/specs/2026-12-05-howdah-check-scan-design.md](superpowers/specs/2026-12-05-howdah-check-scan-design.md).

## `scan`

```sh
howdah-check scan /var/www/html
howdah-check scan /var/www/html --since 14d
howdah-check scan /srv/app/public --upload-dir storage/uploads --upload-dir cache
howdah-check scan /var/www/html --json > scan.json
```

`scan` never changes anything, never runs or includes a scanned file, never
prints file content, and makes no network call. Run it as a user that can
read the whole tree (usually root); files it cannot read are reported by
`find` on stderr and skipped.

| Option | Meaning |
|---|---|
| `--upload-dir DIR` | A directory that should hold only uploads, media or cache. Relative to the docroot, or absolute. Repeatable. |
| `--profile NAME` | Use an application's known upload directories: `wordpress`, `drupal7`, `joomla`, `magento1`, `magento2`, `prestashop16`. By default the application is detected from the docroot. `--profile none` turns that off. |
| `--since WHEN` | Also report PHP files changed since `WHEN`: `7d`, `36h`, `2026-11-30` (local midnight) or `@<epoch>`. |
| `--json` | Machine-readable output. |
| `--no-content` | Skip the `content-shape` check, which reads every PHP and media file. |
| `--wp-checksums` | WordPress only, needs WP-CLI. See [below](#wordpress-core-checksums). |

Exit code: `0` nothing flagged, `1` findings, `2` usage or error.

### Which directories count as upload directories

The same ones the [application profiles](../profiles/README.md) suggest for
`deny_exec_dirs`:

| Profile | Detected by | Directories |
|---|---|---|
| `wordpress` | `wp-includes/version.php` | `wp-content/uploads`, `wp-content/upgrade` |
| `drupal7` | `modules/system/system.module` | `sites/default/files` |
| `joomla` | `administrator/manifests/files/joomla.xml` | `images`, `tmp`, `administrator/logs` |
| `magento1` | `app/Mage.php` | `media`, `var` |
| `magento2` | `app/etc/di.xml` | `pub/media`, `var`, `pub/static` |
| `prestashop16` | `classes/PrestaShopAutoload.php` | `img`, `upload`, `download`, `log` |

Add your own with `--upload-dir`: plugin upload folders, a framework's
`storage`, a cache directory that should not hold PHP. If none is known, the
two upload-directory checks do not run and the report says so.

### The checks

"PHP-named" below means the last extension is one Howdah's Layer 4 treats as
executable (`php`, `php3`, `php4`, `php5`, `php7`, `php8`, `phtml`, `pht`,
`phar`, `inc`), in any letter case. It is the same list `php_write` uses
([config.md](config.md)); a test fails if the two drift apart.

| Check | Reason labels | What it means |
|---|---|---|
| `php-in-upload-dir` | `php`, `phtml`, `phar`, `include`, `php-index` | A PHP-named file under an upload directory. `php-index` is a file called `index.php`: many applications drop empty ones there, so they have their own label, but they are still listed. |
| `handler-config` | `in-upload-dir` | A `.htaccess`, `.user.ini` or `web.config` under an upload directory. |
| `handler-config` | `directive:<Name>` + line | Anywhere in the docroot: a directive that changes how files are interpreted or adds a script to every request. `.htaccess`: `AddHandler`/`AddType` giving a PHP or CGI handler to a non-PHP extension, `SetHandler`/`ForceType` with a PHP or CGI handler outside a PHP-only `<FilesMatch>`, `Action`, and `auto_prepend_file`, `auto_append_file` or `engine on` set through `php_value`/`php_flag`. `.user.ini`: `auto_prepend_file`, `auto_append_file`. `web.config`: a `scriptProcessor` handler for a non-PHP path. Only the directive name and line number are shown, never its value. |
| `recent-change` | `newer-than-siblings`, `whole-directory-recent` | With `--since`: a PHP-named file changed after the cutoff. The first label means other PHP files in the same directory are older. The second means none is: an update, a new install, or a directory the attacker made. |
| `owner-mode` | `world-writable` | A PHP-named file anyone can write. |
| `owner-mode` | `owner-differs-from-tree` | A PHP-named file not owned by the user who owns at least 90% of the PHP files. Skipped, with a note, when ownership is more mixed than that. |
| `content-shape` | `long-line` | A PHP-named file with a line of 5000 bytes or more. |
| `content-shape` | `encoded-text-ratio` | A PHP-named file where 40% or more of the non-blank bytes are in unbroken runs of 60+ letters, digits, `+`, `/`, `=`. |
| `content-shape` | `php-tag-in-image-file`, `php-tag-in-text-file` | `<?php` inside a file named like an image (`jpg`, `png`, `gif`, `svg`, `ico`, `webp`, ...) or like text (`txt`, `log`, `csv`). |
| `wp-core-checksums` | `checksum-mismatch`, `should-not-exist`, `core-file-missing` | Relayed from WP-CLI, only with `--wp-checksums`. |

### What a finding looks like

```
/var/www/html/wp-content/uploads/2026/11/x.php
  check: php-in-upload-dir  reason: php
  size: 21  mtime: 2026-11-28T03:14:07Z  owner: www-data (33)  mode: 644
  sha256: 122f05f14ec8baf76bb27bbd55b5fc5d495fd825444798f50a4280ce68fd8e7c
```

The report ends with a count per check and reason, any notes (a check that
could not run says why) and the limits. A file can appear more than once, one
block per reason.

Paths are printed JSON-escaped in both formats: a newline in a file name shows
as `\n`, a control byte as `\u00XX`. A file name cannot fake a report line.

`--json` prints one object:

```json
{"howdah_check_scan":1,
"docroot":"/var/www/html",
"since":null,
"profiles":["wordpress"],
"upload_dirs":["/var/www/html/wp-content/uploads"],
"findings":[
{"path":"/var/www/html/wp-content/uploads/2026/11/x.php","check":"php-in-upload-dir","reason":"php","line":null,"size":21,"mtime":1795835647,"mtime_iso":"2026-11-28T03:14:07Z","owner":"www-data","uid":33,"mode":"644","sha256":"122f05f1..."}
],
"notes":[],
"summary":{"findings":1,"files":1},
"limits":"..."}
```

Each finding is on its own line with `path` first. `line` is set for
`directive:` findings only. `sha256` is `null` when neither `sha256sum` nor
`shasum` is installed; size, mtime, owner and mode are `null` when `stat -c`
is not available.

### WordPress core checksums

```sh
howdah-check scan /var/www/html --wp-checksums
```

With this flag, on a WordPress docroot with `wp` on `PATH`, `howdah-check`
runs `wp core verify-checksums --path=<docroot>` and relays what it reports.
It is off by default for two reasons you should know before using it:

- **WP-CLI contacts api.wordpress.org** to fetch the checksums. `howdah-check`
  itself still makes no network call, but this check is not offline.
- **WP-CLI is a PHP program** running as you. `howdah-check` starts it from
  `/` so that a `wp-cli.yml` planted in the docroot is not loaded as project
  configuration. WP-CLI refuses to run as root unless you configure it to;
  its message is relayed as a note.

Without the flag, a WordPress docroot with WP-CLI installed gets a one-line
note that the check exists. Plugins and themes are not covered.

## `quarantine`

```sh
# what would happen (the default: nothing is changed)
howdah-check quarantine --docroot /var/www/html --to /root/quarantine \
    /var/www/html/wp-content/uploads/2026/11/x.php

# do it
howdah-check quarantine --docroot /var/www/html --to /root/quarantine --apply \
    /var/www/html/wp-content/uploads/2026/11/x.php

# everything a scan listed (review scan.json first)
howdah-check quarantine --docroot /var/www/html --to /root/quarantine --apply --from-scan scan.json

howdah-check quarantine --to /root/quarantine --list
howdah-check quarantine --to /root/quarantine --restore q20261205T101500Z-4242-1 --apply
```

- **It never deletes.** Each file is moved to `<to>/files/<id>` and set to
  mode `000`. The stored name is the id, not the original name.
- **It is a dry run unless you add `--apply`.** A dry run creates nothing.
- **It acts only on the paths you give it:** arguments, or the findings in a
  `scan --json` file passed with `--from-scan` (`-` reads stdin, so
  `scan --json | quarantine ... --from-scan -` works). `--from-scan` reads the
  output as `scan` wrote it, not reformatted. Since a scan flags legitimate
  files too, read the list before you apply it.
- **`--to` must be outside the docroot**, after symlinks are resolved, so the
  web server cannot serve the quarantine. If the directory exists it must be
  yours and not group- or world-writable; otherwise it is created `0700`.
- **Refused:** symlinks, directories and other non-regular files, and any
  path whose directory resolves outside the docroot (`..`, or a symlinked
  directory). A refused path is left alone and the exit code is `1`.

Every move appends one line to `<to>/manifest.tsv`:

```
Q  <id>  <time>  <sha256>  <mode>  <uid>  <gid>  <mtime>  <size>  <original path>
```

(tab-separated; in the path, backslash, tab, newline and control bytes are
written as `\0ooo` octal, so a record is always one line). A restore appends
`R <id> <time>`. Lines are never rewritten.

`--restore` takes an id or the original path (the latest entry not yet
restored). It checks the stored file still has the SHA-256 in the manifest,
refuses if something now exists at the original path or the directory is
gone, moves the file back, and reapplies owner, mode and mtime. Restoring a
file owned by another user needs root. It is also a dry run without `--apply`.
`--restore` and `--list` refuse a quarantine directory that is not yours or
that is group- or world-writable, because the manifest decides where a file
goes back and with which owner and mode.

Exit code: `0` everything named was (or would be) handled, `1` a path was
refused or failed, `2` usage or error.

Before you quarantine on a live site: an attacker who can still write to the
tree can race a shell script. `quarantine` resolves the directory, works from
inside it and checks what it moved, but it cannot be fully race-free. Stop the
web server, or close the hole first.

## Limits

- **A clean scan is not proof of a clean site.**
- The checks **miss well-hidden code**: a backdoor added to an existing,
  legitimate PHP file in ordinary-looking lines; a file with an old mtime and
  the right owner outside the upload directories; a file type not listed; a
  double extension (`x.php.jpg`) made executable by server configuration that
  lives outside the docroot.
- They **flag legitimate files**: placeholder `index.php` files and deny-all
  `.htaccess` files that applications put in upload directories (Magento and
  PrestaShop ship several), compiled templates and plugin caches, bundled
  minified or base64 data, a security plugin's `auto_prepend_file`
  (Wordfence), a plugin `readme.txt` with a PHP example.
- **Not covered:** anything in the database (injected options, posts, admin
  users, scheduled tasks); cron jobs and other persistence outside the
  docroot; server configuration; plugin and theme integrity.
- Symlinks are not followed. A symlinked directory inside the docroot is not
  scanned through; scan its target separately.
- `.htaccess` is read line by line, with a line ending in a backslash joined
  to the next. `<If>` expressions and rewrite rules that route requests to a
  script are not evaluated. A `<Files>` or `<FilesMatch>` pattern counts as
  PHP-only only when it names a PHP extension; a wildcard (`*`, `.*`) does not.
- A directory the scanning user cannot read is skipped; the report says how
  many in a note. Run the scan as a user that can read the whole docroot.
- The thresholds (5000 bytes, 40%, 60 characters, 90% ownership) are fixed in
  this version.

A scan is a starting list for a person, and one input among several: the web
server access log, the Howdah event log ([log-schema.md](log-schema.md)), the
application's own integrity tools, and a known-good backup or a fresh copy of
the application to compare against.
