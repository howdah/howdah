# `howdah-check scan` and `howdah-check quarantine` — Design

**Date:** 2026-12-05
**Status:** design, approved to build as "a new product surface that gets its own design"
**Target:** next minor release; ships inside `tools/howdah-check` (no extension change)
**Builds on:** `tools/howdah-check` (`detect`, `web`, `ini`), Layer 4's file-name
categories (`dangerous_write_kind` and `has_php_ext` in
`crates/howdah-core/src/behavior/mod.rs`), and the per-application
`deny_exec_dirs` suggestions in `profiles/*.toml`.

## 1. Intent

The extension protects a running PHP. It says nothing about what is already on
disk. A site owner who installs Howdah *after* a compromise has a second job:
find what the attacker left in the docroot and take it out of service without
destroying evidence.

`howdah-check scan <docroot>` is a read-only triage report of files whose
**structure** is suspicious: an executable PHP name in an uploads directory, a
`.htaccess` that maps images to the PHP handler, a PHP file changed last night
in a directory untouched for two years. `howdah-check quarantine` moves the
files the operator picks out of the docroot, restorably.

It is deliberately **not a signature engine**. It has no malware database, no
pattern list of known shells, and no verdicts. It reports shapes and says why
each one is worth a look.

## 2. Goals / non-goals / anti-goals

**Goals**
- One offline, read-only command that lists files worth a look, with enough
  metadata (size, mtime, owner, mode, SHA-256) to triage and to hand to
  someone else.
- File-name logic that agrees with Layer 4: the names the extension refuses to
  let PHP write (`php_write`) are the names the scanner looks for.
- Upload/cache directories known per application, from the same list the
  profiles suggest for `deny_exec_dirs`, plus operator-supplied ones.
- A quarantine that never deletes, is reversible, and is a no-op by default.
- Runs wherever `howdah-check` runs: POSIX `sh`, CentOS 7-era userland,
  busybox/Alpine. Single self-contained file.

**Non-goals (first version)**
- Signatures, YARA, hash reputation, or any content pattern beyond the coarse
  shapes in §3.4.
- Database content (injected options, posts, users, cron entries).
- Cleaning or repairing a modified legitimate file.
- Integrity checks for anything but WordPress core (and that one is delegated,
  §3.5).
- Following symlinks. The tree walk never follows them; a symlinked directory
  is not scanned through.

**Anti-goals**
- **No verdicts.** Output never says "malware", "infected" or "clean". A
  finding is an indicator with a reason label.
- **No file contents in the output.** Not a line, not a snippet. Handler-config
  findings carry a directive *name* and a line number.
- **No execution of scanned files.** Nothing is run, included or sourced.
- **No network calls** by `howdah-check` itself, and no telemetry.
- **No automatic cleanup.** `quarantine` acts only on paths the operator names.

## 3. The checks

Every finding has a stable `check` id and a `reason` label.

### 3.0 File names (shared with Layer 4)

"PHP-named" means the last extension, case-insensitively, is one of the
extensions `dangerous_write_kind` classifies, with its label:

| extensions | label |
|---|---|
| `php` `php3` `php4` `php5` `php7` `php8` | `php` |
| `phtml` `pht` | `phtml` |
| `phar` | `phar` |
| `inc` | `include` |

"Handler-config" means the base name is `.htaccess` (`htaccess`), `.user.ini`
(`user-ini`) or `web.config` (`web-config`), case-insensitively.

Both tables live once in `tools/howdah-check` (`SCAN_PHP_KINDS`,
`SCAN_HANDLER_KINDS`). `tools/howdah-check.test.sh` parses
`dangerous_write_kind` out of the Rust source and fails if the two differ, and
checks that `has_php_ext`'s narrower list is a subset. Like Layer 4, only the
last extension counts: `x.php.jpg` is not PHP-named.

### 3.1 `php-in-upload-dir`

A PHP-named regular file anywhere under an upload directory. Reason: the
Layer 4 label (`php`, `phtml`, `phar`, `include`), or `php-index` when the name
is exactly `index.php`. The separate label exists because several applications
and plugins drop an empty `index.php` in every upload subdirectory; it is still
a finding (an attacker can use the name too), but the operator can sort on it,
and identical SHA-256 values across them are the tell.

Upload directories come from:
- **Profiles.** The relative directories each `profiles/*.toml` suggests for
  `deny_exec_dirs`, embedded in the script as `SCAN_PROFILE_DIRS` (the test
  fails if a profile and the table differ). A profile applies when its marker
  file exists in the docroot (`wp-includes/version.php` for WordPress, and so
  on), or when named with `--profile`. `--profile none` turns detection off.
- **`--upload-dir DIR`** (repeatable), relative to the docroot or absolute.

If no upload directory is known, checks 3.1 and the upload half of 3.2 do not
run, and the report says so.

### 3.2 `handler-config`

- Reason `in-upload-dir`: any handler-config file under an upload directory.
- Reason `directive:<Name>` with a line number: a handler-config file
  *anywhere* in the docroot with a directive that changes how files are
  interpreted or prepends/appends a script:
  - `.htaccess`: `AddHandler` / `AddType` with a PHP or CGI handler naming an
    extension that is not PHP-named; `SetHandler` / `ForceType` with a PHP or
    CGI handler outside a `<Files>`/`<FilesMatch>` block that names only
    PHP-named extensions; `Action`; `php_value`/`php_flag` (and the `admin`
    forms) setting `auto_prepend_file`, `auto_append_file`, or `engine` on.
  - `.user.ini`: `auto_prepend_file`, `auto_append_file` with a non-empty value.
  - `web.config`: a handler line with `scriptProcessor` whose `path` is not a
    PHP-named pattern.

  A cPanel-style `AddHandler application/x-httpd-ea-php81 .php .phtml` and
  ordinary rewrite rules are not findings. The directive value (a path, a
  handler string) is never printed.

### 3.3 `recent-change` and `owner-mode`

- `recent-change` (only with `--since`): a PHP-named file modified after the
  cutoff. Reason `newer-than-siblings` when another PHP-named file in the same
  directory is older than the cutoff; `whole-directory-recent` when none is
  (a fresh install or update, or a directory the attacker created). Both are
  reported: suppressing the second would hide a new directory.
  `--since` takes `Nd`, `Nh`, `YYYY-MM-DD` (local midnight) or `@epoch`.
- `owner-mode`, reason `world-writable`: a PHP-named file with the other-write
  bit.
- `owner-mode`, reason `owner-differs-from-tree`: a PHP-named file not owned by
  the uid that owns at least 90% of the PHP-named files. If no uid reaches
  90%, the comparison is skipped and the report says so.

### 3.4 `content-shape`

Computed locally with `awk`, `grep` and `tr`. Always "worth a look".

- `long-line`: a PHP-named file with a line of 5000 bytes or more.
- `encoded-text-ratio`: a PHP-named file with at least 1000 non-whitespace
  bytes, of which 40% or more sit in unbroken runs of 60 or more characters
  from `[A-Za-z0-9+/=]`.
- `php-tag-in-image-file` / `php-tag-in-text-file`: the byte sequence `<?php`
  (any case) in a file named `jpg jpeg jpe png gif bmp ico webp svg tif tiff
  avif` / `txt log csv`. The short tags `<?` and `<?=` are not searched: three
  bytes occur by chance in a large image.

`--no-content` skips this check (it reads every PHP and media file).

### 3.5 `wp-core-checksums` (opt-in: `--wp-checksums`)

Only when the docroot is WordPress and `wp` (WP-CLI) is on `PATH`.
`howdah-check` runs `wp core verify-checksums --path=<docroot>` from `/` (so a
`wp-cli.yml` planted in the docroot is not picked up as project config) and
relays the result: reason `checksum-mismatch`, `should-not-exist` or
`core-file-missing` per file WP-CLI names, and its final status line as a note.

This is opt-in and not automatic because it has two properties the rest of
`scan` does not: WP-CLI **contacts api.wordpress.org** to download the
checksums (`howdah-check` itself still makes no network call), and WP-CLI is a
PHP program run as the operator. Without the flag, a WordPress docroot with
`wp` installed gets a one-line note that the check is available.

## 4. Output

Human-readable by default; `--json` for machines. Per finding: path, check,
reason, line (handler directives only), size, mtime (epoch and UTC ISO 8601),
owner (name and uid), mode, SHA-256 (when `sha256sum` or `shasum` exists).
Paths are printed JSON-escaped in both formats, so a newline or control
character in a file name cannot forge output lines or reach the terminal raw.

JSON is one object: `howdah_check_scan` (format version, `1`), `docroot`,
`since`, `profiles`, `upload_dirs`, `findings` (one object per line, `path`
first), `notes`, `summary` (`findings`, `files`), `limits`.

Exit code: `0` nothing flagged, `1` findings, `2` usage or error.

## 5. Quarantine

```
howdah-check quarantine --docroot DIR --to DIR [--apply] [--from-scan FILE|-] [--] [PATH...]
howdah-check quarantine --to DIR --restore ID|PATH [--apply]
howdah-check quarantine --to DIR --list
```

- **Never deletes.** A file is moved (`mv`) to `<to>/files/<id>`, then
  `chmod 000`. The stored name is the id, never the original name.
- **Dry run by default.** Without `--apply` it prints what it would do and
  creates nothing, not even the quarantine directory.
- **Only named paths.** Arguments, and/or the `path` of each finding in
  `scan --json` output given with `--from-scan` (`-` for stdin). There is no
  "quarantine everything" mode beyond that explicit pipe.
- **`--to` must be outside the docroot.** Both are resolved (`cd -P; pwd -P`)
  first, so a symlink does not hide a quarantine directory that is really
  under the docroot. An existing `--to` must be owned by the caller and not
  group- or world-writable; a new one is created `0700`.
- **Refused:** symlinks, anything that is not a regular file, and any path
  whose directory resolves outside the docroot (`..`, or a symlinked
  directory). The move is done from inside the resolved directory
  (`cd -P`, re-checked with `pwd -P`) on `./name`, so swapping a parent
  directory for a symlink mid-run cannot redirect it; if the moved object is
  not a regular file on arrival it is put back.
- **Manifest.** `<to>/manifest.tsv`, append-only, one line per action:
  `Q <id> <timestamp> <sha256> <mode> <uid> <gid> <mtime> <size> <path>` and
  `R <id> <timestamp>` for a restore. The path is stored with backslash,
  tab, newline and control bytes as `\0ooo` octal, so one record is always one
  line.
- **Restore** (`--restore ID` or the original path; the latest unrestored
  entry for a path wins) verifies the stored file's SHA-256 against the
  manifest, refuses if anything exists at the original path or its directory
  is gone or resolves elsewhere, moves the file back, and reapplies owner
  (when permitted), mode and mtime. Also a dry run without `--apply`.
- File names with spaces, newlines or leading dashes are handled: paths are
  passed as arguments or as encoded single lines, never word-split.

Exit code: `0` everything named was (or would be) handled, `1` at least one
path was refused or failed, `2` usage or error.

## 6. Limits (stated in the help text and docs)

- Structural indicators **miss well-hidden code**: a shell added to a
  legitimate, existing PHP file in short lines; a backdoor with an old mtime
  and the right owner; code in a file type not listed; a double extension
  made executable by server config outside the docroot.
- They **flag legitimate files**: placeholder `index.php` files and
  access-denying `.htaccess` files in upload directories, compiled templates
  and plugin caches, bundled minified or base64 data, a WAF's
  `auto_prepend_file` (Wordfence), a plugin `readme.txt` with a PHP example.
- **A clean scan is not proof of a clean site.**
- **Not covered:** code injected into the database; modified legitimate files
  beyond these shapes (except WordPress core via WP-CLI); cron jobs, other
  users' files, anything outside the docroot; server configuration.
- `.htaccess` parsing is line-based: no continuation lines, no evaluation of
  `<If>` or rewrite rules that route requests to a script.
- Quarantine in `sh` cannot be fully race-free against an attacker who is
  still writing to the tree. Stop the web server or block the attacker first.
- Checks degrade and say so: no `stat -c` means no metadata and no owner
  check; no `find -mmin` means no `--since`; no SHA-256 tool means no hashes.

## 7. Structure

All in `tools/howdah-check`. `scan` walks the tree with `find … -exec sh
<self> __scan_batch <kind> {} +`: files reach the checks as arguments, which is
the portable way to survive any file name without `-print0`. Each batch prints
one tab-separated record per finding with the path already escaped; a final
`awk` stage renders human or JSON output and sets the exit code. No temp files.

## 8. Testing

`tools/howdah-check.test.sh` builds fixture trees at run time from harmless
shapes (`<?php echo "MARKER";`, a `.user.ini` prepending a nonexistent path,
filler characters). No real malicious code. It covers each check on its
fixture, a benign tree with zero findings for 3.1–3.2, JSON that parses,
dry-run inertness, apply/restore round trip (content, mode, mtime), the
refusals, odd file names, a stub `wp`, and the drift tests of §3.0/§3.1. Run
under dash, bash, busybox (Alpine) and CentOS 7.
