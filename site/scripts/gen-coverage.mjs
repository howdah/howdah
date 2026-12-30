// Generates docs/coverage.md and src/data/coverage.json FROM
// lab/integration/matrix-results.tsv, so no cell can claim a block the tests
// did not show. Lines starting with "##" are comments / NOT-RUN records.
//
//   node scripts/gen-coverage.mjs
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, '../..');
const raw = readFileSync(resolve(repo, 'lab/integration/matrix-results.tsv'), 'utf8').split('\n');

const ALL_MINORS = ['5.4','5.5','5.6','7.0','7.1','7.2','7.3','7.4','8.0','8.1','8.2','8.3','8.4','8.5','8.6'];
const SAPIS = ['cli', 'fpm', 'apache'];
const SAPI_LABEL = { cli: 'cli-server', fpm: 'php-fpm', apache: 'Apache mod_php' };

const cells = {};
const notRun = [];
let generated = '';
let matrixVersion = '';
for (const line of raw) {
  if (!line.trim()) continue;
  if (line.startsWith('##')) {
    const g = line.match(/generated (\S+)/);
    if (g && !generated) generated = g[1];
    const hv = line.match(/^## howdah (\d+\.\d+\.\d+)/);
    if (hv && !matrixVersion) matrixVersion = hv[1];
    const nr = line.match(/^## NOT-RUN (\S+) ([^:]+): (.*)$/);
    if (nr) notRun.push({ minor: nr[1], sapis: nr[2].trim(), why: nr[3].trim() });
    continue;
  }
  const [ver, sapi, scenario, result, detail = ''] = line.split('\t');
  ((cells[ver] ??= {})[sapi] ??= {})[scenario] = { result, detail };
}

const minorOf = (v) => v.split('.').slice(0, 2).join('.');
// Merge all version rows that share a minor so a split patch level still counts
// as one minor — e.g. an 8.5 fpm image tagged 8.5.12RC1 and an 8.5 apache image
// tagged 8.5.12 both belong to "8.5" (each contributes its own SAPIs).
const rc = (v) => /rc|beta|alpha|dev|snapshot/i.test(v);
const cellsByMinor = {}; // minor -> sapi -> scenario -> {result, detail}
const verOfMinor = {};   // minor -> representative version string to display
for (const v of Object.keys(cells)) {
  const m = minorOf(v);
  const bucket = (cellsByMinor[m] ??= {});
  for (const [sp, scs] of Object.entries(cells[v])) {
    const sb = (bucket[sp] ??= {});
    for (const [sc, val] of Object.entries(scs)) sb[sc] = val;
  }
  // prefer a final (non-RC) version string for display
  if (!verOfMinor[m] || (rc(verOfMinor[m]) && !rc(v))) verOfMinor[m] = v;
}

function sapiSummary(minor, sapi) {
  const s = cellsByMinor[minor]?.[sapi];
  if (!s) return { state: 'none', pass: 0, fail: 0, skip: 0, total: 0 };
  const all = Object.values(s);
  const pass = all.filter((c) => c.result === 'PASS').length;
  const fail = all.filter((c) => c.result === 'FAIL').length;
  const skip = all.filter((c) => c.result === 'SKIP').length;
  const total = all.length;
  const files = s.shaped_block_files?.result;
  const fields = s.shaped_block_fields?.result;
  let state;
  if (skip === total) state = 'skip';
  else if (fail > 0) state = 'fail';
  else if (files === 'PASS' && fields === 'PASS') state = 'pass';
  else state = 'partial';
  return { state, pass, fail, skip, total, files, fields };
}

const rows = [];
for (const minor of ALL_MINORS) {
  const ver = verOfMinor[minor];
  if (!ver) {
    const nr = notRun.find((n) => n.minor === minor);
    const why = minor === '5.5'
      ? 'The upstream php:5.5 Docker image is broken (corrupt layers on Docker Hub), so no test environment can be built. PHP 5.5 shares the PHP 5 code path with 5.4 and 5.6, which pass.'
      : minor === '8.6'
        ? 'New in 1.7.1. Built NTS from source: the official php:8.6 image is ZTS and Howdah is NTS-only. Not in the multipart matrix above; the 1.7.1 per-CVE lab scripts include PHP 8.6.0 (see the 2026-11-19 CVE table).'
        : 'Not tested yet: no test environment built.';
    rows.push({ minor, version: null, status: 'not-run', why, sapis: {}, tested: [] });
    continue;
  }
  const sapis = {};
  for (const sp of SAPIS) {
    const sum = sapiSummary(minor, sp);
    let note = '';
    if (sum.state === 'none') {
      const nr = notRun.find((n) => n.minor === minor && n.sapis.split(/\s+/).includes(sp));
      note = nr ? nr.why : '';
    }
    if (sum.state === 'skip') note = cellsByMinor[minor][sp].selftest?.detail || 'skipped';
    sapis[sp] = { ...sum, note };
  }
  const tested = SAPIS.filter((s) => sapis[s].state === 'pass');
  rows.push({ minor, version: ver, status: tested.length ? 'run' : 'not-run', sapis, tested });
}

let P = 0, F = 0, S = 0;
for (const v of Object.values(cells)) for (const sp of Object.values(v)) for (const c of Object.values(sp)) {
  if (c.result === 'PASS') P++; else if (c.result === 'FAIL') F++; else S++;
}
let corpusBad = 0;
for (const sp of Object.values(cells)) for (const sc of Object.values(sp)) for (const [k, c] of Object.entries(sc)) {
  if (k.startsWith('corpus_') && c.result === 'FAIL') corpusBad++;
}
// Minors with no test rows at all (whether or not the run emitted a NOT-RUN
// comment for them): these repeat a tested generation but were not run.
// 8.6 has its own explanation (built NTS from source, per-CVE lab runs) and is
// not described as "no lab base image".
const notRunMinors = ALL_MINORS.filter((m) => !cellsByMinor[m] && m !== '8.6');

// ---- runtimes and SAPIs outside the matrix --------------------------------
// lab/integration/runtime-results.tsv: one row per run of a named script
// (LSAPI, the Docker images, Alpine, arm64, ZTS). Runs that differ only in the
// PHP version are shown as one row listing every version.
const runtimeRuns = [];
for (const line of readFileSync(resolve(repo, 'lab/integration/runtime-results.tsv'), 'utf8').split('\n')) {
  if (!line.trim() || line.startsWith('##')) continue;
  const [date, runtime, sapi, php, arch, script, result, detail = ''] = line.split('\t');
  if (!['PASS', 'FAIL'].includes(result)) throw new Error(`runtime-results.tsv: result must be PASS or FAIL: ${line}`);
  runtimeRuns.push({ date, runtime, sapi, php, arch, script, result, detail });
}
const runtimes = [];
for (const r of runtimeRuns) {
  const same = runtimes.find((g) => ['runtime', 'sapi', 'arch', 'script', 'result', 'detail'].every((k) => g[k] === r[k]));
  if (same) {
    same.php.push(r.php);
    if (r.date > same.date) same.date = r.date;
  } else {
    runtimes.push({ ...r, php: [r.php] });
  }
}


// ---- PHP CVEs of 2026-11-19 (1.7.1) and later: hand-authored, honest wording ------------
// Rendered into docs/coverage.md below and into the site's coverage page via
// coverage.json. Do not strengthen a claim here without a lab result.
const cves = [
  { cve: 'CVE-2026-129289', title: 'FPM request smuggling, 9.2', does: 'Drains the unread request body at teardown, removing the leftover-body desync precondition; + fastcgi_smuggle signature', def: 'drain on; signature detect', caveat: 'No-op on PHP 5.4 (no SG(post_read)); demonstrated for the malformed/oversize-multipart trigger the advisory describes. The fastcgi_smuggle signature logs by default; opt into block only after validating against your traffic (raw binary bodies can rarely match). New in 1.10: the body gate, when set to block, also refuses multipart bodies before PHP parses them, on paths you did not list' },
  { cve: 'CVE-2026-115560', title: 'session serializer mismatch, 9.2', does: 'Withholds a `|`-bearing upload-progress key from PHP\'s session tracker so it never reaches unserialize', def: 'neutralize in all modes but off; block=403', caveat: 'Covers the documented injection point (the progress key value), 5.4–8.6. New in 1.10: on paths the body gate refuses, PHP makes no upload-progress entry at all (lab: php-fpm and CLI server on 5.4/5.6/7.0/7.4/8.3/8.4/8.6, mod_php on 5.6/7.4/8.3)' },
  { cve: 'CVE-2026-128064', title: 'mixed-case HTTPS/FTPS plaintext, 8.2', does: 'Normalizes the scheme so PHP uses TLS', def: 'fix', caveat: 'Redirect hops not re-checked (documented gap); PHP 8.6 already fixed upstream; detect mode reports only' },
  { cve: 'CVE-2026-129506', title: 'SOAP DTD use-after-free', does: 'Refuses SOAP requests carrying a DTD before the parser sees them', def: 'block', caveat: 'Lab-proven on PHP 7.4/8.0/8.1/8.3/8.6; verified hook-no-op where the dev image lacks ext-soap (5.6/7.0/8.5); code supports 5.6+. Block refuses before the parser; handle() is assumed terminal. UTF-16 bodies not scanned; compressed SOAP bodies on PHP 5.x are not inspected (gap)' },
  { cve: 'CVE-2026-15353', title: 'SOAP arraySize heap over-read', does: 'Refuses malformed arraySize values', def: 'block', caveat: 'Same guard and caveats as above (lab-proven on 7.4/8.0/8.1/8.3/8.6; code supports 5.6+; handle() assumed terminal; compressed bodies on PHP 5.x not inspected)' },
  { cve: 'CVE-2026-128090', title: 'phar signature downgrade, 7.7', does: 'Requires an OpenSSL signature when a sibling .pubkey is pinned', def: 'block', caveat: 'Plain `include` of a .phar not hooked (never signature-protected); whole-archive-compressed = log-only; PHP 8.6 already fixed upstream' },
  { cve: 'CVE-2026-151070', title: 'gb18030 MySQL escaping bypass (PHP 2026-12-17)', does: 'Escapes a broken gb18030 lead byte the way patched PHP does', def: 'fix', caveat: 'New in 1.9.1. Lab-proven on PHP 5.6/7.0/7.4/8.3/8.4/8.6 against MySQL 8.0 with mysqli, PDO::quote and emulated prepares; mysqlnd only, not libmysqlclient builds; stands aside on patched PHP' },
  { cve: 'CVE-2026-151113', title: 'nested PHP request under mod_php (PHP 2026-12-17)', does: 'Ends the worker before the second request runs (nested_request)', def: 'on', caveat: 'New in 1.10. Apache mod_php only. Lab with harmless requests: a request that starts while another reads its body was stopped on 5.6, 7.4 and 8.3; one caused by an invalid response header on 7.4 and 8.3. The client gets no response. Without the PHP fix, pages that use xbithack with virtual() trip it too; on fixed 8.3.38 they do not' },
  { cve: 'CVE-2026-150630', title: 'aborted include under mod_php (PHP 2026-12-17)', does: 'Ends the worker when a script included with virtual() was aborted (aborted_include)', def: 'on', caveat: 'Partial, new in 1.10. PHP 8.0 and later only, and only virtual(): PHP that the SSI filter includes is not covered. Lab: mod_php 8.3.30 only; on fixed 8.3.38 it does not act' },
  { cve: 'CVE-2026-109619', title: 'request state left half-built by a fatal error', does: 'Ends the worker when PHP runs out of memory or a request fails to start (oom_exit); after other fatal errors only with recycle_on_fatal', def: 'oom_exit on; recycle_on_fatal opt-in', caveat: 'Partial. oom_exit acts on unpatched PHP only. Lab with ordinary errors, not the exploit, on php-fpm and mod_php: running out of memory, and other fatal errors with recycle_on_fatal. Other errors while a request starts are covered by unit tests only. The visitor who hit the error gets no response' },
  { cve: 'CVE-2026-129182', title: 'fatal error while PHP restores its settings, 8.4–8.5', does: 'Recycles the worker after a fatal at that point (recycle_on_fatal)', def: 'opt-in (recycle_on_fatal)', caveat: 'Partial: opt-in. The lab raises the fatal with a test extension instead of the PHP bug; the worker was replaced on php-fpm 8.4.27 and mod_php 8.3.30. Not run on 8.5 or on mod_php 8.4' },
  { cve: 'CVE-2026-129481', title: 'session-shutdown UAF, 8.3–8.5', does: 'Recycles the worker after a shutdown-phase fatal', def: 'opt-in (recycle_on_fatal)', caveat: 'Partial: opt-in; covers 8.3.0–8.3.36 / 8.4.0–8.4.27 / 8.5.0–8.5.12' },
  { cve: 'CVE-2026-129496', title: 'timezone-cache UAF', does: 'Startup posture warning (ini_risk)', def: 'warn', caveat: 'Flagged only, not blocked (narrow timing-dependent UAF)' },
  { cve: 'CVE-2026-129474', title: 'magic-method backtrace UAF, 8.5', does: 'Startup posture warning (ini_risk)', def: 'warn', caveat: 'Flagged only' },
  { cve: 'CVE-2026-129292', title: 'FPM status-page XSS', does: 'Logs requests that plant HTML in the status page', def: 'detect', caveat: 'Detect-only: php-fpm writes the scoreboard before any extension runs, so blocking can\'t un-plant it' },
  { cve: 'CVE-2026-136270', title: 'root through a setuid program, a bug in glibc and not in PHP', does: 'With no_new_privs = true, programs started from PHP web requests cannot gain rights through a setuid or setgid bit', def: 'off (opt-in)', caveat: 'Partial, new in 1.11. Howdah does not fix glibc: install the glibc update first. Tested with a setuid and a setgid copy of id, not with the exploit: php-fpm and php-cgi 5.4/5.6/7.4/8.3/8.6, mod_php 5.6/7.4/8.3, LiteSpeed with lsphp 8.3.36. Not covered: the command line, a script in opcache.preload (except on mod_php, tested on 8.3), and programs started outside PHP. sudo and most local mail programs stop working from PHP. NoNewPrivileges=yes in the php-fpm systemd unit and Docker\'s --security-opt no-new-privileges give the same protection' },
];
const cvesNotCovered = [
  { cve: 'CVE-2026-129538', why: 'php-cgi PATH_INFO: runs before any extension' },
  { cve: 'CVE-2026-129291', why: 'FPM master privilege escalation: post-exploitation' },
  { cve: 'CVE-2026-127960', why: 'folded response headers' },
  { cve: 'CVE-2026-126714', why: 'needs a ZTS build; Howdah is NTS-only' },
  { cve: 'CVE-2026-129501, CVE-2026-129438, CVE-2026-48841', why: 'the 8.4/8.5-only bugs' },
  { cve: 'CVE-2026-128988', why: 'shell escaping with old multibyte charsets. Nothing is stopped. input_encoding (1.10) may log some of the input, but that was not tested' },
  { cve: 'CVE-2026-150691', why: 'Howdah has no check for it' },
];
const esc = (t) => t.replace(/\|/g, '\\|');
const cveMd = [
  '| CVE | What Howdah does | Default | Honest caveat |',
  '|---|---|---|---|',
  ...cves.map((c) => `| **${c.cve}** (${c.title}) | ${esc(c.does)} | ${esc(c.def)} | ${esc(c.caveat)} |`),
].join('\n');
const cveNotMd = cvesNotCovered.map((c) => `- ${c.cve}: ${c.why}`).join('\n');

const data = {
  generated, matrixVersion, source: 'lab/integration/matrix-results.tsv',
  totals: { pass: P, fail: F, skip: S }, corpusFalsePositives: corpusBad,
  rows, notRunMinors, cves, cvesNotCovered,
  runtimeSource: 'lab/integration/runtime-results.tsv', runtimes,
};
mkdirSync(resolve(here, '../src/data'), { recursive: true });
writeFileSync(resolve(here, '../src/data/coverage.json'), JSON.stringify(data, null, 2) + '\n');

// ---- Markdown ----
const shapeCell = (r, shape) => {
  if (!r.version) return 'Not run';
  const ok = SAPIS.filter((s) => r.sapis[s].state === 'pass' && r.sapis[s][shape] === 'PASS').map((s) => SAPI_LABEL[s]);
  return ok.length ? 'Blocked, 403 (' + ok.join(', ') + ')' : 'Not run';
};
const sapiCell = (r, sp) => {
  if (!r.version) return 'not run';
  const s = r.sapis[sp];
  if (s.state === 'pass') return `${s.pass}/${s.total} pass`;
  if (s.state === 'skip') return 'skipped (' + s.note + ')';
  if (s.state === 'fail') return `FAIL (${s.pass}/${s.total})`;
  return 'not run';
};

// --- Layer-1 (1.0) per-rule status, straight from the matrix rows ----------
// For a version + scenario, list the SAPIs whose row has the wanted result.
const sapisWith = (ver, scenario, want = 'PASS') =>
  SAPIS.filter((sp) => cells[ver]?.[sp]?.[scenario]?.result === want).map((sp) => SAPI_LABEL[sp]);
// A cell for a Layer-1 rule scenario: "Enforced (sapi list)" or honest absence.
const ruleCell = (ver, scenario) => {
  if (!ver) return 'Not run';
  const ok = sapisWith(ver, scenario);
  if (ok.length) return 'Enforced (' + ok.join(', ') + ')';
  const anyFail = SAPIS.some((sp) => cells[ver]?.[sp]?.[scenario]?.result === 'FAIL');
  return anyFail ? 'FAIL' : 'Not run';
};
let md = `# Howdah coverage table

> Generated by \`site/scripts/gen-coverage.mjs\` from
> [\`lab/integration/matrix-results.tsv\`](../lab/integration/matrix-results.tsv)
> (matrix run ${generated || 'n/a'}, Howdah ${matrixVersion || 'version not recorded'}). Do not edit by hand: re-run the script. A cell says
> "Blocked" only if the matrix recorded a PASS for that exact version, SAPI and
> scenario. Everything else says "Not run".

## What is claimed

Howdah blocks abusive multipart part/file floods (the PHP2Shell attack
*shape*) before they exhaust memory, and the matrix below shows it on every
PHP version and SAPI that was actually run. That includes end-of-life PHP (the 5.x,
7.x and 8.1 versions in the table) that, according to public reports, will not get
the official fix. 8.2 to 8.5 are not described as end-of-life here.

The matrix ran on Howdah ${matrixVersion || '(version not recorded)'}. Later releases changed the
multipart glue (1.2.1) and the refusal path (1.5.0) and were checked by
narrower runs, not by this matrix: on every pull request, CI runs the
block-shaped and self-test scripts on PHP 5.6, 7.3 and 8.4 (x86_64; tags and
a weekly schedule add 5.4, 7.4 and 8.1) and, non-blocking, on 7.4 and 8.3
(arm64); the 1.5.0 Docker smoke test ran on all twelve Debian images
(Table 5); and \`lab/integration/refusal.sh\` checks the 1.5 refusal on
php-fpm behind nginx and Apache on 5.6, 7.4 and 8.3.

The 1.0 **Layer-1** rules extend this to request *inputs* (variable count, array
nesting depth, key length) and request *headers* (count, size). Tables 3 and 4
report their per-version/SAPI status from the same matrix. Read the per-rule
caveats below: the input/header rules mitigate by **dropping** offending
variables and logging; the input-shape rules refuse before the script runs,
while the request-header rules' 403 is **post-hoc** (set at request shutdown,
after the script) when the script builds \`$_SERVER\` lazily. The refusal
itself (status, body, request id, worker survival) is covered by the
separate refusal-path lab below. php-cgi
argument injection (CVE-2012-1823 / CVE-2024-4577) is refused by the
\`cgi_arg_injection\` check: Howdah cannot undo php-cgi's own argv parse, but it
refuses the request at RINIT, before the script and any injected
\`auto_prepend_file\` run — the code-execution form, not the \`-s\` source dump
php-cgi emits before RINIT (best-effort shape matching; see Table 4 and caveat 7).

## What is NOT claimed

- **Not "blocks CVE-2026-109618 on a stock config".** The test fixtures reproduce
  only the harmless *structure* of a flood (part and field counts and sizes). The
  CVE's \`session.upload_progress\` header-parsing memory path was **not
  reproduced**, so we make no claim about whether the real CVE is contained on
  a default PHP box.
- On a **stock** PHP config, PHP's own \`max_input_vars\` and
  \`max_file_uploads\` already bound the flood shape we built (measured peak about
  33 MB or less). Howdah's value on that shape is strongest where an admin has
  **raised those caps** (undefended peak 127-173 MB for a file flood against a
  128 MB limit; Howdah's defaults fire about 45 times earlier than memory would
  run out), and on **end-of-life PHP** with no official fix.
- Re-verify the exact CVE mechanism against the official advisories
  (GHSA-w8hw-w9fx-j79w, GHSA-6wmf-4rv5-p3rp, php.net).

## Shapes

- **File flood**: very many small file parts. Defense: \`max_files\` (default 200).
- **Field/part flood**: very many form-field parts. Defense: \`max_parts\` (default 2000).

Every shaped request is sent on a **raised-cap config** (the exposed
configuration) so PHP's multipart callback fires on every version.

## Table 1: attack shape by PHP version

| PHP | File flood (\`max_files\`) | Field/part flood (\`max_parts\`) | Status |
|---|---|---|---|
`;
for (const r of rows) {
  let status;
  if (!r.version) status = r.why;
  else {
    status = 'Run on ' + r.tested.map((s) => SAPI_LABEL[s]).join(', ');
    const missing = SAPIS.filter((s) => !r.tested.includes(s));
    if (missing.length) status += '; not validated on ' + missing.map((s) => SAPI_LABEL[s]).join(', ');
  }
  md += `| ${r.version || r.minor} | ${shapeCell(r, 'files')} | ${shapeCell(r, 'fields')} | ${status} |\n`;
}

md += `
## Table 2: test results by SAPI

Each run exercises the multipart scenarios (file flood, field flood, self-test,
upload-progress on/off, detect-mode logs-not-blocks, a critical rule still
blocking in detect), the Layer-1 input/header scenarios (Table 3), and the full
benign corpus (multipart + input-path; must not block). The cell counts every
scenario on that SAPI.

| PHP | cli-server | php-fpm | Apache mod_php |
|---|---|---|---|
`;
for (const r of rows) md += `| ${r.version || r.minor} | ${sapiCell(r, 'cli')} | ${sapiCell(r, 'fpm')} | ${sapiCell(r, 'apache')} |\n`;

md += `
Totals in the matrix file: **${P} PASS / ${F} FAIL / ${S} SKIP**. Failures on the
benign corpus (false positives): **${corpusBad}**.

## Table 3: Layer-1 input-shape & request-header rules (1.0)

"Enforced" means the matrix recorded a block (or, for a Standard rule in detect
mode, a log) with the right rule name on that SAPI. The request-header rule is
driven over **real HTTP headers** on php-fpm and Apache; on the CLI built-in
server it is intentionally not asserted (its \`$_SERVER\` HTTP_* population is
version-dependent), shown as "Not run" there but covered by the other SAPIs.

| PHP | \`max_input_vars\` (var flood) | \`max_input_nesting_depth\` | \`max_request_headers\` |
|---|---|---|---|
`;
for (const r of rows) {
  const v = r.version;
  md += `| ${v || r.minor} | ${ruleCell(v, 'input_vars_flood')} | ${ruleCell(v, 'nesting_depth')} | ${ruleCell(v, 'request_headers_flood')} |\n`;
}

md += `
*Enforcement (since 1.5):* the input-shape rules (\`max_input_vars\`, nesting
depth) **drop** the offending variable(s) (bounding the symbol table — the
actual DoS mitigation), write the event and refuse before the script runs. The
request-header rules drop nothing (Howdah never removes a \`$_SERVER\` entry):
they write the event, and their 403 is post-hoc (set at request shutdown,
after the script) when the script builds \`$_SERVER\` lazily and Layer 2 is not
armed. See caveats 5–7.

## Table 4: known-CVE & DoS coverage

| threat | defense (rule) | status |
|---|---|---|
| **CVE-2023-0662** — too-many-parts memory DoS | \`max_parts\` (2000) | Blocked wherever Table 1's field/part-flood column is green; same scenario, cross-referenced. |
| **Hash-collision / variable flood** (symbol-table DoS) | \`max_input_vars\` (2000) | Variable dropped and logged, refused before the script (since 1.5); Enforced on the SAPIs in Table 3's \`max_input_vars\` column. |
| **Array-nesting DoS** (deep \`a[b][c]…\`) | \`max_input_nesting_depth\` (64) | Variable dropped and logged, refused before the script (since 1.5); Enforced on the SAPIs in Table 3's nesting column. |
| **CVE-2012-1823 / CVE-2024-4577** — php-cgi argument injection | \`cgi_arg_injection\` (Layer 2, default block) | **Request shape refused before the script runs.** php-cgi parses the argv-shaped query string (no literal \`=\`) during its own startup, before any extension loads, and Howdah cannot undo that parse — but it refuses the *request* at the end of RINIT, before the script and any injected \`auto_prepend_file\` compile and run. Lab-verified on the real php-cgi SAPI (and fpm/Apache/CLI) across PHP 5.4-8.5 for the code-execution shapes (\`-d auto_prepend_file=php://input\`, in \`-\`/\`%2d\`/\`%AD\`/\`%C2%AD\` forms, GET and POST): clean 403, app marker unwritten, worker alive. Best-effort shape matching (narrow by design; see [config.md](config.md)). The \`-s\`/\`-i\` source/info-disclosure forms, which php-cgi handles before RINIT, and CVE-2019-11043 (php-fpm) stay out of reach. See caveat 7. |

## Table 5: other SAPIs and runtimes

From [\`lab/integration/runtime-results.tsv\`](../lab/integration/runtime-results.tsv),
one row per run of the named script, **not** from the matrix above. These runs
are one scenario each (the self-test: a marker request, a request one part
over \`max_parts\`, a normal form; the lab rows add the block-shaped script),
not the matrix's 27, so a PASS here says the extension loads and refuses the
over-limit shape on that runtime and nothing more. A FAIL is a run that went
wrong and is why that runtime is not supported.

| Runtime / SAPI | Arch | PHP | Result | Script | What ran |
|---|---|---|---|---|---|
`;
for (const r of runtimes) {
  md += `| ${r.runtime} (\`${r.sapi}\`) | ${r.arch} | ${r.php.join(', ')} | ${r.result === 'PASS' ? 'PASS' : '**FAIL**'} (${r.date}) | \`${r.script}\` | ${r.detail} |\n`;
}
md += `
Not covered by any row: LiteSpeed Enterprise, lsphp other than 8.3 and lsphp
from LiteSpeed's rpm repository, Apache \`mod_php\` with the event or worker
MPM, any ZTS build (see [zts.md](zts.md)), and aarch64 musl (there is no
aarch64 musl build). The Alpine rows first ran a locally-built musl build;
from 1.5.0 the release carries signed musl tarballs and public \`-alpine\`
Docker images for PHP 7.2-8.5 (x86_64).

## Honest caveats

1. **The exact defense is the count and length rules**: \`max_parts\` (2000),
   \`max_files\` (200), \`max_filename_bytes\` (512) and \`max_field_name_bytes\`
   (1024). PHP's multipart callback gives Howdah one event per part with its real
   name and filename, so these are counted exactly.
2. **\`max_part_header_bytes\` and \`max_part_headers\` under-count.** At the glue
   level only the \`Content-Disposition\` name and filename reach the callback, not
   a part's other headers or their raw bytes. Those two limits are a best-effort
   lower bound that backs up, but does not drive, the defense.
3. **Apache mod_php and php-fpm ran on every minor from 5.6 to 8.5.** PHP 5.4
   was run on cli-server only: there is no official 5.4 Docker image for Apache
   and no \`cgi-fcgi\` in the 5.4 lab image for php-fpm (its whole php-fpm column
   is SKIP).
4. **${notRunMinors.length === 1 ? 'One minor was' : `${notRunMinors.length} minors were`} not independently run**: ${notRunMinors.join(', ')}. Howdah's
   PHP bindings are per generation (php5, php7, php8) and ${notRunMinors.length === 1 ? 'it repeats' : 'each of these repeats'} a
   generation that did pass, but that is an expectation, not a test result, and
   is **not claimed as passing**. ${notRunMinors.length === 1 ? 'It has' : 'They have'} no lab base image yet.
5. **The input-shape rules refuse before the script; the request-header
   rules' 403 is post-hoc.** The input-shape rules **drop** the offending
   variable(s) (bounding the symbol table) and write the event; the
   request-header rules drop nothing (a \`$_SERVER\` entry is never removed) and
   write the event. \`$_GET\`, \`$_POST\` and \`$_COOKIE\` are built during request
   startup on every SAPI, so a block they latch is refused at the end of
   Howdah's RINIT, before the script (the refusal-path lab asserts the 403,
   the body and that the script did not run). \`$_SERVER\` is built lazily by
   default, so a header-count block is usually first seen while the script
   runs and its 403 is set at request shutdown, *after* the script may have
   produced output. The matrix asserts the **log line** for these rules, not
   the HTTP code, and records the observed code in the detail.
6. **Request-header counting depends on \`$_SERVER\` being materialized.** With
   PHP's \`auto_globals_jit=On\` (the default), the HTTP_* server vars our chained
   \`input_filter\` counts are built only when the application accesses
   \`$_SERVER\` — which every real framework does, and the lab app does so
   explicitly. An app that never touches \`$_SERVER\` on a JIT-globals SAPI can
   leave the header limit unexercised. The limit is counted exactly once the
   vars exist. With Layer 2 armed, Howdah builds \`$_SERVER\` at RINIT itself,
   which also makes the header rules pre-execution on that install.
7. **CVE-2012-1823 / CVE-2024-4577 (php-cgi argument injection): the request
   shape is refused before the script runs; the SAPI's own argv parse is not
   undone.** php-cgi consumes an argv-shaped query string (no literal \`=\`)
   during its **own startup — before any PHP extension, module or request
   (RINIT) hook loads** — so Howdah cannot stop php-cgi from parsing the
   options. It can and does refuse the *request* at the end of RINIT, before the
   script and any injected \`auto_prepend_file\` compile and run, through the
   \`cgi_arg_injection\` Layer 2 check (on and blocking by default, independent
   of mode). Lab testing on the real php-cgi SAPI (and fpm/Apache/CLI) across
   PHP 5.4-8.5 shows the code-execution shapes (\`-d auto_prepend_file=php://input\`,
   in \`-\`/\`%2d\`/\`%AD\`/\`%C2%AD\` forms, GET and POST) refused with a clean
   403, the app marker unwritten and the worker alive. It is best-effort shape
   matching (narrow by design to keep benign \`=\`-less queries clean; see
   docs/config.md). It does **not** catch the \`-s\`/\`-i\` source/info-disclosure
   forms under php-cgi, which that SAPI handles inside its own startup before
   RINIT fires (RINIT ran for a benign \`?x=1\` but not for \`?-s\`), and does not
   cover CVE-2019-11043 (php-fpm); a web-server or front-proxy rule (or a patched
   php-cgi) is still worth keeping as defence in depth.
8. **Platforms: Linux x86_64 and aarch64, NTS builds only.** Release tarballs
   are built on a glibc-2.17 baseline for both architectures. x86_64 covers all
   14 PHP minors (5.4 to 8.5). aarch64 builds every minor from PHP source on
   native arm64 CI runners (Remi has no aarch64 EL7 packages); PHP 5.4's 2008
   \`config.guess\` cannot identify an aarch64 host, so the build passes an
   explicit \`--build\` triple (releases before 1.3.0 shipped no 5.4 arm64
   tarball for that reason). The release assets are the definitive per-arch
   list. The core is arch-agnostic pure Rust. Every matrix result in the
   tables above was recorded on x86_64; the scenario matrix has not been run
   on arm64. On arm64 only the lab's block-shaped and self-test scripts have
   run, for 7.4 and 8.3, under QEMU and on native arm64 CI runners (Table 5;
   the non-blocking \`lab-aarch64\` job runs them on every pull request).
   A musl (Alpine) build exists for x86_64 only, from the release after 1.4.0.
   ZTS PHP has no build: [zts.md](zts.md).

## Reproduce

\`\`\`
lab/integration/matrix.sh 5.4 5.6 7.3 7.4 8.1 8.4     # cli + fpm
SAPIS=apache APPEND=1 lab/integration/matrix.sh 7.4 8.1  # append Apache mod_php
node site/scripts/gen-coverage.mjs                       # regenerate this file
\`\`\`

Memory measurements and the reasoning behind the default limits are in
[\`docs/coverage-data.md\`](coverage-data.md).

## Layer 2 (input inspection)

Layer 2 **detects and logs** SQLi, path-traversal and command-injection
*shapes* in GET/POST/cookie/path values; it does **not** block by default and
is best-effort, so it can be bypassed. Lab-verified end to end (GET and POST only) on PHP 8.3 and
7.4 (cli-server); the scanners are version-independent, so matching should be the
same on 5.4-8.5. Details: [coverage-data.md](coverage-data.md#howdah-10-layer-2-input-inspection-coverage-data-task-8). It is not part of the
tables above.

When a class is **armed** (\`[inspect] mode = "block"\` or a \`rule_modes\`
entry), the request is refused **before the script runs**: GET, POST and
cookie values are scanned while PHP builds the superglobals at request
startup, and Howdah builds \`$_SERVER\` at RINIT so the request path
(\`REQUEST_URI\`, \`PATH_INFO\`) is scanned there too. Header values are not a
Layer 2 input; the forced \`$_SERVER\` also moves the Layer 1 header count and
size limits in front of the script. The refusal-path lab (next section)
asserts, for a SQLi-, traversal- and command-injection-shaped \`q\` in GET, POST
and a cookie, and for a traversal shape in the raw request path, that the
answer is 403 with the Howdah body and that the script's side effect (a marker
file) did not happen, on PHP 5.6, 7.4 and 8.3 under php-fpm behind nginx and
under Apache mod_php prefork. Not claimed: other minors (expected to match by
generation, not run), php-cgi, header values, a raw body read through
\`php://input\`, variables past PHP's \`max_input_vars\`, and a superglobal PHP
never builds (\`variables_order\` without \`G\`/\`P\`/\`C\`,
\`enable_post_data_reading = Off\`).

**php-cgi argument injection (default block).** Beside the three log-first
classes, Layer 2 refuses &mdash; by default, independent of \`inspect.mode\` and
\`howdah.mode\` &mdash; a query string that carries no literal \`=\` and parses as
php-cgi command-line options (\`?-d+allow_url_include%3d1+-d+auto_prepend_file%3dphp://input\`,
and the soft-hyphen \`%AD\` form of CVE-2024-4577), the precondition for
CVE-2012-1823 / CVE-2024-4577. Rule \`cgi_arg_injection\`; \`inspect.cgi_arg =
"detect"\` logs instead and \`"off"\` disables; the query string is never logged.
Verified by \`lab/integration/cgi_arg.sh\` on PHP 5.4-8.5: malicious query
strings refused with a clean 403 and the worker surviving, 0 of 57 benign query
strings blocked on each version. (Howdah runs inside PHP, so it cannot stop the
php-cgi SAPI parsing argv before any extension loads &mdash; this catches the
shape in the query string PHP hands the application.)

## Refusal path (worker survival)

Releases up to 1.4.0 refused a request by unwinding (\`zend_bailout\`) out of
PHP's request startup. Under php-fpm that made the worker exit with code 70
(FPM respawned it per blocked request), nginx logged \`readv() failed (104:
Connection reset by peer)\`, the body with the request id was lost, and
\`howdah-check web\` reported "refused (HTTP 403) but not by Howdah". The matrix
above never saw it because it drives php-fpm with \`cgi-fcgi\` and reads only
the \`Status:\` header. The refusal is now delivered at the end of Howdah's
RINIT with the script kept from compiling; no longjmp. Design note:
\`docs/superpowers/specs/2026-10-24-howdah-refusal-path-design.md\`.

\`lab/integration/refusal.sh\` runs php-fpm with one static worker behind a real
nginx (a sidecar container sharing its network namespace) and Apache mod_php
prefork, and checks for every refusal: HTTP 403/413, the "Howdah blocked" body
with \`request_id\`, the script's marker file absent, the php-fpm worker pid
unchanged, no \`exited with code\` / \`exited on signal\` in the php-fpm log, no
\`readv()\`/\`Connection reset\` in nginx's error log, and \`tools/howdah-check web\`
through nginx reporting BLOCKED.

| scenario | php-fpm + nginx (5.6, 7.4, 8.3) | php-fpm via cgi-fcgi (7.4, 8.3) | Apache mod_php prefork (5.6, 7.4, 8.3) |
|---|---|---|---|
| Layer 1 multipart flood (\`max_parts\`), twice on one worker | refused before the script, worker alive | refused, worker alive | refused before the script, no child exit |
| the same flood under \`output_handler = ob_gzhandler\` | refused, no "headers already sent" warning | not run | not run |
| Layer 1 \`max_input_vars\` flood | refused before the script | not run | refused before the script |
| Layer 1 header flood (\`max_request_headers = 5\`) with Layer 2 armed | refused before the script (\`$_SERVER\` forced at RINIT) | not run | refused before the script |
| the same header flood, Layer 2 not armed, app never reads \`$_SERVER\` | 200, no event (limit unexercised: documented caveat 6) | not run | not run |
| armed Layer 2: SQLi in GET, POST, cookie; traversal; command injection | refused before the script | not run | refused before the script |
| armed Layer 2: traversal shape in the raw request path (\`REQUEST_URI\`) | refused before the script | not run | refused before the script |
| Layer 2 default (detect) | logged, script ran | not run | logged, script ran |
| Layer 4 \`deny_exec_dirs\` on the requested script | refused before the script, worker alive | not run | refused before the script |
| Layer 4 \`deny_exec_dirs\` on a CLI main script | "Howdah blocked" on stdout, script not run (CLI, not fpm) | n/a | n/a |
| armed Layer 3 \`command_exec\` sink | call returns false, script continues, worker alive | not run | not run |
| \`howdah-check web\` through the front | BLOCKED with request id | n/a | BLOCKED with request id |

Run on 2026-10-24: 116 checks passed, 0 failed, 1 skipped (no \`cgi-fcgi\` in
the 5.6 image; the nginx path covers php-fpm there). nginx's error log is
checked after every scenario, not only after the floods. The refused CLI main
script exits 0 on all three minors (see \`docs/config.md\`, "Enforcement timing"). The same lab against the
1.4.0 tree reproduces the bug on 8.3: five \`child N exited with code 70\`
lines, four nginx \`readv() failed (104)\` lines, an empty body on the Layer 4
refusal, and "refused (HTTP 403) but not by Howdah" from \`howdah-check web\`.
Not claimed: php-cgi (same startup code as php-fpm, not run), the CLI server
(covered by the other labs, which still pass), other minors.

## Layer 3 (sink hardening, 1.3 additions)

Layer 3 guards dangerous PHP functions. It detects and logs by default and does
not block unless a sink is explicitly armed &mdash; with default-on exceptions:
the include/open wrapper firewall (here) and \`xxe\` (legacy-sinks table below).
1.3 adds the \`phar\` and \`ssrf\` sinks (both **off by default**, armed only by
an explicit per-sink mode) and makes \`include\`/\`eval\` **active on PHP 5.x**;
later additions are the include/open wrapper firewall (default **block**) and
three opt-in \`[sinks.ssrf]\` hardening knobs (\`rebind\`/\`scheme\`/\`redirect\`).
These results come from \`lab/integration/sinks_fastfollow.sh\` and \`wrapper.sh\`,
not from the matrix tables above.

| sink / mechanism | PHP 5.4-5.6 | PHP 7.0-7.4 | PHP 8.0-8.5 |
|---|---|---|---|
| \`phar://\` (wrapper proxy; off by default) | detect/deny + **deserialization** | detect/deny + **deserialization** | detect/deny **only**; no deserialization claim |
| include/open wrapper firewall (\`include_wrapper\`/\`file_open\`; **block by default**) | blocks \`php://filter\`/\`data:\`/\`expect:\`/remote includes + \`/proc\`/session/log poison (warm-opcache caveat) | blocks (same) | blocks (same) |
| SSRF range check (function swap + curl handle map; off by default) | yes, opt-in | yes, opt-in | yes, opt-in |
| SSRF \`rebind\`/\`scheme\`/\`redirect\` hardening (opt-in) | \`scheme\`/\`redirect\` yes; \`rebind\` after-the-fact only (5.4 has no \`CURLOPT_RESOLVE\`) | pinned | pinned |
| \`include\` / \`eval\` | **now active** (include: opcache caveat; eval: full) | active | active |

Verified on PHP 5.4, 5.6, 7.4, 8.3 and 8.5 (\`phar\`, \`include\`/\`eval\`); the
wrapper firewall (\`wrapper.sh\`) and the SSRF hardening knobs
(\`sinks_fastfollow.sh\`) on PHP 5.4, 5.6, 7.0, 7.4, 8.0, 8.1, 8.3 and 8.5. Other
minors build and are expected to work but are **not independently verified**.
The SSRF knobs are best-effort and leave documented gaps
(\`file_get_contents\`/\`get_headers\` rebinding, \`curl_multi_*\`, a proxy, and
PHP 5.4 which cannot pin); see
[configuration](/docs/configuration/#layer-3-sinks). A debug-build leak review
is still pending.

### Input-to-sink correlation (\`input_reaches_sink\`)

A request value of 8 or more bytes that reaches a command, code or include
sink **verbatim**, in a position where it acts as command or code, is logged
(\`[sinks.input_correlation] mode\`, default \`detect\`; \`block\` refuses the
call). Values come from GET, POST and cookies, from the string values of a
JSON body, from the raw body as a whole, and from request headers. The value
is compared in memory and never logged. From \`lab/integration/input_sink.sh\`
and \`lab/integration/correlation_sources.sh\`.

| sink class | PHP 5.x | PHP 7.x | PHP 8.x |
|---|---|---|---|
| command (\`system\`, \`exec\`, \`shell_exec\`, \`passthru\`, \`popen\`, \`proc_open\`) | detect + block | detect + block | detect + block |
| code: \`eval\` | detect + block | detect + block | detect + block |
| code: string \`assert\`, \`create_function\` | detect + block | detect + block | **not covered** (not code sinks on 8.0+) |
| \`include\` / \`require\` (whole argument only) | detect + block | detect + block | detect + block |
| \`unserialize\` (whole argument, value holds a serialized object) | detect + block | detect + block | detect + block |
| outbound call (\`file_get_contents\`, \`fopen\`, \`get_headers\`, \`fsockopen\`, \`pfsockopen\`, \`stream_socket_client\`, \`curl_exec\`): whole URL or host; opt-in with \`outbound_url = true\` | detect only | detect only | detect only |

Verified on PHP 5.6, 7.4 and 8.3 (the body, JSON, header, \`unserialize\` and
outbound-call rows also on 5.4, and on 5.6 and 8.3 with php-fpm behind nginx), with a
benign-corpus false-positive gate (the
request corpora and a benign JSON corpus replayed against an application that
reaches every correlated
sink; \`escapeshellarg\`, \`var_export\`, template-name and plain-word shapes).
Other minors build and are expected to work but are **not independently
verified**. Limitations, stated plainly:

- **Transformed input is not seen** (decoded, trimmed, escaped, concatenated
  after a change): only a byte-for-byte copy of the value matches.
- **A POST body is known before the script; a PUT or PATCH body only once the
  script reads \`php://input\`.** Headers are seen only when PHP builds
  \`$_SERVER\` (not through \`getallheaders()\` alone). Not seen: XML bodies
  other than as the raw body, file contents, the URL path. Only string
  arguments.
- Values under 8 bytes (\`min_value_bytes\`) are not remembered. At most 128
  values per request are, by their first 128 bytes; past that a keyed random
  sample is kept, so padding one source lowers the chance of detection (to
  about 6% at worst for GET/POST, about 0.5% for a 256 KiB JSON body) but
  cannot make a miss certain, and cannot displace another source.
- Outbound calls are logged and never refused.
- A value inside a longer argument counts only when it carries shell or PHP
  syntax and is not inert inside a single-quoted literal; option injection
  without metacharacters is missed. Include matches are whole-argument only.

### SQL injection at the final query (\`sql_injection_at_query\`)

A request value of 8 or more bytes that is in the text of a database query
**verbatim and changes the query's structure** (it ends the string literal it
was put in, or adds tokens where one value was meant) is logged
(\`[sinks.sql_query] mode\`, default \`detect\`; \`block\` refuses the call before
the database sees it). A value that stays inside its literal, one number, one
word or a plain list is not an event; bound parameters are never query text.
The query and the value are compared in memory and never logged. From
\`lab/integration/sql_query.sh\`, against a throwaway SQLite database.

| calls | PHP 5.x | PHP 7.x | PHP 8.x |
|---|---|---|---|
| \`PDO::query\`, \`exec\`, \`prepare\` (and subclasses; \`Pdo\\Sqlite\` on 8.4+) through \`pdo_sqlite\` | detect + block | detect + block | detect + block |
| \`SQLite3::query\`, \`exec\`, \`prepare\`, \`querySingle\` | detect + block | detect + block | detect + block |
| \`mysqli_query\`, \`real_query\`, \`multi_query\`, \`prepare\`, \`execute_query\` (8.2+) and the \`mysqli\` methods | detect + block (live MariaDB) | detect + block (live MariaDB) | detect + block (live MariaDB) |
| \`mysqli_stmt_prepare\`, \`mysqli_stmt::prepare\` | detect + block (live MariaDB) | detect + block (live MariaDB) | detect + block (live MariaDB) |
| \`mysql_query\` (\`mysql_unbuffered_query\`, \`mysql_db_query\`: hooked, **not exercised**) | detect + block (live MariaDB) | **not covered** (removed in 7.0) | **not covered** |
| \`pg_query\`, \`pg_query_params\`, \`pg_prepare\` | hooked, **not exercised** | hooked, **not exercised** | hooked, **not exercised** |
| PDO through \`pdo_mysql\` | detect + block (live MariaDB) | detect + block (live MariaDB) | detect + block (live MariaDB) |
| PDO through \`pdo_pgsql\` | same hook as \`pdo_sqlite\`, driver **not exercised** | same hook, **not exercised** | same hook, **not exercised** |

Verified on PHP 5.6, 7.4, 8.3, 8.4 and 8.6 (cli-server; PDO and SQLite3 rows),
with a benign-query false-positive gate at two levels: a corpus of
application-shaped queries in the core's tests, and the request corpora
replayed against an application that puts every request value into queries
the correct way (escaped, cast, whitelisted, bound). Both must write no
event. The mysqli, \`mysql_query\` and \`pdo_mysql\` rows were run on 5.6, 7.4,
8.3 and 8.4 against a live MariaDB 10.11 server
(\`lab/integration/sql_mariadb.sh\`; \`mysql_query\` on 5.6 only): in detect the
query runs and one event is written, escaped, cast and bound values write
none, and in block a refused \`UPDATE\` changes no row. MySQL itself, MariaDB
11 and PostgreSQL were **not** run. PHP 5.4's lab image has no
database extension: there the rule arms, hooks nothing, and requests are
served. Other minors build and are expected to work but are **not
independently verified**. Limitations, stated plainly:

- **Transformed and second-order input is not seen**: only a byte-for-byte
  copy of a value of this request (whitespace around it aside) matches.
- Values under 8 bytes (\`min_value_bytes\`) are not remembered, so \`1 or 1\` is
  missed. The table is the one \`input_reaches_sink\` uses (128 values, a keyed
  sample past that).
- **One word, or a plain comma-separated list, is never an event**, because
  that is what a sort column and an \`IN (...)\` list look like. A value that is
  exactly one column name where a number was meant is missed.
- A value that ends exactly on its own quote, and a value that stays inside
  its literal (\`LIKE\` wildcards), are not events.
- PostgreSQL dollar-quoting, nested comments and multi-byte connection
  character sets are not modelled. \`pg_send_query\`, \`odbc_*\`, \`sqlsrv_*\`,
  \`oci_*\` and pure-PHP database clients are not watched. A subclass loaded by
  \`opcache.preload\` is not covered.
- A fixed query fragment that happens to equal a request value and is more
  than a plain list is an event. That is why the default is \`detect\`.

### Legacy-era sinks (1.5 additions)

Seven cheaper sinks for functions and behaviours that mostly matter on the PHP
5.x/7.x third of the web; each is a no-op where the function no longer exists.
All but \`xml\` inherit \`sinks.mode\` (log by default, block only when armed);
\`xml\` is enforced by default (below). None logs the argument. From
\`lab/integration/legacy_sinks.sh\`.

| sink (rule) | PHP 5.x | PHP 7.x | PHP 8.x |
|---|---|---|---|
| \`mail\` (\`mail_injection\`) | detect + block | detect + block | detect + block |
| \`preg_eval\` (\`preg_eval\`) | detect + block | **not covered** (/e removed in 7.0) | **not covered** |
| \`create_function\` (\`create_function\`) | detect + block | detect + block | **not covered** (removed in 8.0) |
| \`assert\` (\`assert_string\`) | detect + block | detect + block | **not covered** (8.0 stopped evaluating strings) |
| \`callback\` (\`dangerous_callback\`) | detect + block | detect + block | detect + block |
| \`xml\` (\`xxe\`) | **block by default** | **block by default** | **block by default** |
| \`tls\` (\`tls_verify\`) | detect only | detect only | detect only |

Verified on PHP 5.4, 5.6, 7.4 and 8.3 (\`xml\`: every minor from 5.4 to 8.5 except 5.5, which has no lab
image, with a benign-corpus false-positive gate). Limitations, stated plainly:

- **\`preg_eval\`, \`create_function\` and string \`assert\` fire nothing** on the
  PHP versions where the function or modifier is gone (7.0+ for \`/e\`, 8.0+ for
  \`create_function\` and string \`assert\`). The \`Layer-3 legacy sinks\` row of
  \`php --ri howdah\` names what installed on a given PHP.
- **The \`callback\` sink matches a string callback name only.** An array,
  closure, first-class callable or variable function callback is not matched,
  and a callback reached through a function Howdah does not hook is not seen.
  **On PHP 7.0+ a literal, unqualified \`call_user_func\` /
  \`call_user_func_array\` in the global namespace is compiled to
  \`ZEND_INIT_USER_CALL\` and never calls the function, so that shape is not
  seen there** (a namespaced or dynamic call, and the other hooked functions,
  are); PHP 5.x sees every form. Pinned per version by the lab.
- **The \`xml\` sink (\`xxe\`) is flag-aware and enforced by default.** It reads
  the libxml options argument of \`simplexml_load_string\`, \`new SimpleXMLElement\`,
  \`DOMDocument::loadXML\`, \`XMLReader::XML\` (and \`Dom\\XMLDocument::createFromString\`
  on 8.4+) and acts only when a dangerous flag (\`LIBXML_NOENT\`, \`DTDLOAD\`,
  \`DTDATTR\`, \`DTDVALID\`) coincides with an external entity (\`<!ENTITY ...
  SYSTEM|PUBLIC>\`) or a nested-entity expansion bomb in the string being
  parsed; it then removes the flags and the parse continues (logged as
  \`block\`). It refuses the call only on libxml older than 2.9.0, which
  resolves entities whatever the flags say. A bare DOCTYPE, an external DTD
  reference (SAML, SVG, XHTML, Office XML) and an external entity with no
  dangerous flag are never blocked. It sees through the usual disguises (a
  \`>\` in the DOCTYPE literal, a parameter entity that declares the entity,
  UTF-16/32 documents) and reports what it cannot read (UTF-7 or EBCDIC text,
  a prolog padded past 1 MiB). The by-path readers (\`simplexml_load_file\`, \`DOMDocument::load\`,
  \`XMLReader::open\`, \`SimpleXMLElement\` with \`$dataIsURL\`), \`simplexml_import_dom\`,
  ext/xml (\`xml_parse\`) and \`DOMDocument::loadHTML\` are not hooked.
  \`[sinks.xml] external_entities = "deny"\` is a libxml-level toggle (off by
  default) that also disables loading documents by path through libxml.
- **\`tls\` cannot block in this release** (detect only): a block mode is logged,
  the call proceeds. Only the option name is logged, never the URL.
- **\`mail\`** matches the one-string first/4th/5th arguments only; an array of
  headers (PHP 7.2+) is left to PHP, and extra \`Bcc:\`-style headers that look
  like headers are not flagged.

Limitations, stated plainly:

- **phar on 8.x is detection and denial, not deserialization coverage.** On
  5.x/7.x the claim is phar metadata deserialization via the stream wrapper
  (filesystem functions and \`include\`).
- **The direct Phar API is a gap:** \`new Phar\`, \`PharData\`, \`Phar::loadPhar\`,
  \`Phar::mapPhar\` and \`Phar::getMetadata\` unserialize before any wrapper
  operation. \`stream_wrapper_unregister\` then \`stream_wrapper_restore\` of
  \`phar\` is untested; another extension re-registering \`phar\`, or a static phar
  build, fails open.
- **SSRF is best-effort, resolve-at-check-time detection, not a connection-time
  boundary.** Bypasses: DNS rebinding, redirects to a new host, \`curl_multi_*\`,
  \`CURLOPT_RESOLVE\`/\`CONNECT_TO\`, and a non-string or absent \`CURLOPT_URL\`.
- **Not hooked:** \`copy\`, \`file\`, \`readfile\`, \`SoapClient\`,
  \`DOMDocument::load*\`, \`simplexml_load_file\`.
- A blocked \`fsockopen\`/\`stream_socket_client\` leaves \`$errno\`/\`$errstr\` unset;
  a blocked \`curl_exec\` returns false with \`curl_errno\` 0.
- Enabling SSRF adds a \`getaddrinfo\` per distinct outbound host with **no
  timeout**. More than 32 resolved addresses are capped; a host over 256 bytes
  is treated as suspicious.
- **PHP 5.x \`include\` is checked at compile time only:** a file served from a
  **warm opcache** is not re-inspected. \`eval\` is never cached and is fully
  covered. On 7.0+ the default opcode handler is not affected by opcache; with
  \`[sinks] hook = "compile"\` the 5.x caveat applies there too.
- **OPcache JIT (PHP 8.0+).** PHP turns its JIT off while any user opcode
  handler is installed, and one of the two include/eval mechanisms is one.
  Nothing is installed unless the \`eval\` sink is on, the \`include\` sink has
  \`allow_paths\`, or \`[behavior] deny_exec_dirs\` is set. The default
  \`[sinks] hook = "auto"\` uses the compile pointer when only \`eval\` needs the
  hook (the shipped default), so **a default install keeps the JIT on**; it
  uses the opcode handler when \`include\` has \`allow_paths\` or
  \`deny_exec_dirs\` is set (where warm-opcache includes matter), and
  \`hook = "compile"\` keeps the JIT on even then. \`lab/integration/jit.sh\`
  asserts \`opcache_get_status()['jit']['on']\` in each state on PHP 8.1 and
  8.3 (default config: on, with eval detect still logging; include
  \`allow_paths\`: off; \`hook = "compile"\`: on) and shows the warm-opcache
  caveat (two includes of one file: two events in \`opcode\` mode, one in
  \`compile\` mode); compile-mode include/eval behaviour is also checked on 7.4
  and 5.6.

## Layer 4 (after-breach behaviour, 1.4 additions)

Layer 4 watches what PHP does once something has gone wrong. Four allowlist
facets log by default and need their lists set (\`deny_exec_dirs\` ->
\`upload_exec\`, \`allow_exec_binaries\` -> \`unexpected_binary\`,
\`allow_egress_hosts\` -> \`unexpected_egress\`, \`deny_php_writes\` ->
\`php_write\`); \`behavior.mode\` is independent of \`howdah.mode\`. Three file
guards sit beside them with their own mode and need no list: two block by
default, one is opt-in. From \`lab/integration/behavior.sh\` (the facets) and
\`lab/integration/file_guard.sh\` (the guards).

| guard (rule) | default | what it refuses | PHP |
|---|---|---|---|
| delete guard (\`file_delete\`) | **block** | \`unlink\`/\`rmdir\`/\`rename\`-away of \`wp-config.php\`, \`.env\`, key material, or a \`..\` traversal into a system directory | 5.4-8.5 |
| upload-write guard (\`php_write\`, upload tier) | **block** | \`move_uploaded_file\` into a PHP-executable or handler-config name (\`.php\`, \`.phtml\`, \`.phar\`, \`.htaccess\`, \`.user.ini\`, \`web.config\`, ...) | 5.4-8.5 |
| secret-read guard (\`secret_read\`) | off (opt-in) | reads of \`.env\`, \`wp-config.php\`, key and system-account files | 5.4-8.5 |

Verified on PHP 5.4, 5.6, 7.0, 7.4, 8.0, 8.1, 8.3 and 8.5 with a benign-corpus
false-positive gate (zero benign blocks per version). A blocked call returns
\`false\` and the script continues; only a path *category* is logged, never the
target path. The guards do not catch symlink tricks, a \`Stringable\` passed to
\`unlink\`, \`SplFileObject\`/\`ZipArchive\` writes, or a double extension
(\`shell.php.jpg\`); plain in-app \`.php\`/\`.htaccess\` writes are left to the
opt-in \`deny_php_writes\` tier so Blade/Twig/WordPress are not false positives.

**Risky environment variables (1.11, log only by default).** \`risky_env\` logs PHP code
that sets \`LD_PRELOAD\`, \`LD_AUDIT\`, \`GCONV_PATH\`, \`OUTPUT_CHARSET\`, \`GLIBC_TUNABLES\`,
\`LOCPATH\` or \`BASH_ENV\` with \`putenv()\`, the \`env\` argument of \`proc_open()\` or a
command; never the value. \`block\` refuses the call but can be bypassed: only the first
8192 bytes of a command and the first 1024 \`env\` entries are read, and a script that sets
the variable itself, \`pcntl_exec\`, FFI and native code are not covered. \`LD_LIBRARY_PATH\`
is not reported. From \`lab/integration/risky_env.sh\` on php-fpm 5.4 to 8.6 and mod_php 5.6,
7.4 and 8.3. On PHP 8.3, WordPress 7.2, a Laravel 13 application with Symfony Process and a
gettext page gave no line.

**Worker recycle after a poisoning-class fatal (opt-in).** On an engine without
the 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 out-of-memory fix, a bailout fatal can
leave request state half-built for the *next* request to read
(CVE-2026-109619). The opt-in \`recycle_on_fatal\` facet (rule \`fatal_recycle\`,
off / observe / enforce) ends the worker after such a fatal so it never serves
another request on that state; the 1.6 out-of-memory backstop already
\`_exit\`s the worker on an out-of-memory fatal (CVE-2026-109618). From
\`lab/integration/recycle.sh\` on PHP 5.4-8.5. On every supported web SAPI the
worker takes the immediate exit (the 500 is not flushed before teardown there
anyway), so the producing request's response is dropped; the next-request
window is closed either way. It stays armed on engines with that fix, because
8.3.36, 8.4.27 and 8.5.12 still have CVE-2026-129481.

## PHP CVEs of November and December 2026 (1.7.1 to 1.11)

1.7.1 answered the PHP security release of 2026-11-19; 1.9.1 and 1.10 add
CVEs from the release of 2026-12-17. The last row, added in 1.11, is a bug in glibc and
not in PHP. Each row says
what Howdah does, its shipped default and the honest caveat; none is stronger
than its caveat. For the rows marked "new in 1.10" or "new in 1.11", the PHP
versions named are the ones run in the lab. The labs use harmless input, not working exploits. Howdah does not fix
PHP: install the PHP update when you can. PHP 8.6 is a new supported version: it is built NTS from
source (the official php:8.6 image is ZTS and Howdah is NTS-only).

${cveMd}

**Not covered:**

${cveNotMd}

**Native code.** If an attacker gets native code to run inside the PHP process,
that code can go around every hook Howdah has. Howdah does not make PHP
memory-safe. Limit that case from outside PHP, for example with seccomp or
AppArmor/SELinux.

**Input encoding (1.10, log only).** \`input_encoding\` logs request text that is not
valid in the site's charset. It stops nothing, so no row above counts on it. From
\`lab/integration/input_encoding.sh\` on PHP 5.4, 5.6, 7.4, 8.3 and 8.6 (php-fpm
and CLI server); there are no false-positive figures from real sites yet.

## Performance and the OPcache JIT

Measured request latency with and without Howdah, the OPcache JIT result and
what Layer 2 flags of the GoTestWAF corpus are in
[docs/performance.md](performance.md) (on the site: /docs/performance/).

- The published JIT run (\`lab/bench/jit.sh\`, Howdah 1.3.0 at commit
  \`2e3109e\`, before [#42](https://github.com/howdah/howdah/pull/42))
  measured \`opcache_get_status()['jit']['on']\` false with Howdah loaded on
  PHP 8.1, 8.3 and 8.5 (CLI and php-fpm, \`opcache.jit=tracing\`), with PHP's
  startup warning "JIT is incompatible with third party extensions that setup
  user opcode handlers. JIT disabled."; the integration suite passed the same
  scenarios with the JIT configured only because the JIT was off. The current
  behaviour is the OPcache JIT item above (#42); \`lab/bench/jit.sh\` has **not**
  been re-run against it yet.
`;
// The Layer 2 section above was first added to docs/coverage.md by hand (PR
// #18) without this generator knowing about it; it lives here now so a
// regeneration keeps it.
writeFileSync(resolve(repo, 'docs/coverage.md'), md);
console.log(`coverage: ${rows.length} rows, ${P} pass / ${F} fail / ${S} skip; not-run minors: ${notRunMinors.join(',')}`);
