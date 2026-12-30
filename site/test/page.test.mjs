// Build-output checks for the config editor page. Runs `astro build` once
// unless dist/config/index.html is newer than the page source.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { ensureBuilt, site } from './build-site.mjs';

const out = resolve(site, 'dist/config/index.html');
// Every source whose change must trigger a rebuild before these checks run.
const srcs = [
  'src/pages/config.astro',
  'src/pages/index.astro',
  'src/lib/site.ts',
  'src/components/Nav.astro',
  'src/components/Footer.astro',
  'config-editor/schema.js',
  'config-editor/editor.js',
].map((p) => resolve(site, p));

ensureBuilt(out, srcs);
const html = existsSync(out) ? readFileSync(out, 'utf8') : '';

test('the config page is built', () => {
  assert.ok(existsSync(out), 'dist/config/index.html missing');
});

test('server-rendered defaults are present for no-JS readers', () => {
  assert.match(html, /mode = (&quot;|")detect(&quot;|")/);
  assert.ok(html.includes('extension=howdah.so'));
  assert.ok((html.match(/<fieldset/g) || []).length >= 4, 'fieldsets');
});

test('every key of the editor schema has a control on the page', () => {
  const require = createRequire(import.meta.url);
  const { SCHEMA } = require('../config-editor/schema.js');
  const names = [
    ...SCHEMA.top.map((k) => k.key),
    ...SCHEMA.sections.filter((s) => s.id !== 'rules').flatMap((s) => s.keys.map((k) => s.id + '.' + k.key)),
  ];
  for (const n of ['nested_request', 'aborted_include', 'body_gate.mode', 'body_gate.multipart_paths', 'inspect.encoding', 'inspect.charset', 'no_new_privs', 'behavior.risky_env']) {
    assert.ok(names.includes(n), n + ' is not in the schema');
  }
  for (const n of names) assert.ok(html.includes('name="' + n + '"'), n + ' has no control');
});

test('the docs, configuration and install pages link to the editor', () => {
  for (const p of ['docs/configuration/index.html', 'docs/index.html', 'install/index.html']) {
    const f = resolve(site, 'dist', p);
    assert.ok(existsSync(f), p + ' missing');
    assert.ok(readFileSync(f, 'utf8').includes('href="/config/"'), p + ' has no link to /config/');
  }
});

test('the editor is reachable from the primary nav, the footer and the home page', () => {
  const home = readFileSync(resolve(site, 'dist/index.html'), 'utf8');
  const nav = home.match(/<nav aria-label="Primary">[\s\S]*?<\/nav>/)?.[0] ?? '';
  assert.ok(nav.includes('href="/config/"'), 'primary nav has no /config/ entry');
  const footer = home.match(/<footer[\s\S]*<\/footer>/)?.[0] ?? '';
  assert.ok(footer.includes('href="/config/"'), 'footer has no /config/ entry');
  const body = home.replace(nav, '').replace(footer, '');
  assert.ok(body.includes('href="/config/"'), 'home page body has no /config/ link');
  // The nav entry is marked current on the editor page itself.
  assert.match(html, /<a href="\/config\/" aria-current="page">/);
});

test('live region, scripts and no third-party hosts', () => {
  assert.ok(html.includes('aria-live="polite"'));
  assert.ok(html.includes('/config/editor.js'));
  assert.ok(html.includes('/config/schema.js'));
  assert.ok(html.includes('/demo/howdah-wasm.js'));
  const hosts = [...html.matchAll(/https?:\/\/([^/"'\s<>)]+)/g)].map((m) => m[1]);
  const allowed = new Set(['howdah.org', 'pkg.howdah.org', 'cfg.howdah.org', 'github.com', 'www.w3.org']);
  for (const h of hosts) assert.ok(allowed.has(h), 'unexpected host ' + h);
});
