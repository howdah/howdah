// The schema table is the single source the editor's form, emitter and notes
// are built from. These tests pin it to the two authorities it must agree
// with: the core (through the wasm validator) and docs/config.md.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const H = require('../demo/howdah-wasm.js');
const { SCHEMA, defaultState, RULE_LAYER } = require('../config-editor/schema.js');

const x = await H.loadFrom(readFileSync(resolve(here, '../demo/howdah_wasm.wasm')));
const catalog = H.ruleCatalogWith(x);
const core = H.validateConfigWith(x, '').config;
const state = defaultState(catalog);

const sectionKeys = (id) => SCHEMA.sections.find((s) => s.id === id).keys;

test('every schema default equals the core default', () => {
  for (const k of sectionKeys('limits')) assert.equal(state['limits.' + k.key], core.limits[k.key], k.key);
  assert.equal(state['inspect.enabled'], core.inspect.enabled);
  assert.equal(state['inspect.mode'], core.inspect.mode);
  assert.equal(state['inspect.sqli'], core.inspect.sqli);
  assert.equal(state['inspect.traversal'], core.inspect.traversal);
  assert.equal(state['inspect.cmdi'], core.inspect.cmdi);
  assert.equal(state['inspect.json'], core.inspect.json);
  for (const k of ['mode', 'min_value_bytes', 'headers', 'body', 'unserialize', 'outbound_url']) {
    assert.equal(state['sinks.input_correlation.' + k], core.sinks.input_correlation[k], 'input_correlation.' + k);
  }
  assert.equal(state['sinks.sql_query.mode'], core.sinks.sql_query.mode);
  assert.equal(state['sinks.sql_query.mode'], 'detect');
  assert.equal(state['inspect.cgi_arg'], core.inspect.cgi_arg);
  assert.equal(state['inspect.cgi_arg'], 'block');
  for (const k of ['max_value_bytes', 'max_total_bytes', 'max_values']) {
    assert.equal(state['inspect.limits.' + k], core.inspect.limits[k], k);
  }
  assert.equal(state['sinks.enabled'], core.sinks.enabled);
  assert.equal(state['sinks.mode'], core.sinks.mode);
  // Layer 3 observe-and-propose is opt-in.
  assert.equal(state['sinks.observe'], core.sinks.observe);
  assert.equal(state['sinks.observe'], false);
  assert.equal(state['sinks.unserialize.mode'], core.sinks.unserialize.mode);
  assert.equal(state['sinks.unserialize.mode'], 'off');
  assert.deepEqual(state['sinks.command_exec.allow'], []);
  // 1.3: both new sinks are opt-in (off) with empty allow lists.
  assert.equal(state['sinks.phar.mode'], core.sinks.phar.mode);
  assert.equal(state['sinks.phar.mode'], 'off');
  assert.deepEqual(state['sinks.phar.allow_paths'], []);
  assert.equal(state['sinks.ssrf.mode'], core.sinks.ssrf.mode);
  assert.equal(state['sinks.ssrf.mode'], 'off');
  assert.deepEqual(state['sinks.ssrf.allow_hosts'], []);
  // T6: the three SSRF hardening knobs are opt-in (off), like the facet.
  for (const k of ['rebind', 'scheme', 'redirect']) {
    assert.equal(state['sinks.ssrf.' + k], core.sinks.ssrf[k], k);
    assert.equal(state['sinks.ssrf.' + k], 'off', k);
  }
  // 1.10: the mod_php guards are on, the body gate is off, the encoding check logs.
  assert.equal(state.nested_request, core.nested_request);
  assert.equal(state.nested_request, true);
  assert.equal(state.aborted_include, core.aborted_include);
  assert.equal(state.aborted_include, true);
  assert.equal(state['body_gate.mode'], core.body_gate.mode);
  assert.equal(state['body_gate.mode'], 'off');
  assert.deepEqual(state['body_gate.multipart_paths'], core.body_gate.multipart_paths);
  assert.equal(state['inspect.encoding'], core.inspect.encoding);
  assert.equal(state['inspect.encoding'], 'detect');
  assert.equal(state['inspect.charset'], core.inspect.charset);
  assert.equal(state['inspect.charset'], 'auto');
  // xxe is the one legacy sink enforced by default, with its own mode (it does not
  // inherit sinks.mode, which is detect).
  assert.equal(state['sinks.xml.mode'], core.sinks.xml.mode);
  assert.equal(state['sinks.xml.mode'], 'block');
  assert.notEqual(state['sinks.xml.mode'], core.sinks.mode);
  // The ini default is the SHIPPED default (packaging/howdah.ini), deliberately
  // not the core's safe default, which is "block".
  assert.equal(state['howdah.mode'], 'detect');
  assert.equal(core.mode, 'block');
});

test('rules section covers the catalog with matching severities and a layer each', () => {
  const rules = sectionKeys('rules');
  // The body gate's rule is set with [body_gate] mode; the core rejects it here.
  const settable = catalog.filter((c) => c.name !== 'multipart_not_allowed');
  assert.ok(!rules.some((k) => k.key === 'multipart_not_allowed'));
  assert.equal(rules.length, settable.length);
  for (const c of settable) {
    const r = rules.find((k) => k.key === c.name);
    assert.ok(r, c.name + ' missing from schema');
    assert.equal(r.severity, c.severity, c.name);
    assert.ok(RULE_LAYER[c.name], c.name + ' has no layer');
    assert.equal(state['rules.' + c.name], c.name === 'fastcgi_smuggle' ? 'detect' : 'inherit');
  }
});

test('every [limits] key documented in docs/config.md is in the schema with the same default', () => {
  const md = readFileSync(resolve(here, '../../docs/config.md'), 'utf8');
  const rows = [...md.matchAll(/^\| `(max_[a-z_]+)` \| ([^|]+?) \|/gm)];
  assert.equal(rows.length, 13);
  const units = { '256 MiB': 268435456 };
  for (const [, key, def] of rows) {
    const want = units[def.trim()] ?? Number(def.trim());
    const k = sectionKeys('limits').find((s) => s.key === key);
    assert.ok(k, key + ' not in schema');
    assert.equal(k.default, want, key);
    assert.equal(k.type, 'int');
    assert.equal(k.min, 1);
    assert.ok(typeof k.note === 'string' && k.note.length > 10, key + ' note');
  }
});

test('Layer 2/3 rule names under [rules] are marked as having no effect', () => {
  // The extension resolves Layer 2 overrides only from [inspect.rule_modes]
  // and never reads [rules] for sinks; the core merely accepts these keys.
  // The out-of-memory backstop rules are Layer 1 but governed by oom_exit, not
  // by a per-rule [rules] mode, so they are noop too.
  const backstop = (k) => k.key === 'out_of_memory' || k.key === 'startup_fatal' || k.key === 'fatal_recycle'
    || k.key === 'nested_request' || k.key === 'aborted_include';
  for (const k of sectionKeys('rules')) {
    const noop = k.layer === 'inspect' || k.layer === 'sinks' || k.layer === 'behavior' || backstop(k);
    assert.equal(!!k.noop, noop, k.key);
    if (noop) assert.match(k.note, /no effect/);
    else assert.doesNotMatch(k.note, /no effect/);
  }
});

test('the notes of the mod_php guards under [rules] name the key that works', () => {
  for (const key of ['nested_request', 'aborted_include']) {
    const k = sectionKeys('rules').find((r) => r.key === key);
    assert.match(k.note, /no effect here/, key);
    assert.match(k.note, new RegExp('top-level ' + key + ' key'), key);
  }
});

test('the notes of the 1.10 keys say that older versions reject the file', () => {
  const notes = [
    ...SCHEMA.top.filter((k) => ['nested_request', 'aborted_include'].includes(k.key)),
    ...sectionKeys('body_gate'),
    ...sectionKeys('inspect').filter((k) => ['encoding', 'charset'].includes(k.key)),
  ];
  assert.equal(notes.length, 6);
  for (const k of notes) assert.match(k.note, /Needs Howdah 1\.10 or later; older versions reject the file\./, k.key);
});

test('the notes of the 1.11 keys say that older versions reject the file', () => {
  const notes = [...SCHEMA.top.filter((k) => k.key === 'no_new_privs'), ...sectionKeys('behavior')];
  assert.deepEqual(notes.map((k) => k.key), ['no_new_privs', 'risky_env']);
  for (const k of notes) assert.match(k.note, /Needs Howdah 1\.11 or later; older versions reject the file\./, k.key);
  assert.match(sectionKeys('rules').find((k) => k.key === 'risky_env').note, /no effect.*\[behavior\] risky_env/);
});

test('ini path notes do not call suggestions defaults, and the missing-file note is right', () => {
  const cfg = SCHEMA.ini.find((i) => i.key === 'howdah.config');
  assert.match(cfg.note, /missing.*howdah\.mode|cannot be read.*howdah\.mode/i);
  assert.match(cfg.note, /malformed.*block|malformed.*safe default/i);
  assert.equal(cfg.suggested, true);
  assert.equal(SCHEMA.ini.find((i) => i.key === 'howdah.log').suggested, true);
});

test('no schema key is named log or starts with log.', () => {
  for (const k of Object.keys(state)) {
    assert.ok(k !== 'log' && !k.startsWith('log.'), k);
  }
  assert.ok(!SCHEMA.sections.some((s) => s.id === 'log'));
});

test('ini entries, presets and php7-only sinks are declared', () => {
  assert.deepEqual(SCHEMA.ini.map((i) => i.key), ['howdah.mode', 'howdah.log', 'howdah.config']);
  assert.equal(SCHEMA.ini[2].default, '/etc/howdah/howdah.toml');
  assert.deepEqual(Object.keys(SCHEMA.presets), ['defaults', 'enforcing']);
  assert.equal(SCHEMA.presets.enforcing['howdah.mode'], 'block');
  assert.deepEqual(SCHEMA.sections.find((s) => s.id === 'sinks').php7Only, ['include']);
});
