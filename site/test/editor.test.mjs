// The emitter, loader and payload codec, checked by meaning against the core:
// every emitted TOML goes through the real validator and the parsed config is
// compared with what the state asked for.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const H = require('../demo/howdah-wasm.js');
const { SCHEMA, defaultState } = require('../config-editor/schema.js');
const E = require('../config-editor/editor.js');

const x = await H.loadFrom(readFileSync(resolve(here, '../demo/howdah_wasm.wasm')));
const catalog = H.ruleCatalogWith(x);
const validate = (toml) => H.validateConfigWith(x, toml);
const fresh = () => defaultState(catalog);
const get = (obj, path) => path.split('.').reduce((o, k) => (o == null ? o : o[k]), obj);

test('shipped defaults emit only the mode line', () => {
  assert.equal(E.emitToml(fresh(), {}), 'mode = "detect"\n');
});

test('emitted presets validate and round-trip through the core', () => {
  for (const name of Object.keys(SCHEMA.presets)) {
    const s = Object.assign(fresh(), SCHEMA.presets[name]);
    const v = validate(E.emitToml(s, {}));
    assert.equal(v.ok, true, name + ': ' + v.error);
    assert.equal(v.config.mode, s['howdah.mode'], name);
  }
});

test('every key round-trips to the value set', () => {
  for (const sec of SCHEMA.sections) {
    for (const k of sec.keys) {
      const s = fresh();
      const sk = sec.id + '.' + k.key;
      let val;
      if (k.type === 'int') val = k.default + 1;
      else if (k.type === 'bool') val = !k.default;
      else if (sk === 'body_gate.multipart_paths') val = ['/a', '/b/*/c']; // the core takes path globs only
      else if (k.type === 'list') val = ['a', 'b'];
      else val = k.values.find((v) => v !== k.default && v !== 'inherit');
      s[sk] = val;
      const toml = E.emitToml(s, {});
      const v = validate(toml);
      assert.equal(v.ok, true, sk + ': ' + v.error + '\n' + toml);
      const got = get(v.config, sk);
      assert.deepEqual(got, val, sk + '\n' + toml);
    }
  }
});

test('mode is always written even when it equals the core default', () => {
  const s = fresh();
  s['howdah.mode'] = 'block';
  assert.ok(E.emitToml(s, {}).startsWith('mode = "block"\n'));
});

test('on_invalid_config: default omitted, off emitted as a top-level line, round-trips', () => {
  assert.equal(SCHEMA.top[0].default, validate('').config.on_invalid_config);
  const s = fresh();
  s.on_invalid_config = 'off';
  s['limits.max_parts'] = 10;
  const toml = E.emitToml(s, {});
  assert.ok(toml.indexOf('on_invalid_config = "off"') < toml.indexOf('[limits]'), toml);
  const v = validate(toml);
  assert.equal(v.ok, true, v.error);
  assert.equal(v.config.on_invalid_config, 'off');
  assert.equal(E.loadFromCanonical(v.config, catalog).state.on_invalid_config, 'off');
  assert.ok(E.emitToml(fresh(), { includeDefaults: true }).includes('# on_invalid_config = "block"'));
});

test('oom_exit: default true omitted, false emitted as a top-level line, round-trips', () => {
  assert.equal(SCHEMA.top.find((t) => t.key === 'oom_exit').default, true);
  assert.equal(validate('').config.oom_exit, true);
  const s = fresh();
  s.oom_exit = false;
  s['limits.max_parts'] = 10;
  const toml = E.emitToml(s, {});
  assert.ok(toml.indexOf('oom_exit = false') < toml.indexOf('[limits]'), toml);
  const v = validate(toml);
  assert.equal(v.ok, true, v.error);
  assert.equal(v.config.oom_exit, false);
  assert.equal(E.loadFromCanonical(v.config, catalog).state.oom_exit, false);
  assert.ok(E.emitToml(fresh(), { includeDefaults: true }).includes('# oom_exit = true'));
});

test('nested_request and aborted_include: default true omitted, false emitted as a top-level line, round-trips', () => {
  for (const key of ['nested_request', 'aborted_include']) {
    assert.equal(SCHEMA.top.find((t) => t.key === key)?.default, true, key);
    assert.equal(validate('').config[key], true, key);
    const s = fresh();
    s[key] = false;
    s['limits.max_parts'] = 10;
    const toml = E.emitToml(s, {});
    assert.ok(toml.includes(key + ' = false\n') && toml.indexOf(key) < toml.indexOf('[limits]'), toml);
    const v = validate(toml);
    assert.equal(v.ok, true, v.error);
    assert.equal(v.config[key], false);
    assert.equal(E.loadFromCanonical(v.config, catalog).state[key], false);
    assert.ok(E.emitToml(fresh(), { includeDefaults: true }).includes('# ' + key + ' = true'));
  }
});

test('no_new_privs: default false omitted, true emitted as a top-level line, round-trips, not offered under [rules]', () => {
  assert.equal(SCHEMA.top.filter((t) => t.key === 'no_new_privs').length, 1);
  assert.equal(SCHEMA.top.find((t) => t.key === 'no_new_privs').default, false);
  assert.equal(validate('').config.no_new_privs, false);
  assert.ok(!E.emitToml(fresh(), {}).includes('no_new_privs'));
  const s = fresh();
  s.no_new_privs = true;
  s['limits.max_parts'] = 10;
  const toml = E.emitToml(s, {});
  assert.ok(toml.includes('no_new_privs = true\n') && toml.indexOf('no_new_privs') < toml.indexOf('[limits]'), toml);
  const v = validate(toml);
  assert.equal(v.ok, true, v.error);
  assert.equal(v.config.no_new_privs, true);
  assert.equal(E.loadFromCanonical(v.config, catalog).state.no_new_privs, true);
  assert.ok(E.emitToml(fresh(), { includeDefaults: true }).includes('# no_new_privs = false'));
  const rules = SCHEMA.sections.find((x) => x.id === 'rules').keys;
  assert.ok(rules.length && !rules.some((k) => k.key === 'no_new_privs'));
  assert.equal(validate('[rules]\nno_new_privs = "block"').ok, false);
});

test('[behavior] risky_env loads, is kept and is emitted; its default is not written', () => {
  const k = SCHEMA.sections.find((s) => s.id === 'behavior')?.keys.find((x) => x.key === 'risky_env');
  assert.ok(k, 'behavior.risky_env is not in the schema');
  assert.equal(k.default, validate('').config.behavior.risky_env);
  assert.ok(!E.emitToml(fresh(), {}).includes('behavior'));
  for (const val of k.values) {
    const v = validate('[behavior]\nrisky_env = "' + val + '"\n');
    assert.equal(v.ok, true, v.error);
    const { state } = E.loadFromCanonical(v.config, catalog);
    assert.equal(state?.['behavior.risky_env'], val);
    const back = E.emitToml(state, {});
    assert.equal(back.includes('[behavior]\nrisky_env = "' + val + '"\n'), val !== 'detect', back);
    assert.deepEqual(validate(back).config, v.config);
  }
});

test('[body_gate] loads, is kept and is emitted; its defaults are not written', () => {
  assert.ok(!E.emitToml(fresh(), {}).includes('body_gate'));
  for (const mode of ['observe', 'block']) {
    for (const paths of [[], ['/account/avatar', '/orders/*/files']]) {
      const toml = '[body_gate]\nmode = "' + mode + '"\nmultipart_paths = ' + JSON.stringify(paths) + '\n';
      const v = validate(toml);
      assert.equal(v.ok, true, v.error);
      const { state } = E.loadFromCanonical(v.config, catalog);
      assert.equal(state['body_gate.mode'], mode);
      assert.deepEqual(state['body_gate.multipart_paths'], paths);
      const back = E.emitToml(state, {});
      assert.ok(back.includes('[body_gate]\nmode = "' + mode + '"\n'), back);
      assert.deepEqual(validate(back).config, v.config);
    }
  }
});

test('[inspect] encoding and charset load, are kept and are emitted; their defaults are not written', () => {
  assert.ok(!/encoding|charset/.test(E.emitToml(fresh(), {})));
  for (const [key, values] of [['encoding', ['off']], ['charset', ['utf-8', 'gb18030', 'gbk', 'single-byte']]]) {
    for (const val of values) {
      const v = validate('[inspect]\n' + key + ' = "' + val + '"\n');
      assert.equal(v.ok, true, v.error);
      const { state } = E.loadFromCanonical(v.config, catalog);
      assert.equal(state['inspect.' + key], val);
      const back = E.emitToml(state, {});
      assert.ok(back.includes('[inspect]\n' + key + ' = "' + val + '"\n'), back);
      assert.deepEqual(validate(back).config, v.config);
    }
  }
});

test('the editor offers no value the core rejects for the 1.10 keys', () => {
  for (const [sec, key] of [['body_gate', 'mode'], ['inspect', 'encoding'], ['inspect', 'charset']]) {
    const k = SCHEMA.sections.find((s) => s.id === sec)?.keys.find((x) => x.key === key);
    assert.ok(k, sec + '.' + key);
    for (const val of k.values) assert.equal(validate('[' + sec + ']\n' + key + ' = "' + val + '"\n').ok, true, key + ' = ' + val);
  }
});

test('no key of the core config is dropped without a word when a file is loaded', () => {
  // [log] and [behavior] are refused when set, [[exceptions]] has its own
  // table, and mode is howdah.mode in the state.
  const elsewhere = new Set(['mode', 'log', 'behavior', 'exceptions', 'rules']);
  const known = new Set(Object.keys(fresh()));
  const walk = (obj, path) => {
    for (const [k, v] of Object.entries(obj)) {
      const p = path ? path + '.' + k : k;
      if (elsewhere.has(p) || known.has(p)) continue;
      assert.ok(v !== null && typeof v === 'object' && !Array.isArray(v), p + ' is not in the schema: the editor would drop it');
      walk(v, p);
    }
  };
  walk(validate('').config, '');
});

test('includeDefaults writes defaults as comments and still validates', () => {
  const toml = E.emitToml(fresh(), { includeDefaults: true });
  assert.ok(toml.includes('# max_parts = 2000'), toml);
  assert.ok(toml.includes('[limits]'));
  assert.equal(validate(toml).ok, true);
});

test('escapes_quotes_and_backslashes_in_strings', () => {
  const s = fresh();
  s['sinks.command_exec.allow'] = ['echo "hi"', 'C:\\tools\\*', 'tab\there'];
  const v = validate(E.emitToml(s, {}));
  assert.equal(v.ok, true, v.error);
  assert.deepEqual(v.config.sinks.command_exec.allow, ['echo "hi"', 'C:\\tools\\*', 'tab\there']);
});

test('[sinks] observe round-trips through the form and is not written at its default', () => {
  assert.ok(!/observe/.test(E.emitToml(fresh(), {})), 'observe = false is the default and is not emitted');
  const s = fresh();
  s['sinks.observe'] = true;
  const toml = E.emitToml(s, {});
  assert.match(toml, /^observe = true$/m);
  const v = validate(toml);
  assert.equal(v.ok, true, v.error);
  assert.equal(v.config.sinks.observe, true);
  const back = E.loadFromCanonical(v.config, catalog);
  assert.equal(back.state['sinks.observe'], true);
  // Layer 2 has no observe key: the core rejects it.
  assert.equal(validate('[inspect]\nobserve = true').ok, false);
});

test('inherit rule modes are not written', () => {
  const s = fresh();
  s['rules.max_parts'] = 'detect';
  const toml = E.emitToml(s, {});
  assert.ok(toml.includes('[rules]\nmax_parts = "detect"'), toml);
  assert.ok(!toml.includes('inherit'));
  assert.ok(!toml.includes('max_files'));
});

test('load_accepts_every_rule_id', () => {
  for (const r of catalog) {
    // Set with [body_gate] mode; the core rejects it under [rules].
    if (r.name === 'multipart_not_allowed') continue;
    const v = validate('[rules]\n' + r.name + ' = "block"');
    assert.equal(v.ok, true, r.name);
    const loaded = E.loadFromCanonical(v.config, catalog);
    assert.ok(loaded.state, r.name + ' refused: ' + JSON.stringify(loaded));
    assert.equal(loaded.state['rules.' + r.name], 'block');
  }
});

test('load refuses a config with [log]', () => {
  const v = validate('[log]\npath = "/tmp/x.log"');
  assert.equal(v.ok, true);
  assert.deepEqual(E.loadFromCanonical(v.config, catalog), { unsupported: ['log'] });
});

test('load refuses every [log] key, not only path', () => {
  // The form has no [log] controls, so a round trip would silently drop any
  // of these.
  for (const toml of [
    '[log]\ndestination = "syslog"',
    '[log]\nsyslog_facility = "daemon"',
    '[log]\nsyslog_ident = "shop"',
    '[log]\nexec = "/usr/local/sbin/howdah-alert"',
    '[log]\nexec = "/h"\nexec_rate_limit = 3',
  ]) {
    const v = validate(toml);
    assert.equal(v.ok, true, toml);
    assert.deepEqual(E.loadFromCanonical(v.config, catalog), { unsupported: ['log'] }, toml);
  }
  // An empty [log] table is nothing to lose.
  assert.ok(E.loadFromCanonical(validate('[log]\n').config, catalog).state);
});

test('load refuses the [behavior] keys that the form cannot write', () => {
  for (const toml of [
    '[behavior]\nmode = "block"',
    '[behavior]\nenabled = false',
    '[behavior]\nobserve = true',
    '[behavior]\ndeny_php_writes = true',
    '[behavior]\ndeny_exec_dirs = ["/var/www/uploads"]',
    '[behavior]\nallow_exec_binaries = ["/usr/bin/gs"]',
    '[behavior]\nallow_egress_hosts = ["api.example.com"]',
    '[behavior]\ndelete_guard = "off"',
    '[behavior]\nupload_write = "detect"',
    '[behavior]\nsecret_read = "detect"',
    '[behavior]\nrisky_env = "block"\nsecret_read = "detect"',
    '[behavior]\nscript_identity = false',
  ]) {
    const v = validate(toml);
    assert.equal(v.ok, true, toml + ': ' + v.error);
    assert.deepEqual(E.loadFromCanonical(v.config, catalog), { unsupported: ['behavior'] }, toml);
  }
  // Restating the defaults (as every shipped profile does) loses nothing.
  assert.ok(E.loadFromCanonical(validate('[behavior]\nmode = "detect"\n').config, catalog).state);
  // ... including the T5 guard defaults (delete/upload-write block, secret-read off).
  assert.ok(E.loadFromCanonical(
    validate('[behavior]\ndelete_guard = "block"\nupload_write = "block"\nsecret_read = "off"\nrisky_env = "detect"\nscript_identity = true\n').config, catalog).state);
  assert.ok(E.loadFromCanonical(validate('').config, catalog).state);
  assert.deepEqual(E.loadFromCanonical(validate('[log]\npath = "/x"\n[behavior]\nobserve = true').config, catalog),
    { unsupported: ['log', 'behavior'] });
});

test('every rule the core accepts has a heading in the [rules] section', () => {
  const rules = SCHEMA.sections.find((s) => s.id === 'rules');
  for (const k of rules.rulesKeys(catalog)) {
    assert.ok(k.layer in rules.groups, `${k.key} (layer ${k.layer}) has no group, so the form never shows it`);
  }
  assert.ok(rules.rulesKeys(catalog).some((k) => k.key === 'upload_exec' && k.layer === 'behavior' && k.noop));
});

test('load then emit reproduces a non-trivial config', () => {
  const toml = [
    'mode = "detect"',
    '[limits]', 'max_files = 50', 'max_input_vars = 500',
    '[rules]', 'max_request_headers = "detect"', 'self_test = "off"',
    '[inspect]', 'mode = "block"', 'cmdi = false',
    '[inspect.rule_modes]', 'sql_injection = "detect"',
    '[sinks.command_exec]', 'mode = "block"', 'allow = ["id", "/usr/bin/convert *"]',
    '[sinks.unserialize]', 'mode = "detect"', 'allow_classes = ["App\\\\Job"]',
    '[sinks.include]', 'allow_paths = ["/var/www/app"]',
    '[sinks.eval]', 'mode = "block"'
  ].join('\n');
  const v = validate(toml);
  assert.equal(v.ok, true, v.error);
  const loaded = E.loadFromCanonical(v.config, catalog);
  assert.ok(loaded.state);
  const v2 = validate(E.emitToml(loaded.state, {}));
  assert.equal(v2.ok, true, v2.error);
  assert.deepEqual(v2.config, v.config);
});

test('1.3 phar and ssrf sinks round-trip through the core', () => {
  const s = fresh();
  s['sinks.phar.mode'] = 'detect';
  s['sinks.phar.allow_paths'] = ['/var/www/vendor'];
  s['sinks.ssrf.mode'] = 'block';
  s['sinks.ssrf.allow_hosts'] = ['10.0.0.0/8', 'api.internal', '192.168.1.5'];
  const toml = E.emitToml(s, {});
  assert.ok(toml.includes('[sinks.phar]') && toml.includes('[sinks.ssrf]'), toml);
  const v = validate(toml);
  assert.equal(v.ok, true, v.error);
  assert.equal(v.config.sinks.phar.mode, 'detect');
  assert.deepEqual(v.config.sinks.phar.allow_paths, ['/var/www/vendor']);
  assert.equal(v.config.sinks.ssrf.mode, 'block');
  assert.deepEqual(v.config.sinks.ssrf.allow_hosts, ['10.0.0.0/8', 'api.internal', '192.168.1.5']);
});

test('T6 ssrf hardening knobs emit only when set and round-trip through the core', () => {
  // Shipped defaults emit nothing for them.
  const base = E.emitToml(fresh(), {});
  assert.ok(!/rebind|redirect|scheme/.test(base), base);
  const s = fresh();
  s['sinks.ssrf.rebind'] = 'block';
  s['sinks.ssrf.scheme'] = 'detect';
  s['sinks.ssrf.redirect'] = 'block';
  const toml = E.emitToml(s, {});
  assert.ok(toml.includes('[sinks.ssrf]'), toml);
  const v = validate(toml);
  assert.equal(v.ok, true, v.error);
  assert.equal(v.config.sinks.ssrf.rebind, 'block');
  assert.equal(v.config.sinks.ssrf.scheme, 'detect');
  assert.equal(v.config.sinks.ssrf.redirect, 'block');
  // They do not arm the range guard.
  assert.equal(v.config.sinks.ssrf.mode, 'off');
  const loaded = E.loadFromCanonical(v.config, catalog);
  assert.equal(loaded.state['sinks.ssrf.rebind'], 'block');
  assert.equal(loaded.state['sinks.ssrf.scheme'], 'detect');
});

test('xxe is on by default and its mode round-trips through the core', () => {
  // Shipped defaults emit nothing for [sinks.xml]: the core default (block) is the posture.
  assert.ok(!E.emitToml(fresh(), {}).includes('sinks.xml'));
  assert.equal(validate('').config.sinks.xml.mode, 'block');
  for (const m of ['detect', 'off']) {
    const s = fresh();
    s['sinks.xml.mode'] = m;
    const toml = E.emitToml(s, {});
    assert.ok(toml.includes('[sinks.xml]'), toml);
    const v = validate(toml);
    assert.equal(v.ok, true, v.error);
    assert.equal(v.config.sinks.xml.mode, m);
  }
  // external_entities is independent of the mode.
  const s = fresh();
  s['sinks.xml.external_entities'] = 'deny';
  const v = validate(E.emitToml(s, {}));
  assert.equal(v.ok, true, v.error);
  assert.equal(v.config.sinks.xml.external_entities, 'deny');
  assert.equal(v.config.sinks.xml.mode, 'block');
});

test('a wildcard ssrf host is rejected by the core, not by JavaScript', () => {
  const s = fresh();
  s['sinks.ssrf.allow_hosts'] = ['*.example.com'];
  const v = validate(E.emitToml(s, {}));
  assert.equal(v.ok, false);
  assert.match(v.error, /allow_hosts|wildcard|\*/i);
});

test('payload round-trips and uses z. when shorter', async () => {
  const small = 'mode = "detect"\n';
  const p = await E.encodePayload(small);
  assert.equal(await E.decodePayload(p), small);
  const big = 'mode = "block"\n[sinks.include]\nallow_paths = [' + Array(60).fill('"/var/www/app/vendor"').join(', ') + ']\n';
  const pz = await E.encodePayload(big);
  assert.ok(pz.startsWith('z.'), pz.slice(0, 10));
  assert.equal(await E.decodePayload(pz), big);
});

test('payload uses only base64url characters', async () => {
  const s = fresh();
  s['sinks.command_exec.allow'] = ['echo "hi" > /tmp/\u00e9', '???///+++'];
  const p = await E.encodePayload(E.emitToml(s, {}));
  assert.match(p, /^(z\.)?[A-Za-z0-9_-]+$/);
});

test('curl_command_is_null_when_payload_exceeds_limit', async () => {
  const s = fresh();
  s['sinks.include.allow_paths'] = Array.from({ length: 600 }, (_, i) => '/srv/' + Math.random().toString(36).slice(2) + '/app' + i + '/x'.repeat(20));
  const toml = E.emitToml(s, {});
  assert.ok(toml.length > E.TOML_MAX, 'fixture should exceed TOML_MAX');
  assert.equal(await E.encodePayload(toml), null);
  assert.equal(E.curlCommand(null, '/etc/howdah/howdah.toml'), null);
});

test('decodePayload stops inflating at TOML_MAX (decompression bomb)', async () => {
  const zeros = new Uint8Array(4 * 1024 * 1024);
  const buf = await new Response(new Blob([zeros]).stream().pipeThrough(new CompressionStream('deflate-raw'))).arrayBuffer();
  const payload = 'z.' + E.b64urlEncode(new Uint8Array(buf));
  const t0 = Date.now();
  await assert.rejects(E.decodePayload(payload), /too large/);
  assert.ok(Date.now() - t0 < 300, 'took ' + (Date.now() - t0) + ' ms');
});

test('curl_command_is_null_when_payload_exceeds_PAYLOAD_MAX_with_toml_under_TOML_MAX', async () => {
  // Incompressible (deterministic pseudo-random base64url text), under 16 KiB
  // of TOML, but over 12000 URL characters even after deflate.
  let seed = 0x9e3779b9;
  const rnd = () => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return (seed >>> 0); };
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const word = (n) => Array.from({ length: n }, () => alphabet[rnd() % 64]).join('');
  const s = fresh();
  s['sinks.include.allow_paths'] = Array.from({ length: 340 }, () => '/' + word(40));
  const toml = E.emitToml(s, {});
  assert.ok(toml.length < E.TOML_MAX, 'toml ' + toml.length);
  assert.equal(await E.encodePayload(toml), null);
});

test('curl command names the config path and the service', async () => {
  const p = await E.encodePayload('mode = "detect"\n');
  const c = E.curlCommand(p, '/etc/howdah/howdah.toml');
  assert.ok(c.includes("https://cfg.howdah.org/v1/" + p), c);
  assert.ok(c.includes('-o /etc/howdah/howdah.toml'), c);
  assert.ok(c.includes('mkdir -p /etc/howdah'), c);
});

test('emitIni carries the three directives', () => {
  const s = fresh();
  s['howdah.log'] = '/var/log/php/howdah.log';
  const ini = E.emitIni(s);
  assert.ok(ini.includes('extension=howdah.so'));
  assert.ok(ini.includes('howdah.mode = detect'));
  assert.ok(ini.includes('howdah.config = /etc/howdah/howdah.toml'));
  assert.ok(ini.includes('howdah.log = /var/log/php/howdah.log'));
});
