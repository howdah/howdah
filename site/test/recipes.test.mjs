// The recipe pages, and links on the whole built site: every recipe is listed
// and has the sections a reader needs in the open, every internal link and
// anchor resolves, and every file in this repository that a page links to
// exists. Commands and output on recipe pages are read from docs/integrations/
// at build time (src/lib/recipe-files.ts), so here they only have to be there.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { ensureBuilt, site } from './build-site.mjs';

const repo = resolve(site, '..');
const dist = resolve(site, 'dist');
const walk = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]));
const dirs = ['src', 'public'].map((d) => resolve(site, d));
ensureBuilt(resolve(dist, 'recipes/index.html'), [...dirs, resolve(repo, 'docs/integrations')].flatMap(walk));

const pages = new Map(walk(dist).filter((f) => f.endsWith('.html')).map((f) => ['/' + relative(dist, f).replace(/index\.html$/, ''), readFileSync(f, 'utf8')]));
const slugs = readdirSync(resolve(site, 'src/pages/recipes')).filter((f) => f !== 'index.astro').map((f) => f.replace('.astro', ''));
const unescape = (s) => s.replaceAll('&amp;', '&').replaceAll('&#38;', '&').replaceAll('&#39;', "'").replaceAll('&quot;', '"');
const hrefs = (html) => [...html.matchAll(/<a\b[^>]*?\shref="([^"]*)"/g)].map((m) => unescape(m[1]));

test('every recipe page is in the list and on the index', () => {
  const listed = [...readFileSync(resolve(site, 'src/data/recipes.ts'), 'utf8').matchAll(/slug: '([^']+)'/g)].map((m) => m[1]);
  assert.deepEqual([...listed].sort(), [...slugs].sort());
  assert.ok(slugs.length >= 14, `only ${slugs.length} recipes`);
  const index = hrefs(pages.get('/recipes/'));
  for (const s of slugs) assert.ok(index.includes(`/recipes/${s}/`), `${s} is not on the index`);
});

test('risks, undo and gaps are on every recipe page, outside a fold', () => {
  for (const s of slugs) {
    const open = pages.get(`/recipes/${s}/`).replace(/<details[\s\S]*?<\/details>/g, '');
    for (const id of ['when', 'need', 'see', 'hurt', 'undo', 'tested']) assert.ok(open.includes(`<h2 id="${id}"`), `${s}: no visible section "${id}"`);
    assert.ok(open.includes('class="flow"'), `${s}: no picture of the path`);
    assert.ok(open.includes('data-guide="'), `${s}: no command or output from its guide`);
  }
});

test('every internal link and anchor on the site resolves', () => {
  const bad = [];
  for (const [path, html] of pages) {
    for (const h of hrefs(html)) {
      if (/^(https?:|mailto:)/.test(h) && !h.startsWith('https://howdah.org/')) continue;
      const u = new URL(h, `https://howdah.org${path}`);
      const target = pages.get(u.pathname) ?? pages.get(`${u.pathname}/`);
      const id = decodeURIComponent(u.hash.slice(1));
      if (target === undefined ? !existsSync(join(dist, u.pathname)) : id && !target.includes(`id="${id}"`)) bad.push(`${path}: ${h}`);
    }
  }
  assert.deepEqual(bad, []);
});

// GitHub's anchor for a heading: lower case, no punctuation, spaces to hyphens.
const anchors = (md) => new Set([...md.replace(/^```[\s\S]*?^```/gm, '').matchAll(/^#+ +(.*)$/gm)]
  .map((m) => m[1].replace(/\[([^\]]*)\]\([^)]*\)/g, '$1').toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').trim().replace(/\s/g, '-')));

test('every repository file and guide section that a page links to exists', () => {
  const bad = [];
  let n = 0;
  for (const [path, html] of pages) {
    for (const h of hrefs(html)) {
      const m = h.match(/^https:\/\/github\.com\/howdah\/howdah\/(blob|tree)\/main\/([^#?]+)(?:#(.+))?$/);
      if (!m) continue;
      n++;
      const f = join(repo, decodeURIComponent(m[2]));
      if (!existsSync(f) || statSync(f).isDirectory() !== (m[1] === 'tree')) bad.push(`${path}: ${h}`);
      else if (m[3] && f.endsWith('.md') && !anchors(readFileSync(f, 'utf8')).has(m[3])) bad.push(`${path}: ${h} (no such heading)`);
    }
  }
  assert.ok(n > 100, `only ${n} repository links found`);
  assert.deepEqual(bad, []);
});
