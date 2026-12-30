// The guides and files in docs/integrations/, read when the site is built. The
// recipe pages take their commands, output and files from here, so a page cannot
// show something the tested guide does not say, and a missing file stops the build.
import { REPO } from './site';

const raw = import.meta.glob('../../../docs/integrations/**/*', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;
const files = new Map(Object.entries(raw).map(([k, v]) => [k.replace(/^.*?docs\/integrations\//, ''), v]));

export function repoFile(path: string): string {
  const text = files.get(path);
  if (text === undefined) throw new Error(`docs/integrations/${path} does not exist`);
  return text.trimEnd();
}
export function repoUrl(path: string): string {
  repoFile(path);
  return `${REPO}/blob/main/docs/integrations/${path}`;
}

/** The one fenced block of a guide that contains `has`, unchanged. */
export function guideBlock(guide: string, has: string): string {
  const blocks = [...repoFile(`${guide}.md`).matchAll(/^( *)```[\w-]*\n([\s\S]*?)^ *```$/gm)]
    .map((m) => m[2].replace(new RegExp(`^${m[1]}`, 'gm'), '').trimEnd())
    .filter((b) => b.includes(has));
  if (blocks.length !== 1) throw new Error(`${guide}.md: ${blocks.length} code blocks contain "${has}", expected 1`);
  return blocks[0];
}
