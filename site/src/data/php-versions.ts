// When each PHP branch stops getting security fixes from the PHP project.
// Dates copied from https://www.php.net/supported-versions.php (8.2 and newer)
// and https://www.php.net/eol.php (8.1 and older) on CHECKED. To update: look at
// both pages, change the dates below, and set CHECKED to today.
export const CHECKED = '2026-12-30';
const ENDS: [string, string][] = [
  ['5.4', '2015-09-03'], ['5.5', '2016-07-21'], ['5.6', '2018-12-31'],
  ['7.0', '2019-01-10'], ['7.1', '2019-12-01'], ['7.2', '2020-11-30'], ['7.3', '2021-12-06'], ['7.4', '2022-11-28'],
  ['8.0', '2023-11-26'], ['8.1', '2025-12-31'], ['8.2', '2026-12-31'], ['8.3', '2027-12-31'],
  ['8.4', '2028-12-31'], ['8.5', '2029-12-31'], ['8.6', '2030-12-31'],
];
// The site is static, so "today" is the day it was built. A branch that ends
// within SOON days gets its own state with the date in words, which stays true
// if the site is not rebuilt on the day itself.
const SOON = 90;
export type PhpState = 'ended' | 'ending' | 'maintained';
export interface PhpVersion { minor: string; ends: string; state: PhpState }
export function phpVersions(now = new Date()): PhpVersion[] {
  return ENDS.map(([minor, ends]) => {
    const last = Date.parse(`${ends}T23:59:59Z`);
    const state: PhpState = now.getTime() > last ? 'ended' : last - now.getTime() < SOON * 86_400_000 ? 'ending' : 'maintained';
    return { minor, ends, state };
  });
}
