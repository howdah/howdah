// Shared site constants and the single nav model. Every page and component
// imports from here so URLs, the version, and the nav stay in one place.

export const REPO = 'https://github.com/howdah/howdah';
export const RELEASES = `${REPO}/releases`;
export const PKG = 'https://pkg.howdah.org';
// Stateless config fetch service behind the config editor's curl command.
export const CFG = 'https://cfg.howdah.org';
export const VERSION = '1.11.0';

// Signing key primary fingerprint, grouped for readability (compare against gpg).
export const KEY_FPR = '1152 1035 C600 F638 31F8 2551 2087 B872 0997 807B';

export interface NavItem {
  href: string;
  label: string;
}

// Primary navigation, in order. The brand is the home link; Coverage, Downloads
// and Community are in the footer and linked where they matter. `href` values
// are site-absolute so the active link can be matched against the current path.
export const NAV: NavItem[] = [
  { href: '/how-it-works/', label: 'How it works' },
  { href: '/install/', label: 'Install' },
  { href: '/recipes/', label: 'Recipes' },
  { href: '/config/', label: 'Config' },
  { href: '/docs/', label: 'Docs' },
  { href: '/blog/', label: 'Blog' },
];

// True when `current` is the nav entry for `href` (prefix match), so parent
// sections stay highlighted on their sub-pages.
export function isActive(href: string, current: string): boolean {
  const norm = (p: string) => (p.endsWith('/') ? p : `${p}/`);
  const c = norm(current);
  return c === norm(href) || c.startsWith(norm(href));
}
