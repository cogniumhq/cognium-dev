// Prototype pollution through a lazily initialised first level. Each line
// marked FLAG gives exactly one finding; SOURCE marks the line its key is read.

type Prefs = Record<string, Record<string, string>>;

// Nuxt composable: client only, keys from the query string with defaults.
export function usePrefs(): { prefs: Prefs } {
  if (!import.meta.client) return { prefs: {} };
  const params = new URLSearchParams(window.location.search); // SOURCE
  const group = params.get('group') || 'main';
  const prefs: Prefs = { main: {}, side: {} };
  const slot: Record<string, string> = prefs[group] || (prefs[group] = {});
  slot.enabled = params.get('v') || ''; // FLAG
  return { prefs };
}

// The second key through the alias.
export function useLayout(): Prefs {
  if (!import.meta.client) return {};
  const params = new URLSearchParams(window.location.search); // SOURCE
  const area = params.get('area') || 'top';
  const name = params.get('name') || 'width';
  const layout: Prefs = {};
  const slot = (layout[area] ??= {});
  slot[name] = params.get('value') || ''; // FLAG
  return layout;
}

// No alias: the property is written through `obj[key]` itself.
export function useFlags(flags: Prefs): void {
  const hash = location.hash.slice(1); // SOURCE
  flags[hash].seen = 'yes'; // FLAG
}
