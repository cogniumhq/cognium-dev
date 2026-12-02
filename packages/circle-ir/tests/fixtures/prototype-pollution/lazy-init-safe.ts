// Lazily initialised first levels that cannot reach the prototype. No finding.

type Prefs = Record<string, Record<string, string>>;

// A Map: `get` returns only what was stored.
export function fromMap(): Map<string, Record<string, string>> {
  const params = new URLSearchParams(window.location.search);
  const group = params.get('group') || 'main';
  const store = new Map<string, Record<string, string>>();
  const slot = store.get(group) ?? {};
  store.set(group, slot);
  slot.enabled = params.get('v') || '';
  return store;
}

// A null-prototype store: `store['__proto__']` is a plain own key.
export function nullProto(): Prefs {
  const params = new URLSearchParams(window.location.search);
  const group = params.get('group') || 'main';
  const store: Prefs = Object.create(null);
  const slot = store[group] || (store[group] = {});
  slot.enabled = params.get('v') || '';
  return store;
}

// The prototype keys are rejected.
export function guarded(): Prefs {
  const params = new URLSearchParams(window.location.search);
  const group = params.get('group') || 'main';
  if (group === '__proto__' || group === 'constructor' || group === 'prototype') return {};
  const store: Prefs = {};
  const slot = store[group] || (store[group] = {});
  slot.enabled = params.get('v') || '';
  return store;
}

// The key comes from a fixed allow-list.
export function allowListed(): Prefs {
  const params = new URLSearchParams(window.location.search);
  const group = params.get('group') || 'main';
  if (!['main', 'side'].includes(group)) return {};
  const store: Prefs = { main: {}, side: {} };
  const slot = store[group] || (store[group] = {});
  slot.enabled = params.get('v') || '';
  return store;
}

// A constant key.
export function constantKey(): Prefs {
  const store: Prefs = {};
  const group = 'main';
  const slot = store[group] || (store[group] = {});
  slot.enabled = new URLSearchParams(window.location.search).get('v') || '';
  return store;
}
