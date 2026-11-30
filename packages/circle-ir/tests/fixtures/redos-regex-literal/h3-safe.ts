// The same handlers with linear regexes, or an exponential one on a constant. No finding.

const EMAIL = new RegExp('^[a-z0-9._-]+@example\\.com$');
const NESTED = /^([a-z0-9._-]+)+@example\.com$/;

export const checkEmail = defineEventHandler((event) => {
  return { ok: EMAIL.test(getQuery(event).email as string) };
});

export const constantInput = defineEventHandler(() => {
  return { ok: NESTED.test('someone@example.com') };
});

export const lengthOnly = defineEventHandler((event) => {
  const q = getQuery(event);
  return { ok: /^(1+)+$/.test(String(String(q.email).length)) };
});

export const codes = defineEventHandler(async (event) => {
  const { codes } = await readBody(event);
  return { ok: /^\d+(,\d+)*$/.test(String(codes)) };
});

// A project helper named like an h3 reader, outside an event handler.
function getQuery(o: { q: string }): { email: string } {
  return { email: o.q };
}
export function notAHandler(o: { q: string }): boolean {
  return NESTED.test(getQuery(o).email);
}
