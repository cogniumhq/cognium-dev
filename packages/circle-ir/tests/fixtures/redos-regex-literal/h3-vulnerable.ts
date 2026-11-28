// h3 / Nitro handlers matching request input against regexes that backtrack
// exponentially. Each line marked FLAG gives exactly one finding; its source is
// the line marked as the source, at or above it.

const EMAIL = new RegExp('^([a-z0-9._-]+)+@example\\.com$');
const CODES = /^(\d|\d\d)+$/;

export const checkEmail = defineEventHandler((event) => {
  const ok = EMAIL.test(getQuery(event).email as string); // FLAG SOURCE
  return { ok };
});

export const checkCodes = defineEventHandler(async (event) => {
  const { codes } = await readBody(event); // SOURCE
  return { ok: CODES.test(String(codes)) }; // FLAG
});

export const tidy = defineEventHandler((event) => {
  const q = getQuery(event); // SOURCE
  const name = q.name as string;
  return { name: name.replace(/(\w+\s?)*$/, '') }; // FLAG
});

export const inline = defineEventHandler((event) => {
  const tag = getRouterParam(event, 'tag') ?? ''; // SOURCE
  return { ok: new RegExp('^(a|a)*!$', 'i').test(tag) }; // FLAG
});
