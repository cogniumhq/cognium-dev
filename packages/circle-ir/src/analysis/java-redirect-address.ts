/**
 * Java: does the text of a redirect address fix where it leads?
 *
 * `"/orders/" + id` stays on the site and `"https://shop.example/" + path` on
 * that host. `url`, `"/" + path` (`//evil.example`) and
 * `"https://shop.example" + path` (`https://shop.example.evil.example`) do not.
 */

/** A path that no browser reads as another host, or a host with the slash that ends it. */
const FIXED_START = /^(?:\/[A-Za-z0-9_.~?#&=%-]|\?|#|https?:\/\/[A-Za-z0-9.:-]+[/?#])/;

export function isSiteOwnAddress(expression: string): boolean {
  let text = expression.trim();
  for (;;) {
    const inner = /^(?:(?:java\.net\.)?URI\s*\.\s*create|new\s+(?:java\.net\.)?URI|List\s*\.\s*of|Collections\s*\.\s*singletonList|Arrays\s*\.\s*asList)\s*\(([^]*)\)$/.exec(text);
    if (!inner) break;
    text = inner[1]!.trim();
  }
  const literal = /^"((?:[^"\\\n]|\\.)*)"\s*(\+[^]*)?$/.exec(text);
  if (!literal) return false;
  // `"/a" + x ? y : z` does not start with the literal in both cases.
  const rest = (literal[2] ?? '').replace(/"(?:[^"\\\n]|\\.)*"/g, '""');
  const question = rest.indexOf('?');
  if (question >= 0 && rest.includes(':', question)) return false;
  return literal[2] === undefined || FIXED_START.test(literal[1]!);
}
