/**
 * C#: which argument of `string.Format` is the format (#2150). An
 * `IFormatProvider` may come first: `string.Format(CultureInfo.InvariantCulture, format, x)`.
 */
import type { CallInfo } from '../types/index.js';

/** `CultureInfo.InvariantCulture`, `new CultureInfo("de")`, `culture`, `request.Culture`, `this._formatProvider`. */
const PROVIDER_RE =
  /^(?:\w+\s*\.\s*)*(?:CultureInfo|NumberFormatInfo|DateTimeFormatInfo)\s*\.|^new\s+(?:\w+\s*\.\s*)*(?:CultureInfo|NumberFormatInfo|DateTimeFormatInfo)\b|^\(\s*(?:IFormatProvider|CultureInfo)\??\s*\)|^null$|(?:^|\.\s*)_?\w*(?:[cC]ulture(?:Info)?|[pP]rovider)$/;

export function csharpFormatPosition(call: CallInfo, sourceLines: readonly string[] | undefined): number {
  // `Format(format: f, provider: c)`: each argument says what it is.
  const named = call.arguments.find(a => a.name === 'format');
  if (named) return named.position;
  const first = (call.arguments[0]?.expression ?? '').trim();
  if (call.arguments.length < 2 || !PROVIDER_RE.test(first)) return 0;
  // `string culture`: the name alone says nothing against its type.
  const isText = /^\w+$/.test(first) && first !== 'null'
    && (sourceLines ?? []).some(line => line.includes(first) && new RegExp(`\\b[sS]tring\\??\\s+${first}\\b`).test(line));
  return isText ? 0 : 1;
}
