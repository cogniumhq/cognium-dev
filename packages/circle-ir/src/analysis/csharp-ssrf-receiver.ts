/**
 * C# SSRF receiver-type gate (cognium-dev#1716).
 *
 * The C# HTTP-verb SSRF sinks (`GetAsync`, `DeleteAsync`, `GetStringAsync`,
 * `PatchAsync`, ...) are registered without a `class`, because the receiver
 * is often a `var` local or a factory-created client whose type cannot be
 * read from the file. The same method names are standard on
 * `IDistributedCache`, ASP.NET Identity managers and repositories, none of
 * which make a request to their argument.
 *
 * So the sink is dropped only on positive evidence: the receiver has a
 * declared type and that type is not an HTTP client, or a receiver with no
 * type in the file is named as a cache (`DistributedCache`, a property of a
 * base class in another file, cognium-dev#2130). Any other unresolved receiver
 * keeps the sink.
 */
import type { CallInfo, SupportedLanguage } from '../types/index.js';
import type { SinkPattern } from '../types/config.js';

/** Classless C# SSRF sink methods whose names also exist on non-HTTP types. */
const CSHARP_HTTP_VERB_SSRF_METHODS: ReadonlySet<string> = new Set([
  'GetAsync', 'PostAsync', 'PutAsync', 'DeleteAsync', 'PatchAsync', 'HeadAsync',
  'GetStringAsync', 'GetByteArrayAsync', 'GetStreamAsync', 'GetJsonAsync',
  'SendAsync', 'DownloadString', 'DownloadData', 'DownloadFile',
]);

/**
 * Receiver types that make an HTTP request to the argument (or, for the Flurl
 * fluent form, to the receiver itself: `url.GetStringAsync()` where `url` is
 * a `string`, `Url` or `Uri`).
 */
const CSHARP_HTTP_CLIENT_TYPES: ReadonlySet<string> = new Set([
  'HttpClient', 'HttpMessageInvoker', 'WebClient',
  'RestClient', 'IRestClient',
  'IFlurlClient', 'FlurlClient', 'IFlurlRequest', 'FlurlRequest', 'Url',
  'string', 'String', 'Uri',
]);

function csharpSimpleTypeName(type: string | null | undefined): string | undefined {
  if (!type) return undefined;
  let bare = type.trim();
  while (bare.endsWith('?')) bare = bare.slice(0, -1);
  const generic = bare.indexOf('<');
  if (generic >= 0) bare = bare.slice(0, generic);
  const simple = bare.split('.').pop()?.trim();
  return simple && simple !== 'var' && simple !== 'dynamic' ? simple : undefined;
}

/** `DistributedCache`, `this._cache`: the last word of the name is "cache", and no word is "http". */
function isCacheName(receiver: string | null | undefined): boolean {
  return /^(?:(?:this|base)\s*\.\s*)?(?:_*cache|\w*(?:Cache|_cache))$/.test(receiver ?? '') && !/http/i.test(receiver ?? '');
}

/**
 * True when a classless C# HTTP-verb SSRF sink is called on a receiver whose
 * declared type is known and is not an HTTP client, or whose name alone says
 * that it is a cache, so the sink should be dropped. Types whose name contains `Http` (`IHttpClientWrapper`,
 * `MyHttpService`) are treated as HTTP clients and keep the sink.
 */
export function isCSharpNonHttpSsrfReceiver(
  call: CallInfo,
  pattern: SinkPattern,
  language: SupportedLanguage | undefined,
): boolean {
  if (language !== 'csharp') return false;
  if (pattern.type !== 'ssrf' || pattern.class) return false;
  if (!CSHARP_HTTP_VERB_SSRF_METHODS.has(call.method_name)) return false;
  const receiverType = csharpSimpleTypeName(call.receiver_type);
  if (!receiverType) return isCacheName(call.receiver);
  if (CSHARP_HTTP_CLIENT_TYPES.has(receiverType)) return false;
  if (receiverType.includes('Http')) return false;
  return true;
}
