/**
 * Shared shapes of the cross-service analysis: what a backend route returns,
 * where its request data came from, and what a project store holds.
 */
import type { SourceType, TaintHop } from '../../types/index.js';

/** Where request data enters the backend, plus the backend steps after it. */
export interface Origin {
  file: string;
  line: number;
  code: string;
  type: SourceType;
  /** Backend steps after the source (a setter, a save, the route's write). */
  hops: TaintHop[];
  /** Constant text the backend always puts before the value (`"/uploads/" + name`). */
  prefix?: string;
}

/** What a store holds or a route reads from one: `key` names the store, `path` a field in it. */
export interface StoreRead {
  key: string;
  path: string[];
  /** Line of the read, for the path's hops. */
  file: string;
  line: number;
  code: string;
  method: string;
}

/**
 * An abstract value: which parts of it carry request data.
 *
 * - `whole`: the value itself, as text, does (a string built from a parameter).
 * - `fields`: these properties do, by lower-cased name. An entity bound from
 *   the request has one entry per bindable text field.
 * - `reads`: the value is what these stores hold (resolved once every save in
 *   the project is known).
 * - `opaque`: part of the value comes from a call the analysis does not model,
 *   so it cannot be called clean.
 */
export interface TV {
  whole?: Origin;
  fields?: Map<string, TV>;
  reads?: StoreRead[];
  opaque?: boolean;
}

/** One backend route: method, path and what its response carries. */
export interface BackendRoute {
  /** Upper-case HTTP methods, or `null` for any. */
  methods: Set<string> | null;
  /** Normalised path segments; `{}` is a path parameter. */
  segments: string[];
  file: string;
  /** Line of the route registration or handler declaration. */
  line: number;
  handler: string;
  /** What the response body carries; `null` when nothing in it is request data. */
  response: TV | null;
  /** Line where the handler writes or returns the response. */
  responseLine: number;
  /** The handler could not be found or read, so its response is unknown. */
  unresolved?: boolean;
}

/** A save of request data into a store, keyed by entity type, collection or table. */
export interface StoreWrite {
  key: string;
  value: TV;
}

/** A server-rendered view: the model attributes a handler gives a template. */
export interface ViewModel {
  /** View name as the handler returns it (`products/list`). */
  view: string;
  attrs: Map<string, { value: TV | null; file: string; line: number; code: string; method: string }>;
}

/** Everything one backend analyser found in one file. */
export interface BackendFacts {
  routes: BackendRoute[];
  writes: StoreWrite[];
  views: ViewModel[];
  /** Prefixes every route of the app is served under (`app.setGlobalPrefix('api')`). */
  globalPrefixes: string[];
}

export function emptyFacts(): BackendFacts {
  return { routes: [], writes: [], views: [], globalPrefixes: [] };
}
