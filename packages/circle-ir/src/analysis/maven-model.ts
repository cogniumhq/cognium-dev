/**
 * Section-aware Maven POM model parser and pure offline resolver.
 *
 * Unlike {@link parseMavenDependencies}, which flattens every `<dependency>`
 * block in a POM into one list, {@link parseMavenModel} keeps project
 * dependencies separate from `<dependencyManagement>` pins, imported BOMs
 * (`<scope>import</scope>`), `<build>` plugin dependencies, and `<profiles>`.
 *
 * Pure and filesystem-free: callers supply POM XML text (and for
 * {@link resolveMavenModelOffline}, a map of repository-relative POM paths to
 * XML text). Runs in linear time over the input with no super-linear regular
 * expressions.
 */

import { stripXmlComments, type ManifestWarning } from './sbom.js';

/** Coordinates of a Maven POM (`<project>` groupId / artifactId / version / packaging). */
export interface MavenCoords {
  /** Effective groupId (own `<groupId>`, falling back to `<parent><groupId>`). */
  groupId: string | null;
  /** Own `<artifactId>`. */
  artifactId: string | null;
  /** Effective version (own `<version>`, falling back to `<parent><version>`). */
  version: string | null;
  /** Own `<packaging>` as written, or `null` when omitted (Maven default is `jar`). */
  packaging: string | null;
}

/** A POM's `<parent>` declaration. */
export interface MavenParent {
  groupId: string | null;
  artifactId: string;
  version: string | null;
  /**
   * Relative path to the parent POM on disk, relative to this POM's directory.
   * Defaults to `'../pom.xml'` when `<relativePath>` is omitted.
   * `null` when `<relativePath/>` or `<relativePath></relativePath>` is empty
   * (telling Maven not to look on disk).
   */
  relativePath: string | null;
}

/** One `<exclusion>` inside a Maven `<dependency>`. */
export interface MavenExclusion {
  groupId: string;
  artifactId: string;
}

/** One `<dependency>` block parsed from a specific POM section. */
export interface MavenDependency {
  groupId: string;
  artifactId: string;
  /** Raw `<version>` as written (may contain `${...}`), or `null` when omitted. */
  version: string | null;
  /** Raw `<scope>` as written (e.g. `'compile'`, `'runtime'`, `'test'`, `'provided'`, `'import'`), or `null` when omitted. */
  scope: string | null;
  /** Raw `<type>` as written (e.g. `'jar'`, `'pom'`), or `null` when omitted. */
  type: string | null;
  /** Raw `<classifier>` as written, or `null` when omitted. */
  classifier: string | null;
  /** `true` when `<optional>true</optional>`. */
  optional: boolean;
  /** Declared `<exclusions><exclusion>` entries (may contain `*` wildcards). */
  exclusions: MavenExclusion[];
}

/** A POM's `<dependencyManagement>` section, with BOM imports separated from pins. */
export interface MavenDependencyManagement {
  /** Managed dependency pins (excludes `<scope>import</scope>` BOMs). */
  dependencies: MavenDependency[];
  /** Imported BOMs (`<scope>import</scope>` entries), in declaration order. */
  imports: MavenDependency[];
}

/** A `<profile>` declared under `<profiles>`. */
export interface MavenProfile {
  id: string | null;
  activeByDefault: boolean;
  properties: Map<string, string>;
  dependencies: MavenDependency[];
  dependencyManagement: MavenDependencyManagement;
  modules: string[];
}

/** Section-aware model of a single Maven `pom.xml`. */
export interface MavenModel {
  coords: MavenCoords;
  parent: MavenParent | null;
  /** Own `<properties>` (name -> raw value as written, before `${...}` expansion). */
  properties: Map<string, string>;
  /** Direct project `<dependencies>` (excludes `<dependencyManagement>`, `<build>`, and `<profiles>`). */
  dependencies: MavenDependency[];
  /** `<dependencyManagement>` pins and `<scope>import</scope>` BOMs. */
  dependencyManagement: MavenDependencyManagement;
  /** Plugin `<dependencies>` under `<build><plugins>` and `<build><pluginManagement>`. */
  pluginDependencies: MavenDependency[];
  /** Submodule paths declared under `<modules>`, in declaration order. */
  modules: string[];
  /** Profiles declared under `<profiles>`, kept separate from unconditional sections. */
  profiles: MavenProfile[];
}

/** Where a resolved dependency version came from in the offline Maven model. */
export type MavenVersionSource =
  | 'manifest'
  | 'property'
  | 'dependencyManagement'
  | 'parent';

/** Why a dependency version could not be resolved offline. */
export type MavenUnresolvedReason =
  | 'unresolved-property'
  | 'import-bom-offline'
  | 'missing-parent'
  | 'no-version';

/** A project dependency after offline property, management, and on-disk parent resolution. */
export interface ResolvedMavenDependency {
  groupId: string;
  artifactId: string;
  /** Raw `<version>` as written on the `<dependency>` (or `null` if inherited/omitted). */
  declaredVersion: string | null;
  /** Concrete resolved version, or `null` when offline resolution could not determine it. */
  resolvedVersion: string | null;
  /** Where `resolvedVersion` came from, or `null` when unresolved. */
  versionSource: MavenVersionSource | null;
  /** Reason `resolvedVersion` is `null`, or `null` when resolved. */
  unresolvedReason: MavenUnresolvedReason | null;
  /** Effective Maven scope (defaults to `'compile'` when neither dependency nor management sets one). */
  scope: string;
  /** Effective type (defaults to `'jar'`). */
  type: string;
  classifier: string | null;
  optional: boolean;
  exclusions: MavenExclusion[];
}

/** Options for {@link resolveMavenModelOffline}. */
export interface ResolveMavenOfflineOptions {
  /** Maximum on-disk parent hops to follow (default 10). */
  maxParentDepth?: number;
  /** Include `<profiles>` marked `<activeByDefault>true</activeByDefault>` (default `false`). */
  includeActiveByDefaultProfiles?: boolean;
  /** Callback for XML comment/CDATA warnings. */
  warn?: ManifestWarning;
}

/** Result of resolving a POM offline against a caller-supplied map of repository POMs. */
export interface ResolvedMavenModel {
  /** Repository-relative path of the resolved POM. */
  path: string;
  /** Effective coordinates (inheriting groupId/version from the parent chain when omitted). */
  coords: MavenCoords;
  /** The parsed model of this POM. */
  model: MavenModel;
  /** Paths of POMs in the resolved chain, starting with this POM and walking up to ancestors. */
  parentChain: string[];
  /** First parent reference that could not be resolved on disk (empty `relativePath`, missing file, or depth cap), or `null`. */
  unresolvedParent: MavenParent | null;
  /** Effective resolved properties (child overrides parent, built-in `project.*` included). */
  properties: Map<string, string>;
  /** Effective project dependencies with concrete versions where offline resolution succeeded. */
  dependencies: ResolvedMavenDependency[];
  /** Imported BOMs collected along the chain (child-first), with coordinates interpolated where possible. */
  bomImports: MavenDependency[];
  /** Submodule paths declared by this POM. */
  modules: string[];
}

// ---------------------------------------------------------------------------
// Linear-time XML element scanner (zero super-linear regexes)
// ---------------------------------------------------------------------------

interface XmlElement {
  rawName: string;
  localName: string;
  body: string;
  selfClosing: boolean;
}

function isNameChar(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 95 ||
    code === 45 ||
    code === 46 ||
    code === 58
  );
}

function isNameStartChar(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95
  );
}

function localTagName(raw: string): string {
  const colon = raw.indexOf(':');
  return colon === -1 ? raw : raw.slice(colon + 1);
}

/** Find the closing `>` of a tag starting at `start` (just after `<`), respecting quoted attributes. */
function findTagEnd(xml: string, start: number): number {
  let quote = 0;
  for (let i = start; i < xml.length; i++) {
    const ch = xml.charCodeAt(i);
    if (quote !== 0) {
      if (ch === quote) quote = 0;
      continue;
    }
    if (ch === 34 || ch === 39) {
      quote = ch;
    } else if (ch === 62) {
      return i;
    }
  }
  return -1;
}

/**
 * Extract direct child elements of an XML fragment in a single O(n) pass.
 * Preserves CDATA text, skips `<?...?>` and `<!...>`, and handles nested tags
 * with the same name as well as unclosed tags gracefully.
 */
function directChildren(xml: string): XmlElement[] {
  const out: XmlElement[] = [];
  const len = xml.length;
  let i = 0;

  while (i < len) {
    const lt = xml.indexOf('<', i);
    if (lt === -1) break;

    if (xml.startsWith('<![CDATA[', lt)) {
      const end = xml.indexOf(']]>', lt + 9);
      i = end === -1 ? len : end + 3;
      continue;
    }

    if (xml.charCodeAt(lt + 1) === 63) {
      const end = xml.indexOf('?>', lt + 2);
      i = end === -1 ? len : end + 2;
      continue;
    }

    if (xml.charCodeAt(lt + 1) === 33) {
      const end = xml.indexOf('>', lt + 2);
      i = end === -1 ? len : end + 1;
      continue;
    }

    if (xml.charCodeAt(lt + 1) === 47) {
      const end = xml.indexOf('>', lt + 2);
      i = end === -1 ? len : end + 1;
      continue;
    }

    const nameStart = lt + 1;
    if (nameStart >= len || !isNameStartChar(xml.charCodeAt(nameStart))) {
      i = lt + 1;
      continue;
    }
    let nameEnd = nameStart + 1;
    while (nameEnd < len && isNameChar(xml.charCodeAt(nameEnd))) nameEnd++;
    const rawName = xml.slice(nameStart, nameEnd);
    const localName = localTagName(rawName);

    const tagEnd = findTagEnd(xml, nameEnd);
    if (tagEnd === -1) break;

    let beforeGt = tagEnd - 1;
    while (beforeGt >= nameEnd && xml.charCodeAt(beforeGt) <= 32) beforeGt--;
    if (beforeGt >= nameEnd && xml.charCodeAt(beforeGt) === 47) {
      out.push({ rawName, localName, body: '', selfClosing: true });
      i = tagEnd + 1;
      continue;
    }

    const bodyStart = tagEnd + 1;
    let depth = 1;
    let cursor = bodyStart;
    let closeStart = -1;
    let closeAfter = len;

    while (cursor < len && depth > 0) {
      const nextLt = xml.indexOf('<', cursor);
      if (nextLt === -1) break;

      if (xml.startsWith('<![CDATA[', nextLt)) {
        const end = xml.indexOf(']]>', nextLt + 9);
        cursor = end === -1 ? len : end + 3;
        continue;
      }
      if (xml.charCodeAt(nextLt + 1) === 63) {
        const end = xml.indexOf('?>', nextLt + 2);
        cursor = end === -1 ? len : end + 2;
        continue;
      }
      if (xml.charCodeAt(nextLt + 1) === 33) {
        const end = xml.indexOf('>', nextLt + 2);
        cursor = end === -1 ? len : end + 1;
        continue;
      }

      const isClose = xml.charCodeAt(nextLt + 1) === 47;
      const nStart = isClose ? nextLt + 2 : nextLt + 1;
      if (nStart >= len || !isNameStartChar(xml.charCodeAt(nStart))) {
        cursor = nextLt + 1;
        continue;
      }
      let nEnd = nStart + 1;
      while (nEnd < len && isNameChar(xml.charCodeAt(nEnd))) nEnd++;
      const innerName = xml.slice(nStart, nEnd);
      const innerEnd = findTagEnd(xml, nEnd);
      if (innerEnd === -1) break;

      if (innerName === rawName) {
        if (isClose) {
          depth--;
          if (depth === 0) {
            closeStart = nextLt;
            closeAfter = innerEnd + 1;
            break;
          }
        } else {
          let bGt = innerEnd - 1;
          while (bGt >= nEnd && xml.charCodeAt(bGt) <= 32) bGt--;
          if (!(bGt >= nEnd && xml.charCodeAt(bGt) === 47)) {
            depth++;
          }
        }
      }
      cursor = innerEnd + 1;
    }

    const body = closeStart === -1 ? xml.slice(bodyStart) : xml.slice(bodyStart, closeStart);
    out.push({ rawName, localName, body, selfClosing: false });
    i = closeAfter;
  }

  return out;
}

/** Unwrap CDATA sections in leaf text and trim whitespace. */
function leafText(body: string): string {
  let text = body;
  if (text.includes('<![CDATA[')) {
    let rebuilt = '';
    let pos = 0;
    while (pos < text.length) {
      const start = text.indexOf('<![CDATA[', pos);
      if (start === -1) {
        rebuilt += text.slice(pos);
        break;
      }
      rebuilt += text.slice(pos, start);
      const end = text.indexOf(']]>', start + 9);
      if (end === -1) {
        rebuilt += text.slice(start + 9);
        break;
      }
      rebuilt += text.slice(start + 9, end);
      pos = end + 3;
    }
    text = rebuilt;
  }
  return text.trim();
}

function firstChildText(children: readonly XmlElement[], localName: string): string | null {
  for (const c of children) {
    if (c.localName === localName) {
      const t = leafText(c.body);
      return t.length > 0 ? t : null;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Section parsers
// ---------------------------------------------------------------------------

function parseExclusions(exclusionsBody: string): MavenExclusion[] {
  const out: MavenExclusion[] = [];
  for (const el of directChildren(exclusionsBody)) {
    if (el.localName !== 'exclusion') continue;
    const fields = directChildren(el.body);
    const groupId = firstChildText(fields, 'groupId');
    const artifactId = firstChildText(fields, 'artifactId');
    if (groupId && artifactId) out.push({ groupId, artifactId });
  }
  return out;
}

function parseDependencyBlock(depBody: string): MavenDependency | null {
  const fields = directChildren(depBody);
  const groupId = firstChildText(fields, 'groupId');
  const artifactId = firstChildText(fields, 'artifactId');
  if (!groupId || !artifactId) return null;

  const version = firstChildText(fields, 'version');
  const scope = firstChildText(fields, 'scope');
  const type = firstChildText(fields, 'type');
  const classifier = firstChildText(fields, 'classifier');
  const optional = firstChildText(fields, 'optional')?.toLowerCase() === 'true';

  const exclusions: MavenExclusion[] = [];
  for (const f of fields) {
    if (f.localName === 'exclusions') {
      exclusions.push(...parseExclusions(f.body));
    }
  }

  return { groupId, artifactId, version, scope, type, classifier, optional, exclusions };
}

function parseDependenciesSection(depsBody: string): MavenDependency[] {
  const out: MavenDependency[] = [];
  for (const el of directChildren(depsBody)) {
    if (el.localName !== 'dependency') continue;
    const d = parseDependencyBlock(el.body);
    if (d) out.push(d);
  }
  return out;
}

function parseDependencyManagementSection(mgmtBody: string): MavenDependencyManagement {
  const dependencies: MavenDependency[] = [];
  const imports: MavenDependency[] = [];
  for (const el of directChildren(mgmtBody)) {
    if (el.localName !== 'dependencies') continue;
    for (const d of parseDependenciesSection(el.body)) {
      if (d.scope === 'import') {
        imports.push(d);
      } else {
        dependencies.push(d);
      }
    }
  }
  return { dependencies, imports };
}

function parsePropertiesSection(propsBody: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const el of directChildren(propsBody)) {
    out.set(el.rawName, el.selfClosing ? '' : leafText(el.body));
  }
  return out;
}

function parseModulesSection(modulesBody: string): string[] {
  const out: string[] = [];
  for (const el of directChildren(modulesBody)) {
    if (el.localName !== 'module') continue;
    const t = leafText(el.body);
    if (t) out.push(t);
  }
  return out;
}

function parsePluginsSection(pluginsBody: string): MavenDependency[] {
  const out: MavenDependency[] = [];
  for (const plugin of directChildren(pluginsBody)) {
    if (plugin.localName !== 'plugin') continue;
    for (const field of directChildren(plugin.body)) {
      if (field.localName === 'dependencies') {
        out.push(...parseDependenciesSection(field.body));
      }
    }
  }
  return out;
}

function parseBuildPluginDependencies(buildBody: string): MavenDependency[] {
  const out: MavenDependency[] = [];
  for (const el of directChildren(buildBody)) {
    if (el.localName === 'plugins') {
      out.push(...parsePluginsSection(el.body));
    } else if (el.localName === 'pluginManagement') {
      for (const pmChild of directChildren(el.body)) {
        if (pmChild.localName === 'plugins') {
          out.push(...parsePluginsSection(pmChild.body));
        }
      }
    }
  }
  return out;
}

function parseParentSection(parentBody: string): MavenParent | null {
  const fields = directChildren(parentBody);
  const artifactId = firstChildText(fields, 'artifactId');
  if (!artifactId) return null;
  const groupId = firstChildText(fields, 'groupId');
  const version = firstChildText(fields, 'version');

  let relativePath: string | null = '../pom.xml';
  for (const f of fields) {
    if (f.localName === 'relativePath') {
      const t = f.selfClosing ? '' : leafText(f.body);
      relativePath = t.length > 0 ? t : null;
      break;
    }
  }
  return { groupId, artifactId, version, relativePath };
}

function parseProfileBlock(profileBody: string): MavenProfile {
  const fields = directChildren(profileBody);
  const id = firstChildText(fields, 'id');
  let activeByDefault = false;
  const properties = new Map<string, string>();
  const dependencies: MavenDependency[] = [];
  const dmDeps: MavenDependency[] = [];
  const dmImports: MavenDependency[] = [];
  const modules: string[] = [];

  for (const f of fields) {
    switch (f.localName) {
      case 'activation': {
        const actFields = directChildren(f.body);
        if (firstChildText(actFields, 'activeByDefault')?.toLowerCase() === 'true') {
          activeByDefault = true;
        }
        break;
      }
      case 'properties': {
        for (const [k, v] of parsePropertiesSection(f.body)) properties.set(k, v);
        break;
      }
      case 'dependencies':
        dependencies.push(...parseDependenciesSection(f.body));
        break;
      case 'dependencyManagement': {
        const dm = parseDependencyManagementSection(f.body);
        dmDeps.push(...dm.dependencies);
        dmImports.push(...dm.imports);
        break;
      }
      case 'modules':
        modules.push(...parseModulesSection(f.body));
        break;
    }
  }

  return {
    id,
    activeByDefault,
    properties,
    dependencies,
    dependencyManagement: { dependencies: dmDeps, imports: dmImports },
    modules,
  };
}

// ---------------------------------------------------------------------------
// Public API: parseMavenModel
// ---------------------------------------------------------------------------

/**
 * Parse a Maven `pom.xml` into a section-aware {@link MavenModel}.
 *
 * Comments are stripped first using the same single-pass XML comment/CDATA
 * handler as {@link parseMavenDependencies}; unterminated comments or CDATA
 * sections are reported to `warn`.
 */
export function parseMavenModel(rawPomXml: string, warn?: ManifestWarning): MavenModel {
  const empty: MavenModel = {
    coords: { groupId: null, artifactId: null, version: null, packaging: null },
    parent: null,
    properties: new Map(),
    dependencies: [],
    dependencyManagement: { dependencies: [], imports: [] },
    pluginDependencies: [],
    modules: [],
    profiles: [],
  };
  if (!rawPomXml) return empty;

  const xml = stripXmlComments(rawPomXml, 'keep', warn);
  const topElements = directChildren(xml);
  const projectEl = topElements.find((e) => e.localName === 'project');
  const fields = projectEl ? directChildren(projectEl.body) : topElements;

  let ownGroupId: string | null = null;
  let ownArtifactId: string | null = null;
  let ownVersion: string | null = null;
  let ownPackaging: string | null = null;
  let parent: MavenParent | null = null;
  const properties = new Map<string, string>();
  const dependencies: MavenDependency[] = [];
  const dmDeps: MavenDependency[] = [];
  const dmImports: MavenDependency[] = [];
  const pluginDependencies: MavenDependency[] = [];
  const modules: string[] = [];
  const profiles: MavenProfile[] = [];

  for (const f of fields) {
    switch (f.localName) {
      case 'groupId':
        ownGroupId = ownGroupId ?? (leafText(f.body) || null);
        break;
      case 'artifactId':
        ownArtifactId = ownArtifactId ?? (leafText(f.body) || null);
        break;
      case 'version':
        ownVersion = ownVersion ?? (leafText(f.body) || null);
        break;
      case 'packaging':
        ownPackaging = ownPackaging ?? (leafText(f.body) || null);
        break;
      case 'parent':
        parent = parent ?? parseParentSection(f.body);
        break;
      case 'properties':
        for (const [k, v] of parsePropertiesSection(f.body)) properties.set(k, v);
        break;
      case 'dependencies':
        dependencies.push(...parseDependenciesSection(f.body));
        break;
      case 'dependencyManagement': {
        const dm = parseDependencyManagementSection(f.body);
        dmDeps.push(...dm.dependencies);
        dmImports.push(...dm.imports);
        break;
      }
      case 'build':
        pluginDependencies.push(...parseBuildPluginDependencies(f.body));
        break;
      case 'modules':
        modules.push(...parseModulesSection(f.body));
        break;
      case 'profiles':
        for (const p of directChildren(f.body)) {
          if (p.localName === 'profile') profiles.push(parseProfileBlock(p.body));
        }
        break;
    }
  }

  const coords: MavenCoords = {
    groupId: ownGroupId ?? parent?.groupId ?? null,
    artifactId: ownArtifactId,
    version: ownVersion ?? parent?.version ?? null,
    packaging: ownPackaging,
  };

  return {
    coords,
    parent,
    properties,
    dependencies,
    dependencyManagement: { dependencies: dmDeps, imports: dmImports },
    pluginDependencies,
    modules,
    profiles,
  };
}

// ---------------------------------------------------------------------------
// Property interpolation (cycle-guarded, bounded)
// ---------------------------------------------------------------------------

/** Maximum length of a resolved Maven property value (guards exponential expansion). */
const MAX_PROPERTY_VALUE = 256;

/**
 * Expand `${name}` placeholders across a Maven property map.
 *
 * A property that references an undefined name, references itself (directly or
 * transitively), or expands beyond 256 characters is omitted from the result.
 */
export function resolveMavenProperties(raw: ReadonlyMap<string, string>): Map<string, string> {
  const done = new Map<string, string | null>();
  const resolveName = (name: string): string | null => {
    const known = done.get(name);
    if (known !== undefined) return known;
    const value = raw.get(name);
    if (value === undefined) return null;
    done.set(name, null);
    const expanded = expandPlaceholders(value, resolveName);
    const result =
      expanded !== null && expanded.length <= MAX_PROPERTY_VALUE && !expanded.includes('${')
        ? expanded
        : null;
    done.set(name, result);
    return result;
  };

  const resolved = new Map<string, string>();
  for (const name of raw.keys()) {
    const v = resolveName(name);
    if (v !== null) resolved.set(name, v);
  }
  return resolved;
}

/** Linear-time `${...}` placeholder expander (no regex). */
function expandPlaceholders(
  input: string,
  lookup: (name: string) => string | null,
): string | null {
  if (!input.includes('${')) return input;
  let out = '';
  let i = 0;
  while (i < input.length) {
    const start = input.indexOf('${', i);
    if (start === -1) {
      out += input.slice(i);
      break;
    }
    out += input.slice(i, start);
    const end = input.indexOf('}', start + 2);
    if (end === -1) return null;
    const ref = input.slice(start + 2, end);
    if (!ref || ref.includes('${')) return null;
    const replacement = lookup(ref);
    if (replacement === null) return null;
    out += replacement;
    if (out.length > MAX_PROPERTY_VALUE) return null;
    i = end + 1;
  }
  return out;
}

/**
 * Interpolate every `${name}` in `value` against a resolved property map.
 * Returns `{ value, resolved: true }` when all placeholders resolved (or none
 * were present), else `{ value: original, resolved: false }`.
 */
export function interpolateMavenValue(
  value: string,
  props: ReadonlyMap<string, string>,
): { value: string; resolved: boolean } {
  if (!value.includes('${')) return { value, resolved: true };
  const expanded = expandPlaceholders(value, (ref) => props.get(ref) ?? null);
  if (expanded === null || expanded.length > MAX_PROPERTY_VALUE || expanded.includes('${')) {
    return { value, resolved: false };
  }
  return { value: expanded, resolved: true };
}

// ---------------------------------------------------------------------------
// Offline multi-module / parent-chain resolver
// ---------------------------------------------------------------------------

/** Normalize a POSIX repository-relative path (no `node:path` dependency). */
function normalizePosixPath(p: string): string {
  const parts = p.replace(/\\/g, '/').split('/');
  const stack: string[] = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (stack.length > 0 && stack[stack.length - 1] !== '..') stack.pop();
      else stack.push('..');
    } else {
      stack.push(part);
    }
  }
  return stack.join('/');
}

function dirnamePosix(p: string): string {
  const norm = normalizePosixPath(p);
  const idx = norm.lastIndexOf('/');
  return idx === -1 ? '' : norm.slice(0, idx);
}

function resolveRelativePomPath(fromPomPath: string, relativePath: string): string[] {
  const dir = dirnamePosix(fromPomPath);
  const joined = normalizePosixPath(dir ? `${dir}/${relativePath}` : relativePath);
  if (joined.endsWith('.xml')) return [joined];
  return [joined ? `${joined}/pom.xml` : 'pom.xml', joined];
}

function managementKey(dep: Pick<MavenDependency, 'groupId' | 'artifactId' | 'type' | 'classifier'>): string {
  const type = dep.type ?? 'jar';
  const classifier = dep.classifier ?? '';
  return `${dep.groupId}:${dep.artifactId}:${type}:${classifier}`;
}

function builtInPropertiesFor(coords: MavenCoords, parent: MavenParent | null): Map<string, string> {
  const map = new Map<string, string>();
  if (coords.groupId) {
    map.set('project.groupId', coords.groupId);
    map.set('pom.groupId', coords.groupId);
  }
  if (coords.artifactId) {
    map.set('project.artifactId', coords.artifactId);
    map.set('pom.artifactId', coords.artifactId);
  }
  if (coords.version) {
    map.set('project.version', coords.version);
    map.set('pom.version', coords.version);
  }
  if (parent?.groupId) map.set('project.parent.groupId', parent.groupId);
  if (parent?.artifactId) map.set('project.parent.artifactId', parent.artifactId);
  if (parent?.version) map.set('project.parent.version', parent.version);
  return map;
}

/**
 * Resolve a POM offline against a caller-supplied map of repository POMs
 * (`repoRelativePath -> rawPomXml`).
 *
 * Follows `<parent><relativePath>` up to `maxParentDepth` (default 10),
 * merges properties and `<dependencyManagement>` with Maven precedence (child
 * over parent), and resolves each project dependency's version without ever
 * dropping a dependency or guessing an unknown version.
 */
interface ParentChainEntry {
  path: string;
  model: MavenModel;
}

type ManagedPin = {
  dep: MavenDependency;
  source: 'dependencyManagement' | 'parent';
};

function findMatchingParentPom(
  currentPath: string,
  parentRef: MavenParent,
  normalizedPoms: ReadonlyMap<string, string>,
  visited: ReadonlySet<string>,
  warn?: ManifestWarning,
): ParentChainEntry | null {
  if (parentRef.relativePath === null) return null;
  const candidates = resolveRelativePomPath(currentPath, parentRef.relativePath);
  for (const candPath of candidates) {
    const candXml = normalizedPoms.get(candPath);
    if (candXml === undefined || visited.has(candPath)) continue;
    const candModel = parseMavenModel(candXml, warn);
    if (candModel.coords.artifactId !== parentRef.artifactId) continue;
    if (parentRef.groupId && candModel.coords.groupId && candModel.coords.groupId !== parentRef.groupId) {
      continue;
    }
    return { path: candPath, model: candModel };
  }
  return null;
}

function walkMavenParentChain(
  startPath: string,
  startModel: MavenModel,
  normalizedPoms: ReadonlyMap<string, string>,
  maxParentDepth: number,
  warn?: ManifestWarning,
): { chain: ParentChainEntry[]; unresolvedParent: MavenParent | null } {
  const chain: ParentChainEntry[] = [{ path: startPath, model: startModel }];
  const visited = new Set<string>([startPath]);
  let unresolvedParent: MavenParent | null = null;

  for (let depth = 0; depth < maxParentDepth; depth++) {
    const current = chain[chain.length - 1];
    const parentRef = current.model.parent;
    if (!parentRef) break;
    const matched = findMatchingParentPom(current.path, parentRef, normalizedPoms, visited, warn);
    if (!matched) {
      unresolvedParent = parentRef;
      break;
    }
    visited.add(matched.path);
    chain.push(matched);
  }

  if (!unresolvedParent && chain.length > maxParentDepth && chain[chain.length - 1].model.parent) {
    unresolvedParent = chain[chain.length - 1].model.parent;
  }

  return { chain, unresolvedParent };
}

function mergeMavenChainProperties(
  chain: readonly ParentChainEntry[],
  rawCoords: MavenCoords,
  includeActiveProfiles: boolean,
): Map<string, string> {
  const mergedRawProps = new Map<string, string>(builtInPropertiesFor(rawCoords, chain[0].model.parent));
  for (let i = chain.length - 1; i >= 0; i--) {
    for (const [k, v] of chain[i].model.properties) mergedRawProps.set(k, v);
    if (!includeActiveProfiles) continue;
    for (const prof of chain[i].model.profiles) {
      if (!prof.activeByDefault) continue;
      for (const [k, v] of prof.properties) mergedRawProps.set(k, v);
    }
  }
  return resolveMavenProperties(mergedRawProps);
}

function collectManagedDependencies(
  chain: readonly ParentChainEntry[],
  properties: ReadonlyMap<string, string>,
  includeActiveProfiles: boolean,
): { managedPins: Map<string, ManagedPin>; bomImports: MavenDependency[] } {
  const managedPins = new Map<string, ManagedPin>();
  const bomImports: MavenDependency[] = [];

  const recordManagement = (
    dm: MavenDependencyManagement,
    source: 'dependencyManagement' | 'parent',
  ): void => {
    for (const pin of dm.dependencies) {
      const g = interpolateMavenValue(pin.groupId, properties).value;
      const a = interpolateMavenValue(pin.artifactId, properties).value;
      const key = managementKey({ groupId: g, artifactId: a, type: pin.type, classifier: pin.classifier });
      if (!managedPins.has(key)) {
        managedPins.set(key, { dep: { ...pin, groupId: g, artifactId: a }, source });
      }
    }
    for (const imp of dm.imports) {
      const g = interpolateMavenValue(imp.groupId, properties).value;
      const a = interpolateMavenValue(imp.artifactId, properties).value;
      const v = imp.version ? interpolateMavenValue(imp.version, properties).value : null;
      bomImports.push({ ...imp, groupId: g, artifactId: a, version: v });
    }
  };

  for (let i = 0; i < chain.length; i++) {
    const src: 'dependencyManagement' | 'parent' = i === 0 ? 'dependencyManagement' : 'parent';
    recordManagement(chain[i].model.dependencyManagement, src);
    if (!includeActiveProfiles) continue;
    for (const prof of chain[i].model.profiles) {
      if (prof.activeByDefault) recordManagement(prof.dependencyManagement, src);
    }
  }

  return { managedPins, bomImports };
}

/**
 * Declared dependencies of the effective model, one per management key
 * (groupId:artifactId:type:classifier). `chain` is ordered child first, then
 * each ancestor, so the first declaration seen for a key wins: a child's
 * `<dependency>` overrides an inherited one with the same key, as in Maven's
 * inheritance merge. This is not Maven's "nearest definition" rule, which
 * picks between transitive versions in the dependency graph and is out of
 * scope here (no transitive resolution).
 */
function collectDeclaredDependencies(
  chain: readonly ParentChainEntry[],
  properties: ReadonlyMap<string, string>,
  includeActiveProfiles: boolean,
): MavenDependency[] {
  const rawDeps: MavenDependency[] = [];
  const seenDepKeys = new Set<string>();
  const addDeps = (deps: readonly MavenDependency[]): void => {
    for (const d of deps) {
      const g = interpolateMavenValue(d.groupId, properties).value;
      const a = interpolateMavenValue(d.artifactId, properties).value;
      const key = managementKey({ groupId: g, artifactId: a, type: d.type, classifier: d.classifier });
      if (seenDepKeys.has(key)) continue;
      seenDepKeys.add(key);
      rawDeps.push({ ...d, groupId: g, artifactId: a });
    }
  };
  for (let i = 0; i < chain.length; i++) {
    addDeps(chain[i].model.dependencies);
    if (!includeActiveProfiles) continue;
    for (const prof of chain[i].model.profiles) {
      if (prof.activeByDefault) addDeps(prof.dependencies);
    }
  }
  return rawDeps;
}

function resolveSingleDependency(
  d: MavenDependency,
  managed: ManagedPin | undefined,
  properties: ReadonlyMap<string, string>,
  hasBomImports: boolean,
  hasUnresolvedParent: boolean,
): ResolvedMavenDependency {
  const base = {
    groupId: d.groupId,
    artifactId: d.artifactId,
    scope: d.scope ?? managed?.dep.scope ?? 'compile',
    type: d.type ?? 'jar',
    classifier: d.classifier,
    optional: d.optional,
    exclusions: d.exclusions.length > 0 ? d.exclusions : (managed?.dep.exclusions ?? []),
  };

  if (d.version !== null) {
    if (!d.version.includes('${')) {
      return {
        ...base,
        declaredVersion: d.version,
        resolvedVersion: d.version,
        versionSource: 'manifest',
        unresolvedReason: null,
      };
    }
    const interp = interpolateMavenValue(d.version, properties);
    return {
      ...base,
      declaredVersion: d.version,
      resolvedVersion: interp.resolved ? interp.value : null,
      versionSource: interp.resolved ? 'property' : null,
      unresolvedReason: interp.resolved ? null : 'unresolved-property',
    };
  }

  if (managed?.dep.version) {
    const interp = interpolateMavenValue(managed.dep.version, properties);
    return {
      ...base,
      declaredVersion: null,
      resolvedVersion: interp.resolved ? interp.value : null,
      versionSource: interp.resolved ? managed.source : null,
      unresolvedReason: interp.resolved ? null : 'unresolved-property',
    };
  }

  const unresolvedReason: MavenUnresolvedReason = hasBomImports
    ? 'import-bom-offline'
    : hasUnresolvedParent
      ? 'missing-parent'
      : 'no-version';

  return {
    ...base,
    declaredVersion: null,
    resolvedVersion: null,
    versionSource: null,
    unresolvedReason,
  };
}

function collectEffectiveModules(startModel: MavenModel, includeActiveProfiles: boolean): string[] {
  const modules = [...startModel.modules];
  if (!includeActiveProfiles) return modules;
  for (const prof of startModel.profiles) {
    if (!prof.activeByDefault) continue;
    for (const mod of prof.modules) {
      if (!modules.includes(mod)) modules.push(mod);
    }
  }
  return modules;
}

export function resolveMavenModelOffline(
  pomPath: string,
  poms: ReadonlyMap<string, string>,
  options: ResolveMavenOfflineOptions = {},
): ResolvedMavenModel {
  const maxParentDepth = options.maxParentDepth ?? 10;
  const includeActiveProfiles = options.includeActiveByDefaultProfiles ?? false;

  const normalizedPoms = new Map<string, string>();
  for (const [k, v] of poms) normalizedPoms.set(normalizePosixPath(k), v);

  const startPath = normalizePosixPath(pomPath);
  const startXml = normalizedPoms.get(startPath) ?? '';
  const startModel = parseMavenModel(startXml, options.warn);

  const { chain, unresolvedParent } = walkMavenParentChain(
    startPath,
    startModel,
    normalizedPoms,
    maxParentDepth,
    options.warn,
  );

  let effGroupId = startModel.coords.groupId;
  let effVersion = startModel.coords.version;
  for (let i = 1; i < chain.length && (!effGroupId || !effVersion); i++) {
    effGroupId = effGroupId ?? chain[i].model.coords.groupId;
    effVersion = effVersion ?? chain[i].model.coords.version;
  }
  const rawCoords: MavenCoords = {
    groupId: effGroupId,
    artifactId: startModel.coords.artifactId,
    version: effVersion,
    packaging: startModel.coords.packaging,
  };

  const properties = mergeMavenChainProperties(chain, rawCoords, includeActiveProfiles);

  const coords: MavenCoords = {
    groupId: rawCoords.groupId ? interpolateMavenValue(rawCoords.groupId, properties).value : null,
    artifactId: rawCoords.artifactId ? interpolateMavenValue(rawCoords.artifactId, properties).value : null,
    version: rawCoords.version ? interpolateMavenValue(rawCoords.version, properties).value : null,
    packaging: rawCoords.packaging,
  };

  const { managedPins, bomImports } = collectManagedDependencies(chain, properties, includeActiveProfiles);
  const rawDeps = collectDeclaredDependencies(chain, properties, includeActiveProfiles);
  const dependencies = rawDeps.map((d) =>
    resolveSingleDependency(d, managedPins.get(managementKey(d)), properties, bomImports.length > 0, unresolvedParent !== null),
  );
  const modules = collectEffectiveModules(startModel, includeActiveProfiles);

  return {
    path: startPath,
    coords,
    model: startModel,
    parentChain: chain.map((c) => c.path),
    unresolvedParent,
    properties,
    dependencies,
    bomImports,
    modules,
  };
}
