/**
 * QE coverage-grower tests for dependency-manifest resolvers used by
 * the deserialization-safety gate.
 *
 * Focus: abstain-vs-resolve boundaries — unresolved property refs,
 * unreferenced catalog entries, missing version aliases, empty
 * inputs, non-registry npm sources, and explicit unsafe-loader /
 * safe-constructor signals in source files.
 */
import { describe, it, expect } from 'vitest';
import {
  resolveFastjsonFromPom,
  resolveFastjsonFromGradle,
  resolveFastjsonFromGradleCatalog,
  resolvePyYamlFromRequirements,
  resolvePyYamlFromPyproject,
  isPyYamlVersionSafeByDefault,
  fileHasUnsafePyYamlLoader,
  resolveDepFromPackageJson,
  fileReenablesFastjsonAutotype,
  fileEnablesJacksonPolymorphism,
  fileConfiguresSnakeYamlSafely,
} from '../../src/analysis/dependency-versions.js';

describe('QE dependency-versions: Fastjson from pom.xml', () => {
  it('returns null for an empty pom', () => {
    expect(resolveFastjsonFromPom('')).toBeNull();
  });

  it('resolves a property-pinned _noneautotype version', () => {
    const pom = '<properties><fastjson.version>1.2.83_noneautotype</fastjson.version></properties>';
    expect(resolveFastjsonFromPom(pom)).toEqual({ version: '1.2.83_noneautotype', noneAutotype: true });
  });

  it('resolves an inline dependency version', () => {
    const pom = '<dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.85</version></dependency>';
    expect(resolveFastjsonFromPom(pom)).toEqual({ version: '1.2.85', noneAutotype: false });
  });

  it('skips other dependencies and resolves fastjson2', () => {
    const pom = '<dependency><groupId>org.x</groupId><artifactId>y</artifactId><version>1</version></dependency>'
      + '<dependency><groupId>com.alibaba</groupId><artifactId>fastjson2</artifactId><version>2.0.1_noneautotype</version></dependency>';
    expect(resolveFastjsonFromPom(pom)).toEqual({ version: '2.0.1_noneautotype', noneAutotype: true });
  });

  it('continues past a com.alibaba block with another artifact', () => {
    const pom = '<dependency><groupId>com.alibaba</groupId><artifactId>other</artifactId><version>1</version></dependency>';
    expect(resolveFastjsonFromPom(pom)).toBeNull();
  });

  it('continues past a fastjson block with no version element', () => {
    const pom = '<dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId></dependency>';
    expect(resolveFastjsonFromPom(pom)).toBeNull();
  });

  it('returns null for an unresolved ${...} version reference', () => {
    const pom = '<dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>${fastjson.version}</version></dependency>';
    expect(resolveFastjsonFromPom(pom)).toBeNull();
  });
});

describe('QE dependency-versions: Fastjson from Gradle', () => {
  it('returns null for an empty build script', () => {
    expect(resolveFastjsonFromGradle('')).toBeNull();
  });

  it('returns null when a property reference has no definition', () => {
    expect(resolveFastjsonFromGradle('implementation "com.alibaba:fastjson:${fastjsonVersion}"')).toBeNull();
  });

  it('resolves a direct literal (control)', () => {
    expect(resolveFastjsonFromGradle("implementation 'com.alibaba:fastjson:1.2.83_noneautotype'")).toEqual({
      version: '1.2.83_noneautotype', noneAutotype: true,
    });
  });
});

describe('QE dependency-versions: Fastjson from Gradle catalog', () => {
  const tomlInline = '[libraries]\nfastjson = { module = "com.alibaba:fastjson", version = "1.2.83" }\n';

  it('returns null when either input is empty', () => {
    expect(resolveFastjsonFromGradleCatalog('', tomlInline)).toBeNull();
    expect(resolveFastjsonFromGradleCatalog('implementation libs.fastjson', '')).toBeNull();
  });

  it('returns null without a [libraries] block', () => {
    expect(resolveFastjsonFromGradleCatalog('implementation libs.fastjson', '[versions]\nfastjson="1.0"\n')).toBeNull();
  });

  it('returns null when no library entry maps to com.alibaba:fastjson', () => {
    const toml = '[libraries]\nother = { module = "org:x:1" }\n';
    expect(resolveFastjsonFromGradleCatalog('implementation libs.fastjson', toml)).toBeNull();
  });

  it('returns null for an unreferenced catalog entry', () => {
    expect(resolveFastjsonFromGradleCatalog('implementation "x"', tomlInline)).toBeNull();
  });

  it('resolves an inline catalog version when referenced (control)', () => {
    expect(resolveFastjsonFromGradleCatalog('implementation libs.fastjson', tomlInline)).toEqual({
      version: '1.2.83', noneAutotype: false,
    });
  });

  it('returns null when the entry has neither version nor version.ref', () => {
    const toml = '[libraries]\nfastjson = { module = "com.alibaba:fastjson" }\n';
    expect(resolveFastjsonFromGradleCatalog('implementation libs.fastjson', toml)).toBeNull();
  });

  it('returns null when version.ref has no [versions] block', () => {
    const toml = '[libraries]\nfastjson = { module = "com.alibaba:fastjson", version.ref = "fastjson" }\n';
    expect(resolveFastjsonFromGradleCatalog('implementation libs.fastjson', toml)).toBeNull();
  });

  it('returns null when the version alias is absent from [versions]', () => {
    const toml = '[libraries]\nfastjson = { module = "com.alibaba:fastjson", version.ref = "fj" }\n[versions]\nother="1.0"\n';
    expect(resolveFastjsonFromGradleCatalog('implementation libs.fastjson', toml)).toBeNull();
  });

  it('resolves a version.ref alias (control)', () => {
    const toml = '[libraries]\nfastjson = { module = "com.alibaba:fastjson", version.ref = "fj" }\n[versions]\nfj="1.2.83_noneautotype"\n';
    expect(resolveFastjsonFromGradleCatalog('implementation libs.fastjson', toml)).toEqual({
      version: '1.2.83_noneautotype', noneAutotype: true,
    });
  });
});

describe('QE dependency-versions: PyYAML resolution', () => {
  it('returns null for empty requirements / pyproject text', () => {
    expect(resolvePyYamlFromRequirements('')).toBeNull();
    expect(resolvePyYamlFromPyproject('')).toBeNull();
  });

  it('skips comments, blank and -r lines in requirements', () => {
    expect(resolvePyYamlFromRequirements('-r other.txt\n# comment\n\nPyYAML==6.0.1\n')).toEqual({
      version: '6.0.1', safeByDefault: true,
    });
  });

  it('returns null for a pyproject with no PyYAML entry', () => {
    expect(resolvePyYamlFromPyproject('[project]\nname="x"\n')).toBeNull();
  });

  it('treats malformed versions as unsafe by default', () => {
    expect(isPyYamlVersionSafeByDefault('x.y')).toBe(false);
    expect(isPyYamlVersionSafeByDefault('')).toBe(false);
    expect(isPyYamlVersionSafeByDefault('5.9')).toBe(false);
    expect(isPyYamlVersionSafeByDefault('6')).toBe(true);
  });
});

describe('QE dependency-versions: unsafe PyYAML loader window', () => {
  it('finds Loader=yaml.Loader on the closing line of a call', () => {
    expect(fileHasUnsafePyYamlLoader(['x = yaml.load(y,', ' Loader=yaml.Loader)', 'y=1'], 1)).toBe(true);
  });

  it('stops at a bare closing paren before a later unsafe Loader', () => {
    expect(fileHasUnsafePyYamlLoader(['x = yaml.load(y,', ' SafeLoader)', 'Loader=Loader'], 1)).toBe(false);
  });
});

describe('QE dependency-versions: npm dep resolution edges', () => {
  it('returns null for JSON null and JSON array manifests', () => {
    expect(resolveDepFromPackageJson('null', 'x')).toBeNull();
    expect(resolveDepFromPackageJson('[]', 'x')).toBeNull();
  });

  it('returns null for a non-string version value', () => {
    expect(resolveDepFromPackageJson('{"dependencies":{"x":123}}', 'x')).toBeNull();
  });

  it('returns null for git@ and other non-registry sources', () => {
    expect(resolveDepFromPackageJson('{"dependencies":{"x":"git@github.com:a/b.git"}}', 'x')).toBeNull();
  });

  it('returns null for an npm: alias without a version', () => {
    expect(resolveDepFromPackageJson('{"dependencies":{"x":"npm:otherpkg"}}', 'x')).toBeNull();
  });

  it('keeps an npm: alias that carries a version', () => {
    expect(resolveDepFromPackageJson('{"dependencies":{"x":"npm:otherpkg@2.0.0"}}', 'x')).toEqual({
      version: 'npm:otherpkg@2.0.0', section: 'dependencies',
    });
  });
});

describe('QE dependency-versions: in-file deserialization signals', () => {
  it('Fastjson: empty source never re-enables autotype', () => {
    expect(fileReenablesFastjsonAutotype('')).toBe(false);
    expect(fileReenablesFastjsonAutotype('ParserConfig.getGlobalInstance().setAutoTypeSupport(true);')).toBe(true);
    expect(fileReenablesFastjsonAutotype('ParserConfig.getGlobalInstance().setAutoTypeSupport(false);')).toBe(false);
  });

  it('Jackson: empty source enables nothing', () => {
    expect(fileEnablesJacksonPolymorphism('')).toBe(false);
    expect(fileEnablesJacksonPolymorphism('mapper.readValue(x)')).toBe(false);
  });

  it.each([
    ['legacy enableDefaultTyping', 'mapper.enableDefaultTyping(x)'],
    ['activateDefaultTyping', 'mapper.activateDefaultTyping(ptv)'],
    ['activateDefaultTypingAsProperty', 'mapper.activateDefaultTypingAsProperty(x)'],
    ['setDefaultTyping', 'mapper.setDefaultTyping(x)'],
    ['DefaultTypeResolverBuilder', 'new DefaultTypeResolverBuilder()'],
    ['@JsonTypeInfo', '@JsonTypeInfo(use=Id.CLASS)'],
  ])('Jackson polymorphism via %s', (_name, source) => {
    expect(fileEnablesJacksonPolymorphism(source)).toBe(true);
  });

  it('SnakeYAML: empty source is not safe; SafeConstructor forms are', () => {
    expect(fileConfiguresSnakeYamlSafely('')).toBe(false);
    expect(fileConfiguresSnakeYamlSafely('new Yaml(new Constructor())')).toBe(false);
    expect(fileConfiguresSnakeYamlSafely('new Yaml(new SafeConstructor())')).toBe(true);
    expect(fileConfiguresSnakeYamlSafely('SafeConstructor sc = make();')).toBe(true);
  });
});
