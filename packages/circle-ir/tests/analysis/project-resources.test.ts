/**
 * project-resources.ts: the resource list, resource scan and project noise
 * gates exported for callers that analyse files one by one.
 * Every credential below is fabricated.
 */
import { describe, it, expect } from 'vitest';
import {
  isProjectResourceFile, isDotResourceName, scanProjectResources, applyProjectNoiseGates, INTERNAL_MARKER_TYPES,
} from '../../src/index.js';

describe('isProjectResourceFile', () => {
  it('matches the CLI resource list', () => {
    for (const p of ['src/main/resources/application.properties', 'config/application-dev.yml', 'docker-compose.yaml',
      '.env', 'deploy/.env.local', 'prod.env', 'pom.xml', 'build.gradle', 'app/build.gradle.kts', 'Info.plist', 'api/openapi.json']) {
      expect(isProjectResourceFile(p), p).toBe(true);
    }
    for (const p of ['pnpm-lock.yaml', 'web/yarn.lock', 'foo-lock.yml', 'src/App.java', 'settings.py', 'README.md']) {
      expect(isProjectResourceFile(p), p).toBe(false);
    }
    expect(isDotResourceName('.env')).toBe(true);
    expect(isDotResourceName('.env.production')).toBe(true);
    expect(isDotResourceName('.envrc')).toBe(false);
    expect(isDotResourceName('.gitignore')).toBe(false);
  });
  it('lists external_taint_escape as an internal marker', () => {
    expect(INTERNAL_MARKER_TYPES.has('external_taint_escape')).toBe(true);
  });
});

describe('scanProjectResources', () => {
  it('scans config files and skips non-config resources', () => {
    const res = new Map([
      ['src/main/resources/application.yml', 'spring:\n  datasource:\n    password: Sup3rS3cretDbPw\n'],
      ['pom.xml', '<project><artifactId>x</artifactId></project>'],
    ]);
    const fs = scanProjectResources(res);
    expect(fs.map(f => [f.file, f.line, f.rule_id, f.cwe])).toEqual([
      ['src/main/resources/application.yml', 3, 'hardcoded-credential', 'CWE-798'],
    ]);
  });
});

interface F { rule: string; file: string; msg?: string }
const opts = (sources: Record<string, string>, resources?: Record<string, string>) => ({
  ruleOf: (f: F) => f.rule,
  fileOf: (f: F) => f.file,
  sourceLinesByFile: new Map(Object.entries(sources).map(([k, v]) => [k, v.split('\n')])),
  resources: resources ? new Map(Object.entries(resources)) : undefined,
});

describe('applyProjectNoiseGates', () => {
  const xfo = (file: string): F => ({ rule: 'missing-x-frame-options', file });
  const other: F = { rule: 'sql_injection', file: 'b.js' };

  it('drops framing findings when the project has a framing defence', () => {
    const fs = [xfo('a.js'), other, xfo('b.js')];
    const kept = applyProjectNoiseGates(fs, opts({ 'a.js': "app.use(helmet());", 'b.js': 'x' }));
    expect(kept).toEqual([other]);
  });

  it('keeps one framing finding per project otherwise and reports the count', () => {
    const fs = [xfo('b.js'), other, xfo('a.js')];
    const collapsed: Array<[F, number]> = [];
    const kept = applyProjectNoiseGates(fs, { ...opts({ 'a.js': 'x', 'b.js': 'y' }), onCollapsed: (f, n) => collapsed.push([f, n]) });
    expect(kept).toEqual([other, fs[2]]);
    expect(collapsed).toEqual([[fs[2], 2]]);
  });

  it('drops spring4shell only when the build pins a fixed Spring', () => {
    const s4s: F = { rule: 'spring4shell', file: 'C.java' };
    const fixed = '<project><parent><artifactId>spring-boot-starter-parent</artifactId><version>2.7.18</version></parent></project>';
    const old = '<project><parent><artifactId>spring-boot-starter-parent</artifactId><version>2.5.6</version></parent></project>';
    expect(applyProjectNoiseGates([s4s], opts({ 'C.java': 'x' }, { 'pom.xml': fixed }))).toEqual([]);
    expect(applyProjectNoiseGates([s4s], opts({ 'C.java': 'x' }, { 'pom.xml': old }))).toEqual([s4s]);
    expect(applyProjectNoiseGates([s4s], opts({ 'C.java': 'x' }))).toEqual([s4s]);
  });

  it('honours disabled passes', () => {
    const fs = [xfo('a.js')];
    expect(applyProjectNoiseGates(fs, { ...opts({ 'a.js': 'helmet()' }), disabledPasses: ['security-headers'] })).toEqual(fs);
  });
});
