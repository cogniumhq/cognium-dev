import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'spring-cross-origin-allow-list';
const FILE = 'src/main/java/com/example/web/NoteController.java';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { springCrossOriginAllowList: true };
const run = async (code: string, file = FILE) => hits(await analyze(code, file, 'java', on));

const controller = (classAnn: string, methodAnn: string) => [
  'package com.example.web;',
  'import org.springframework.web.bind.annotation.*;',
  '@RestController',
  classAnn,
  'class NoteController {',
  `  ${methodAnn}`,
  '  @GetMapping("/notes") String list() { return ""; }',
  '}',
  '',
].join('\n');

const config = (chain: string) => [
  'package com.example.config;',
  'import org.springframework.web.servlet.config.annotation.CorsRegistry;',
  'import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;',
  'class WebConfig implements WebMvcConfigurer {',
  '  public void addCorsMappings(CorsRegistry registry) {',
  `    ${chain}`,
  '  }',
  '}',
  '',
].join('\n');

describe('SpringCrossOriginAllowListPass (pass 150, CWE-942, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(controller('@CrossOrigin', ''), FILE, 'java'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    expect(hits(await analyze(controller('@CrossOrigin', ''), FILE, 'java', { ...on, disabledPasses: [RULE] }))).toHaveLength(0);
  });

  it('reports @CrossOrigin with no origins, on the class or a handler, at its line', async () => {
    const c = await run(controller('@CrossOrigin', ''));
    expect(c).toHaveLength(1);
    expect(c[0].line).toBe(4);
    expect(c[0].cwe).toBe('CWE-942');
    expect(c[0].severity).toBe('medium');
    const m = await run(controller('', '@CrossOrigin(maxAge = 3600)'));
    expect(m).toHaveLength(1);
    expect(m[0].line).toBe(6);
  });

  it('reports origins or originPatterns holding "*", high only for a pattern with credentials', async () => {
    expect(await run(controller('@CrossOrigin(origins = "*")', ''))).toHaveLength(1);
    expect(await run(controller('@CrossOrigin("*")', ''))).toHaveLength(1);
    expect(await run(controller('@CrossOrigin(origins = {"https://a.example.com", "*"})', ''))).toHaveLength(1);
    const p = await run(controller('@CrossOrigin(originPatterns = "*", allowCredentials = "true")', ''));
    expect(p).toHaveLength(1);
    expect(p[0].severity).toBe('high');
    // Spring refuses origins "*" with credentials at run time: medium
    expect((await run(controller('@CrossOrigin(origins = "*", allowCredentials = "true")', '')))[0].severity).toBe('medium');
  });

  it('reports a global mapping and CorsConfiguration setters given "*"', async () => {
    expect(await run(config('registry.addMapping("/**").allowedOrigins("*");'), 'src/main/java/com/example/config/WebConfig.java')).toHaveLength(1);
    const h = await run(config('registry.addMapping("/api/**").allowedOriginPatterns("*").allowedMethods("*").allowCredentials(true);'), 'src/main/java/com/example/config/WebConfig.java');
    expect(h).toHaveLength(1);
    expect(h[0].severity).toBe('high');
    const cc = [
      'package com.example.config;',
      'import java.util.List;',
      'import org.springframework.web.cors.CorsConfiguration;',
      'class Cors {',
      '  CorsConfiguration c() {',
      '    CorsConfiguration config = new CorsConfiguration();',
      '    config.setAllowedOrigins(List.of("*"));',
      '    config.addAllowedOriginPattern("*");',
      '    return config;',
      '  }',
      '}',
      '',
    ].join('\n');
    const two = await run(cc, 'src/main/java/com/example/config/Cors.java');
    expect(two).toHaveLength(2);
    expect(two.map((f) => f.severity)).toEqual(['medium', 'medium']);
    // a pattern "*" with setAllowCredentials(true) on the same object: high; origins "*" stays medium
    const withCookies = cc.replace('    return config;', '    config.setAllowCredentials(true);\n    return config;');
    expect((await run(withCookies, 'src/main/java/com/example/config/Cors.java')).map((f) => f.severity)).toEqual(['medium', 'high']);
  });

  it('is quiet for explicit origins, constants and property placeholders', async () => {
    expect(await run(controller('@CrossOrigin(origins = "https://app.example.com")', ''))).toHaveLength(0);
    expect(await run(controller('@CrossOrigin(origins = {"https://a.example.com", "https://b.example.com"}, allowCredentials = "true")', ''))).toHaveLength(0);
    expect(await run(controller('@CrossOrigin(origins = ALLOWED_ORIGINS)', ''))).toHaveLength(0);
    expect(await run(controller('@CrossOrigin(origins = "${app.cors.origins}")', ''))).toHaveLength(0);
    expect(await run(controller('@CrossOrigin(originPatterns = "https://*.example.com")', ''))).toHaveLength(0);
    expect(await run(config('registry.addMapping("/**").allowedOrigins("https://app.example.com");'), 'src/main/java/com/example/config/WebConfig.java')).toHaveLength(0);
    expect(await run(config('registry.addMapping("/**").allowedOrigins(origins);'), 'src/main/java/com/example/config/WebConfig.java')).toHaveLength(0);
  });

  it('is quiet for text, other receivers, tests and other languages', async () => {
    const text = [
      'package com.example.web;',
      '// @CrossOrigin(origins = "*") was removed',
      'class Notes {',
      '  String s = "@CrossOrigin(origins = \\"*\\")";',
      '  void f(Builder b) { b.allowedOrigins("*"); list.setAllowedOrigins(List.of("*")); }',
      '}',
      '',
    ].join('\n');
    expect(await run(text)).toHaveLength(0);
    expect(await run(controller('@CrossOrigin', ''), 'src/test/java/com/example/web/NoteControllerTest.java')).toHaveLength(0);
    expect(hits(await analyze('app.use(cors());\n', 'app/server.js', 'javascript', on))).toHaveLength(0);
  });

  it('stays fast on a large controller', async () => {
    const lines = ['package com.example.web;', 'import org.springframework.web.bind.annotation.*;', '@RestController', 'class Big {'];
    for (let i = 0; i < 300; i++) lines.push(`  @CrossOrigin(origins = "https://a${i}.example.com")`, `  @GetMapping("/p${i}") String p${i}() { return ""; }`);
    lines.push('  @CrossOrigin', '  @GetMapping("/open") String open() { return ""; }', '}', '');
    const t0 = Date.now();
    const h = await run(lines.join('\n'));
    const ms = Date.now() - t0;
    expect(h).toHaveLength(1);
    expect(ms).toBeLessThan(30000);
  });
});
