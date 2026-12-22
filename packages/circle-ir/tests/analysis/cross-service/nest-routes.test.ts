/**
 * Where a NestJS app serves its controllers' routes: the global prefix
 * (`setGlobalPrefix`, with `exclude`) and URI versioning (`enableVersioning`,
 * `defaultVersion`, `@Controller({ version })`, `@Version()`), read from the
 * bootstrap file.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer } from '../../../src/analyzer.js';
import { parse, disposeTree } from '../../../src/core/parser.js';
import { analyzeNestFile, nestApps } from '../../../src/analysis/cross-service/js-backend.js';
import { lines } from './helpers.js';

async function routes(main: string | null, controller: string): Promise<string[]> {
  const m = main === null ? null : await parse(main, 'typescript');
  const c = await parse(controller, 'typescript');
  try {
    const apps = m ? nestApps(m.rootNode) : [];
    return analyzeNestFile('c.controller.ts', c.rootNode, controller.split('\n'), apps)
      .map(r => `${r.methods ? [...r.methods].join('|') : 'ANY'} /${r.segments.join('/')} ${r.handler}`)
      .sort();
  } finally {
    if (m) disposeTree(m);
    disposeTree(c);
  }
}

const bootstrap = (...body: string[]): string => lines(
  "import { RequestMethod, VersioningType } from '@nestjs/common';",
  "import { NestFactory } from '@nestjs/core';",
  "import { AppModule } from './app.module';",
  'async function bootstrap() {',
  '  const app = await NestFactory.create(AppModule);',
  ...body.map(b => `  ${b}`),
  '  await app.listen(3000);',
  '}',
  'bootstrap();',
);

const accounts = lines(
  "import { Controller, Get, Query, Version, VERSION_NEUTRAL } from '@nestjs/common';",
  "@Controller('accounts')",
  'export class AccountsController {',
  "  @Get('welcome/text')",
  "  welcome(@Query('handle') handle: string): string { return handle; }",
  "  @Version('2')",
  "  @Get('welcome/text')",
  "  welcomeNext(@Query('handle') handle: string): string { return handle; }",
  '  @Version(VERSION_NEUTRAL)',
  "  @Get('ping')",
  "  ping(): string { return 'pong'; }",
  '}',
);

beforeAll(async () => {
  await initAnalyzer();
});

describe('NestJS routes', () => {
  it('a global prefix held in a const, and URI versioning with a default version', async () => {
    expect(await routes(bootstrap(
      "const globalPrefix = 'api';",
      'app.setGlobalPrefix(globalPrefix);',
      "app.enableVersioning({ type: VersioningType.URI, defaultVersion: '1' });",
    ), accounts)).toEqual([
      'GET /api/accounts/ping ping',
      'GET /api/v1/accounts/welcome/text welcome',
      'GET /api/v2/accounts/welcome/text welcomeNext',
    ]);
  });

  it('without enableVersioning, @Version() adds no segment; without a bootstrap file, routes are as declared', async () => {
    expect(await routes(bootstrap("app.setGlobalPrefix('api');"), accounts)).toEqual([
      'GET /api/accounts/ping ping',
      'GET /api/accounts/welcome/text welcome',
      'GET /api/accounts/welcome/text welcomeNext',
    ]);
    expect(await routes(null, accounts)).toContain('GET /accounts/welcome/text welcome');
  });

  it('a controller version, a version list, VERSION_NEUTRAL as default, another prefix and none', async () => {
    const items = lines(
      "import { Controller, Get } from '@nestjs/common';",
      "@Controller({ path: 'items', version: ['1', '2'] })",
      'export class ItemsController {',
      '  @Get()',
      "  all(): string[] { return []; }",
      '}',
    );
    expect(await routes(bootstrap("app.enableVersioning({ type: VersioningType.URI, defaultVersion: VERSION_NEUTRAL });"), items))
      .toEqual(['GET /v1/items all', 'GET /v2/items all']);
    expect(await routes(bootstrap("app.enableVersioning({ type: VersioningType.URI, defaultVersion: VERSION_NEUTRAL });"), accounts))
      .toEqual(['GET /accounts/ping ping', 'GET /accounts/welcome/text welcome', 'GET /v2/accounts/welcome/text welcomeNext']);
    expect(await routes(bootstrap("app.enableVersioning({ type: VersioningType.URI, prefix: 'version' });"), items))
      .toEqual(['GET /version1/items all', 'GET /version2/items all']);
    expect(await routes(bootstrap('app.enableVersioning({ type: VersioningType.URI, prefix: false });'), items))
      .toEqual(['GET /1/items all', 'GET /2/items all']);
    // `enableVersioning()` versions by URI; a header or media-type version adds no segment.
    expect(await routes(bootstrap('app.enableVersioning();'), items)).toEqual(['GET /v1/items all', 'GET /v2/items all']);
    expect(await routes(bootstrap("app.enableVersioning({ type: VersioningType.HEADER, header: 'X-Version' });"), items))
      .toEqual(['GET /items all']);
  });

  it('routes the global prefix excludes, by path, method or wildcard; a default the code gives', async () => {
    const misc = lines(
      "import { Controller, Get, Post } from '@nestjs/common';",
      "@Controller('')",
      'export class MiscController {',
      "  @Get('health') health(): string { return 'ok'; }",
      "  @Get('items/:id') one(): string { return 'x'; }",
      "  @Post('items/:id') save(): string { return 'x'; }",
      "  @Get('docs/intro') intro(): string { return 'x'; }",
      "  @Get('other') other(): string { return 'x'; }",
      '}',
    );
    expect(await routes(bootstrap(
      "app.setGlobalPrefix(process.env.API_PREFIX || 'api', { exclude: ['health', { path: 'items/:id', method: RequestMethod.GET }, 'docs/(.*)'] });",
    ), misc)).toEqual([
      'GET /api/other other',
      'GET /docs/intro intro',
      'GET /health health',
      'GET /items/{} one',
      'POST /api/items/{} save',
    ]);
  });
});
