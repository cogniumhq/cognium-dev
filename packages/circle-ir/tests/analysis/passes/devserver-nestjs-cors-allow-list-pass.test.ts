import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'devserver-nestjs-cors-allow-list';
const on = { devserverNestjsCorsAllowList: true };
async function hits(code: string, file: string, options: Record<string, unknown> = on) {
  const lang = file.endsWith('.ts') ? 'typescript' : 'javascript';
  return ((await analyze(code, file, lang, options as any)).findings ?? []).filter((f) => f.rule_id === RULE);
}

describe('DevserverNestjsCorsAllowListPass (pass 157, CWE-942, opt-in)', () => {
  it.each([
    ["React Vite true","vite.config.ts","export default { server: { cors: true } };"],
    ["Vue Vite wildcard","vite.config.js","import vue from '@vitejs/plugin-vue';\nimport { defineConfig } from 'vite';\nexport default defineConfig({ plugins: [vue()], server: { cors: { origin: '*' } } });"],
    ["Vite preview","vite.config.ts","export default { preview: { cors: { origin: true, credentials: true } } };"],
    ["Vite header","vite.config.ts","export default { server: { headers: { 'Access-Control-Allow-Origin': '*' } } };"],
    ["Vite constant","vite.config.ts","const corsOptions = { origin: '*' };\nexport default { server: { cors: corsOptions } };"],
    ["Vue CLI","vue.config.js","module.exports = { devServer: { headers: { 'Access-Control-Allow-Origin': '*' } } };"],
    ["Webpack","webpack.config.js","module.exports = { devServer: { headers: { 'access-control-allow-origin': '*' } } };"],
    ["Nest default","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\napp.enableCors();\n"],
    ["Nest empty","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\napp.enableCors({});\n"],
    ["Nest wildcard","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\napp.enableCors({ origin: '*' });\n"],
    ["Nest reflected","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\napp.enableCors({ origin: true, credentials: true });\n"],
    ["Nest missing origin","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\napp.enableCors({ methods: ['GET', 'POST'] });\n"],
    ["Nest array","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\napp.enableCors({ origin: ['https://app.example.com', '*'] });\n"],
    ["Nest constant","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\nconst options = { origin: '*' };\napp.enableCors(options);\n"],
    ["Nest factory","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\nconst app = await NestFactory.create(AppModule, { cors: true });\n"],
    ["Nest factory options","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\nconst app = await NestFactory.create(AppModule, { cors: { origin: '*' } });\n"],
    ["Nest gateway","src/events.gateway.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\n@WebSocketGateway(3000, { cors: { origin: '*' } })\nclass EventsGateway {}\n"],
  ])('reports %s', async (_name, file, code) => {
    const found = await hits(code!, file!);
    expect(found).toHaveLength(1);
    expect(found[0]!.cwe).toBe('CWE-942');
  });

  it.each([
    ["Vite default","vite.config.ts","export default { server: { port: 3000 } };"],
    ["Vite disabled","vite.config.ts","export default { server: { cors: false } };"],
    ["Vite restricted","vite.config.ts","export default { server: { cors: { origin: ['https://app.example.com'] } } };"],
    ["Vite expression","vite.config.ts","export default { server: { cors: { origin: config.origin } } };"],
    ["Vite shorthand","vite.config.ts","export default { server: { cors: { origin } } };"],
    ["Vite spread","vite.config.ts","export default { server: { cors: { ...shared } } };"],
    ["Vite proxy request header","vite.config.ts","export default { server: { proxy: { '/api': { target: 'http://localhost:3000', headers: { 'Access-Control-Allow-Origin': '*' } } } } };"],
    ["Vue restricted","vue.config.js","module.exports = { devServer: { headers: { 'Access-Control-Allow-Origin': 'https://app.example.com' } } };"],
    ["Nest restricted","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\napp.enableCors({ origin: 'https://app.example.com' });\n"],
    ["Nest callback","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\napp.enableCors({ origin: (origin, cb) => cb(null, allowed.includes(origin)) });\n"],
    ["Nest spread","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\napp.enableCors({ ...options, credentials: true });\n"],
    ["Nest unknown","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\napp.enableCors(getOptions());\n"],
    ["Nest disabled","src/main.ts","import { NestFactory } from '@nestjs/core';\nimport { WebSocketGateway } from '@nestjs/websockets';\nconst app = await NestFactory.create(AppModule, { cors: false });\n"],
    ["comment","vite.config.ts","// export default { server: { cors: true } };\nexport default {};"],
    ["unrelated","src/config.js","export default { server: { cors: true } }; app.enableCors();"],
    ["test","tests/vite.config.ts","export default { server: { cors: true } };"],
  ])('ignores %s', async (_name, file, code) => {
    expect(await hits(code!, file!)).toHaveLength(0);
  });

  it('is off by default and respects disabledPasses', async () => {
    const code = "export default { server: { cors: true } };";
    expect(await hits(code, 'vite.config.ts', {})).toHaveLength(0);
    expect(await hits(code, 'vite.config.ts', { ...on, disabledPasses: [RULE] })).toHaveLength(0);
  });
});
