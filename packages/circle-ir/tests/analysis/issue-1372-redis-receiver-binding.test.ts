/**
 * cognium-dev#1372 — a JS/TS Redis / Memcached client read is a db_input
 * source whatever the receiver is named, when the file imports a cache client
 * module AND binds the receiver to a client. A parameter merely named
 * `client`, an axios instance, or a Map stays a non-source.
 */
import { describe, it, beforeAll, expect } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';
import {
  isJsKvClientBinding,
  isJsKvClientRead,
  jsKvReceiverName,
} from '../../src/analysis/js-kv-client-binding.js';

type Result = Awaited<ReturnType<typeof analyze>>;
const dbInputSources = (r: Result) => (r.taint.sources ?? []).filter(s => s.type === 'db_input');
const dbInputFlows = (r: Result) => (r.taint.flows ?? []).filter(f => f.source_type === 'db_input');

describe('#1372 JS/TS cache client reads keyed on the receiver binding', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  describe('positive: bound cache client', () => {
    it('createClient-bound `client` seeds db_input and reaches a sink', async () => {
      const code = `const { exec } = require('child_process');
const { createClient } = require('redis');
const client = createClient();

async function runJob(key) {
  const val = await client.get(key);
  exec('sh -c ' + val);
}
module.exports = { runJob };
`;
      const r = await analyze(code, 'job.js', 'javascript');
      const srcs = dbInputSources(r);
      expect(srcs).toHaveLength(1);
      expect(srcs[0].line).toBe(6);
      expect(dbInputFlows(r).length).toBeGreaterThan(0);
    });

    it('`await redis.createClient()` with ESM import', async () => {
      const code = `import redis from 'redis';
import { exec } from 'child_process';
const store = await redis.createClient();
export async function run(k) {
  const v = await store.hGet('jobs', k);
  exec(v);
}
`;
      const r = await analyze(code, 'job.mjs', 'javascript');
      expect(dbInputSources(r)).toHaveLength(1);
    });

    it('`new Redis()`-bound `redis` (ioredis) seeds db_input', async () => {
      const code = `const Redis = require('ioredis');
const { exec } = require('child_process');
const redis = new Redis();

async function runJob(key) {
  const val = await redis.get(key);
  exec('sh -c ' + val);
}
module.exports = { runJob };
`;
      const r = await analyze(code, 'job.js', 'javascript');
      expect(dbInputSources(r)).toHaveLength(1);
      expect(dbInputFlows(r).length).toBeGreaterThan(0);
    });

    it('`this.client = createClient()` then `this.client.get` (TypeScript)', async () => {
      const code = `import { createClient } from 'redis';
import { exec } from 'child_process';

export class Worker {
  private client;
  constructor() {
    this.client = createClient();
  }
  async run(key: string) {
    const val = await this.client.get(key);
    exec('sh -c ' + val);
  }
}
`;
      const r = await analyze(code, 'worker.ts', 'typescript');
      const srcs = dbInputSources(r);
      expect(srcs).toHaveLength(1);
      expect(srcs[0].line).toBe(10);
    });

    it('`.duplicate()` of a bound client seeds db_input', async () => {
      const code = `const { createClient } = require('redis');
const { exec } = require('child_process');
const base = createClient();
const sub = base.duplicate();

async function runJob(key) {
  const val = await sub.lRange(key, 0, -1);
  exec('sh -c ' + val);
}
module.exports = { runJob };
`;
      const r = await analyze(code, 'job.js', 'javascript');
      expect(dbInputSources(r)).toHaveLength(1);
    });

    it('`new Memcached()`-bound receiver seeds db_input', async () => {
      const code = `const Memcached = require('memcached');
const mc = new Memcached('localhost:11211');
function load(key) {
  return mc.get(key);
}
module.exports = { load };
`;
      const r = await analyze(code, 'mc.js', 'javascript');
      expect(dbInputSources(r)).toHaveLength(1);
    });

    it('`cache = createClient()` keeps working (#818 src14)', async () => {
      const code = `const { createClient } = require('redis');
const { exec } = require('child_process');
const cache = createClient();
async function runJob() {
  const val = await cache.get('user:cmd');
  exec('sh -c ' + val);
}
module.exports = { runJob };
`;
      const r = await analyze(code, 'cache.js', 'javascript');
      expect(dbInputSources(r)).toHaveLength(1);
    });
    it('`this.cache = createClient()` then `this.cache.get` is kept', async () => {
      const code = `const { createClient } = require('redis');
class Store {
  constructor() {
    this.cache = createClient();
  }
  async load(key) {
    return this.cache.get(key);
  }
}
module.exports = { Store };
`;
      const r = await analyze(code, 'store.js', 'javascript');
      expect(dbInputSources(r)).toHaveLength(1);
    });
  });

  describe('negative: no client binding evidence', () => {
    it('untyped `client` parameter with no import', async () => {
      const code = `function handler(client, key) {
  return client.get(key);
}
module.exports = { handler };
`;
      const r = await analyze(code, 'h.js', 'javascript');
      expect(dbInputSources(r)).toHaveLength(0);
    });

    it('untyped `client` parameter with a redis import but no binding', async () => {
      const code = `const redis = require('redis');
const { exec } = require('child_process');
async function handler(client, key) {
  const v = await client.get(key);
  exec(v);
}
module.exports = { handler, redis };
`;
      const r = await analyze(code, 'h.js', 'javascript');
      expect(dbInputSources(r)).toHaveLength(0);
    });

    it('axios `client.get(url)` with `const client = axios.create()`', async () => {
      const code = `const axios = require('axios');
const client = axios.create({ baseURL: 'https://api.example.com' });
async function fetchUser(id) {
  const res = await client.get('/users/' + id);
  return res.data;
}
module.exports = { fetchUser };
`;
      const r = await analyze(code, 'api.js', 'javascript');
      expect(dbInputSources(r)).toHaveLength(0);
    });

    it('`const client = new Map()` even with a redis import', async () => {
      const code = `const redis = require('redis');
const client = new Map();
function lookup(key) {
  return client.get(key);
}
module.exports = { lookup, redis };
`;
      const r = await analyze(code, 'map.js', 'javascript');
      expect(dbInputSources(r)).toHaveLength(0);
    });

    it('createClient binding without a cache client import', async () => {
      const code = `const { createClient } = require('./http');
const client = createClient();
function lookup(key) {
  return client.get(key);
}
module.exports = { lookup };
`;
      const r = await analyze(code, 'http-client.js', 'javascript');
      expect(dbInputSources(r)).toHaveLength(0);
    });
  });

  describe('helpers', () => {
    it('jsKvReceiverName accepts bare and this.x receivers only', () => {
      expect(jsKvReceiverName('client')).toBe('client');
      expect(jsKvReceiverName('this.client')).toBe('client');
      expect(jsKvReceiverName('this.#client')).toBe('client');
      expect(jsKvReceiverName('opts.client')).toBeNull();
      expect(jsKvReceiverName('getClient()')).toBeNull();
      expect(jsKvReceiverName(null)).toBeNull();
    });

    it('isJsKvClientBinding ignores property assignments on other objects', () => {
      expect(isJsKvClientBinding('client', ['opts.client = createClient();'])).toBe(false);
      expect(isJsKvClientBinding('client', ['const client: RedisClientType = createClient();'])).toBe(true);
      expect(isJsKvClientBinding('a', ['const a = a.duplicate();'])).toBe(false);
    });

    it('isJsKvClientRead requires a read method and the import', () => {
      const lines = ['const client = createClient();'];
      const imports = [{ imported_name: 'createClient', from_package: 'redis', alias: null, is_wildcard: false, line_number: 1 }];
      expect(isJsKvClientRead('get', 'client', lines, imports)).toBe(true);
      expect(isJsKvClientRead('set', 'client', lines, imports)).toBe(false);
      expect(isJsKvClientRead('get', 'client', lines, [])).toBe(false);
      expect(isJsKvClientRead('get', 'client', undefined, imports)).toBe(false);
    });
  });
});
