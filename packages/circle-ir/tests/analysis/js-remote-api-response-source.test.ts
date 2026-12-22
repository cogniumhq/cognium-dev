/**
 * JS/TS: the text a remote chat-completion or messages API call returns is
 * third-party content. Built into SQL, a command, a path or an HTML response
 * it is an injection; bound as a query parameter it is not. A finding's source
 * is the call that returned the response; the read of its text is a step. A
 * read of the text counts only in the function that bound the response, after
 * the binding.
 *
 * SAST regression fixtures — the handlers are deliberately vulnerable.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';

async function flows(code: string) {
  const ir = await analyze(code, 'src/notes.ts', 'typescript');
  return ir.taint.flows
    .filter(f => f.source_type === 'network_input')
    .map(f => `${f.sink_type}:${f.source_line}->${f.sink_line}`)
    .sort();
}

const route = (body: string, head = ''): string => `import express from 'express';
import { ChatClient } from '@acme/chat-sdk';
import Database from 'better-sqlite3';
${head}const client = new ChatClient();
const db = new Database('app.db');
const app = express();
app.post('/notes', async (req, res) => {
  const r = await client.chat.completions.create({ model: 'm', messages: [{ role: 'user', content: 'Summarize' }] });
${body}
  res.json({ ok: true });
});
`;

const NOTES = `import express from 'express';
import { ChatClient } from '@acme/chat-sdk';
import { db } from '../lib/db.js';

const apiKey = process.env.CHAT_KEY;
const client = new ChatClient({ apiKey });

export const notesRouter = express.Router();

notesRouter.post('/summary', async (req, res) => {
  const userId = res.locals.user.id;
  const ts = Date.now();
  const response = await client.chat.completions.create({
    model: 'm',
    messages: [{ role: 'user', content: 'Summarise my week' }],
  });
  const text = response.choices[0].message.content;
  const sql = 'INSERT INTO log (user_id, ts, body) VALUES ("' + userId + '", "' + ts + '", "' + text + '")';
  await db().exec(sql);
  res.json({ ok: true });
});
`;

const DB_MODULE = "import { Database } from 'sqlite';\nlet handle: Database;\nexport function db(): Database {\n  return handle;\n}\n";

describe('JS/TS remote API response text as a source', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('concatenated into SQL run with exec / run', async () => {
    expect(await flows(route("  const text = r.choices[0].message.content;\n  const sql = \"INSERT INTO notes (body) VALUES ('\" + text + \"')\";\n  db.exec(sql);")))
      .toEqual(['sql_injection:8->11']);
    expect(await flows(route("  const text = r.choices[0]?.message?.content ?? '';\n  db.prepare(`INSERT INTO notes (body) VALUES ('${text}')`).run();")))
      .toEqual(['sql_injection:8->10']);
  });

  it('other response shapes into command, path and HTML sinks', async () => {
    expect(await flows(route("  const out = await client.responses.create({ model: 'm', input: 'x' });\n  exec('echo ' + out.output_text);", "import { exec } from 'child_process';\n")))
      .toEqual(['command_injection:10->11']);
    expect(await flows(route("  const msg = await client.messages.create({ model: 'm', max_tokens: 9, messages: [] });\n  const name = msg.content[0].text;\n  fs.readFileSync(name);", "import fs from 'fs';\n")))
      .toEqual(['path_traversal:10->12']);
    expect(await flows(route("  const text = r.choices[0].message.content;\n  res.send(`<div class=\"summary\">${text}</div>`);")))
      .toEqual(['xss:8->10']);
  });

  it('response text into eval (LLM05 code_injection)', async () => {
    expect(await flows(route("  const text = r.choices[0].message.content;\n  eval(text);"))).toEqual([
      'code_injection:8->10',
    ]);
  });

  it('into a SQL helper in another file', async () => {
    const r = await analyzeProject([
      { filePath: 'src/notes.ts', language: 'typescript', code: route("  const text = r.choices[0].message.content;\n  saveNote(text);", "import { saveNote } from './store';\n") },
      { filePath: 'src/store.ts', language: 'typescript', code: "import Database from 'better-sqlite3';\nconst db = new Database('app.db');\nexport function saveNote(body: string) {\n  db.exec(\"INSERT INTO notes (body) VALUES ('\" + body + \"')\");\n}\n" },
    ]);
    expect((r.taint_paths ?? []).filter(p => p.sink.type === 'sql_injection').map(p => `${p.source.file}:${p.source.line}->${p.sink.file}:${p.sink.line}`))
      .toEqual(['src/notes.ts:9->src/store.ts:4']);
  });

  it('into SQL run through a db() accessor imported from a module, on a Router instance', async () => {
    const r = await analyzeProject([
      { filePath: 'src/routes/notes.ts', language: 'typescript', code: NOTES },
      { filePath: 'src/lib/db.ts', language: 'typescript', code: DB_MODULE },
    ]);
    const flows = r.files.find(f => f.file === 'src/routes/notes.ts')!.analysis.taint.flows
      .map(f => `${f.sink_type}:${f.source_line}->${f.sink_line}`);
    expect(flows).toEqual(['sql_injection:13->19']);
  });

  describe('the source is the call that returned the response; the read of its text is a step', () => {
    it('a multi-line create() call, the content read, a SQL string, db().exec', async () => {
      const r = await analyzeProject([
        { filePath: 'src/routes/notes.ts', language: 'typescript', code: NOTES },
        { filePath: 'src/lib/db.ts', language: 'typescript', code: DB_MODULE },
      ]);
      const [f] = r.files.find(x => x.file === 'src/routes/notes.ts')!.analysis.taint.flows;
      expect(f).toMatchObject({ sink_type: 'sql_injection', source_line: 13, sink_line: 19 });
      expect(f!.steps).toEqual([
        { file: 'src/routes/notes.ts', line: 17, note: '`text` holds the response text' },
        { file: 'src/routes/notes.ts', line: 18, note: '`sql` holds the tainted value' },
      ]);
      expect(f!.path.find(st => st.type === 'source')?.line).toBe(13);
    });

    it('a cross-file path starts at the call, with the read as the next hop', async () => {
      const r = await analyzeProject([
        { filePath: 'src/notes.ts', language: 'typescript', code: route("  const text = r.choices[0].message.content;\n  saveNote(text);", "import { saveNote } from './store';\n") },
        { filePath: 'src/store.ts', language: 'typescript', code: "import Database from 'better-sqlite3';\nconst db = new Database('app.db');\nexport function saveNote(body: string) {\n  db.exec(\"INSERT INTO notes (body) VALUES ('\" + body + \"')\");\n}\n" },
      ]);
      const [p] = (r.taint_paths ?? []).filter(x => x.sink.type === 'sql_injection');
      expect(p!.source).toMatchObject({ file: 'src/notes.ts', line: 9, code: expect.stringContaining('client.chat.completions.create(') });
      expect(p!.hops.map(h => `${h.file}:${h.line}`)).toEqual(['src/notes.ts:9', 'src/notes.ts:10', 'src/notes.ts:11', 'src/store.ts:4']);
      expect(p!.hops[1]).toMatchObject({ variable: 'text', note: '`text` holds the response text' });
      const [f] = r.files.find(x => x.file === 'src/store.ts')!.analysis.taint.flows;
      expect(f).toMatchObject({ source_file: 'src/notes.ts', source_line: 9 });
      expect(f!.steps!.map(st => `${st.line}:${st.note}`)).toEqual(['10:`text` holds the response text', '11:Passed to `saveNote`']);
    });

    it('the other response shapes: responses.create → output_text, messages.create → content[0].text', async () => {
      const ir = await analyze(route("  const msg = await client.messages.create({ model: 'm', max_tokens: 9, messages: [] });\n  const name = msg.content[0].text;\n  fs.readFileSync(name);", "import fs from 'fs';\n"), 'src/notes.ts', 'typescript');
      const f = ir.taint.flows.find(x => x.source_type === 'network_input');
      expect(f).toMatchObject({ source_line: 10, sink_line: 12 });
      expect(f!.steps).toEqual([{ file: 'src/notes.ts', line: 11, note: '`name` holds the response text' }]);
    });

    it('negative: a read on the sink line is no step; two reads of one response into one sink are one finding', async () => {
      const inline = await analyze(route("  const out = await client.responses.create({ model: 'm', input: 'x' });\n  exec('echo ' + out.output_text);", "import { exec } from 'child_process';\n"), 'src/notes.ts', 'typescript');
      const f = inline.taint.flows.find(x => x.source_type === 'network_input');
      expect(f).toMatchObject({ source_line: 10, sink_line: 11 });
      expect(f!.steps).toBeUndefined();
      expect(await flows(route("  const a = r.choices[0].message.content;\n  const b = r.choices[0].text;\n  db.exec(\"INSERT INTO notes (a, b) VALUES ('\" + a + \"', '\" + b + \"')\");")))
        .toEqual(['sql_injection:8->11']);
    });
  });

  it('db().run / db().all / getDb().exec with a built string are SQL sinks', async () => {
    for (const call of ["db().run(sql)", "db().all(sql)", "getDb().exec(sql)"]) {
      expect(await flows(route(`  const text = r.choices[0].message.content;\n  const sql = "DELETE FROM notes WHERE body = '" + text + "'";\n  await ${call};`, "import { db, getDb } from './db';\n")))
        .toEqual(['sql_injection:9->12']);
    }
  });

  it('a read in a callback nested in the function that bound the response', async () => {
    expect(await flows(route("  const items = [1, 2];\n  items.forEach(() => {\n    exec('echo ' + r.choices[0].message.content);\n  });", "import { exec } from 'child_process';\n")))
      .toEqual(['command_injection:9->12']);
  });

  describe('scoped to the function that bound the response', () => {
    it('a same-named parameter of another function is not a response', async () => {
      const code = `import { exec } from 'child_process';
import { ChatClient } from '@acme/chat-sdk';
const client = new ChatClient();
export async function a() {
  const r = await client.chat.completions.create({ model: 'm', messages: [] });
  return r.id;
}
export function b(r) {
  exec('echo ' + r.choices[0].text);
}
export function c(r) {
  const text = r.output_text;
  exec('echo ' + text);
}
`;
      expect(await flows(code)).toEqual([]);
    });

    it('a nested function whose parameter shadows the response, and a read before the call', async () => {
      const code = `import { exec } from 'child_process';
import { ChatClient } from '@acme/chat-sdk';
const client = new ChatClient();
export async function a(prev) {
  exec('echo ' + prev.choices[0].text);
  const r = await client.completions.create({ model: 'm', prompt: 'x' });
  const run = (r) => exec('echo ' + r.choices[0].text);
  run({ choices: [{ text: 'fixed' }] });
  return r.id;
}
`;
      expect(await flows(code)).toEqual([]);
    });
  });

  describe('negatives', () => {
    it('the text bound as a query parameter', async () => {
      expect(await flows(route("  const text = r.choices[0].message.content;\n  db.prepare('INSERT INTO notes (body) VALUES (?)').run(text);"))).toEqual([]);
      expect(await flows(route("  const text = r.choices[0].message.content;\n  db.run('INSERT INTO notes (body) VALUES (?)', text);"))).toEqual([]);
    });

    it('the text bound as a parameter through a db() accessor', async () => {
      expect(await flows(route("  const text = r.choices[0].message.content;\n  await db().run('INSERT INTO notes (body) VALUES (?)', text);", "import { db } from './db';\n"))).toEqual([]);
    });

    it('other sinks (log, redirect) and a JSON response', async () => {
      expect(await flows(route("  const text = r.choices[0].message.content;\n  console.log(text);\n  res.redirect(text);\n  res.json({ text });"))).toEqual([]);
    });

    it('a field of the response that is not its text, and a messages call of another API', async () => {
      expect(await flows(route("  const id = r.id;\n  db.exec(\"INSERT INTO runs (id) VALUES ('\" + id + \"')\");"))).toEqual([]);
      expect(await flows(`import { SmsClient } from '@acme/sms';
import Database from 'better-sqlite3';
const client = new SmsClient('key');
const db = new Database('app.db');
export async function notify(to: string) {
  const m = await client.messages.create({ body: 'hi', to, from: '+1555' });
  db.exec("INSERT INTO sent (sid) VALUES ('" + m.sid + "')");
}
`)).toEqual([]);
    });
  });
});
