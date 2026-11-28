/**
 * JS/TS: the text a remote chat-completion or messages API call returns is
 * third-party content. Built into SQL, a command, a path or an HTML response
 * it is an injection; bound as a query parameter it is not.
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

describe('JS/TS remote API response text as a source', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('concatenated into SQL run with exec / run', async () => {
    expect(await flows(route("  const text = r.choices[0].message.content;\n  const sql = \"INSERT INTO notes (body) VALUES ('\" + text + \"')\";\n  db.exec(sql);")))
      .toEqual(['sql_injection:9->11']);
    expect(await flows(route("  const text = r.choices[0]?.message?.content ?? '';\n  db.prepare(`INSERT INTO notes (body) VALUES ('${text}')`).run();")))
      .toEqual(['sql_injection:9->10']);
  });

  it('other response shapes into command, path and HTML sinks', async () => {
    expect(await flows(route("  const out = await client.responses.create({ model: 'm', input: 'x' });\n  exec('echo ' + out.output_text);", "import { exec } from 'child_process';\n")))
      .toEqual(['command_injection:11->11']);
    expect(await flows(route("  const msg = await client.messages.create({ model: 'm', max_tokens: 9, messages: [] });\n  const name = msg.content[0].text;\n  fs.readFileSync(name);", "import fs from 'fs';\n")))
      .toEqual(['path_traversal:11->12']);
    expect(await flows(route("  const text = r.choices[0].message.content;\n  res.send(`<div class=\"summary\">${text}</div>`);")))
      .toEqual(['xss:9->10']);
  });

  it('into a SQL helper in another file', async () => {
    const r = await analyzeProject([
      { filePath: 'src/notes.ts', language: 'typescript', code: route("  const text = r.choices[0].message.content;\n  saveNote(text);", "import { saveNote } from './store';\n") },
      { filePath: 'src/store.ts', language: 'typescript', code: "import Database from 'better-sqlite3';\nconst db = new Database('app.db');\nexport function saveNote(body: string) {\n  db.exec(\"INSERT INTO notes (body) VALUES ('\" + body + \"')\");\n}\n" },
    ]);
    expect((r.taint_paths ?? []).filter(p => p.sink.type === 'sql_injection').map(p => `${p.source.file}:${p.source.line}->${p.sink.file}:${p.sink.line}`))
      .toEqual(['src/notes.ts:10->src/store.ts:4']);
  });

  describe('negatives', () => {
    it('the text bound as a query parameter', async () => {
      expect(await flows(route("  const text = r.choices[0].message.content;\n  db.prepare('INSERT INTO notes (body) VALUES (?)').run(text);"))).toEqual([]);
      expect(await flows(route("  const text = r.choices[0].message.content;\n  db.run('INSERT INTO notes (body) VALUES (?)', text);"))).toEqual([]);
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
