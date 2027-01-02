import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

/**
 * #2162: the JS/TS original-name shapes of unrestricted-file-upload (CWE-434),
 * off by default behind `AnalyzerOptions.jsUploadOriginalName`. Before them,
 * `main`'s pass read neither a multer `diskStorage` that keeps
 * `file.originalname` nor an express-fileupload `f.mv(dir + f.name)`.
 */

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'unrestricted-file-upload';
const FILE = 'src/routes/upload.js';
const ON = { jsUploadOriginalName: true };

const scan = async (code: string, file = FILE, extra: Record<string, unknown> = ON, lang: 'javascript' | 'typescript' = 'javascript') =>
  ((await analyze(code, file, lang, extra)).findings ?? []);
const lines = async (code: string, file = FILE, extra?: Record<string, unknown>, lang?: 'javascript' | 'typescript') =>
  (await scan(code, file, extra, lang)).filter((f) => f.rule_id === RULE).map((f) => f.line).sort((a, b) => a - b);

const MULTER = (filename: string, extra = ''): string => [
  "const multer = require('multer');",
  'const storage = multer.diskStorage({',
  "  destination: (req, file, cb) => cb(null, 'uploads/'),",
  `  filename: (req, file, cb) => { ${filename} },`,
  '});',
  `const upload = multer({ storage${extra} });`,
  '',
].join('\n');

const FILEUPLOAD = (body: string): string => [
  "const fileUpload = require('express-fileupload');",
  "app.post('/avatar', fileUpload(), (req, res) => {",
  '  const f = req.files.avatar;',
  `  ${body}`,
  "  res.send('ok');",
  '});',
  '',
].join('\n');

describe('unrestricted-file-upload, JS/TS original name (CWE-434, opt-in, #2162)', () => {
  it('is off by default: the default scan reports neither shape', async () => {
    expect(await lines(MULTER('cb(null, file.originalname);'), FILE, {})).toEqual([]);
    expect(await lines(FILEUPLOAD("f.mv('./public/' + f.name);"), FILE, {})).toEqual([]);
    expect(await lines(MULTER('cb(null, file.originalname);'), FILE, { ...ON, disabledPasses: [RULE] })).toEqual([]);
  });

  it('reports a multer diskStorage that keeps file.originalname', async () => {
    const found = (await scan(MULTER('cb(null, file.originalname);'))).filter((f) => f.rule_id === RULE);
    expect(found.map((f) => f.line)).toEqual([4]);
    expect(found[0]!.cwe).toBe('CWE-434');
    expect(found[0]!.evidence).toMatchObject({ api: 'multer.diskStorage filename: cb(null, file.originalname)' });
  });

  it('reports the same in TypeScript with an import', async () => {
    const code = MULTER('cb(null, file.originalname);').replace("const multer = require('multer');", "import multer from 'multer';");
    expect(await lines(code, 'src/upload.ts', ON, 'typescript')).toEqual([4]);
  });

  it.each([
    ["f.mv('./public/' + f.name);", 4],
    ['f.mv(`./public/${f.name}`);', 4],
    ['req.files.doc.mv(path.join(__dirname, "public", req.files.doc.name));', 4],
  ])('reports an express-fileupload mv that keeps the name: %s', async (body, line) => {
    expect(await lines(FILEUPLOAD(body))).toEqual([line]);
  });

  it.each([
    ['cb(null, Date.now() + ".png");', ''],
    ['cb(null, crypto.randomUUID());', ''],
    ['cb(null, file.originalname);', ', fileFilter'],
    ['cb(null, file.fieldname + path.extname(file.originalname));', ''],
  ])('is quiet for a multer storage that picks the name or filters: %s', async (filename, extra) => {
    expect(await lines(MULTER(filename, extra))).toEqual([]);
  });

  it.each([
    "f.mv('./public/' + crypto.randomUUID() + '.png');",
    "f.mv('./public/' + other.name);",
    "if (!['.png', '.jpg'].includes(path.extname(f.name))) return res.status(400).end(); f.mv('./public/' + f.name);",
  ])('is quiet for an mv that does not keep the name, or checks it: %s', async (body) => {
    expect(await lines(FILEUPLOAD(body))).toEqual([]);
  });

  it('is quiet for an mv in a file that is not about uploads', async () => {
    const code = "const shell = require('shelljs');\nfunction move(f) { f.mv('./out/' + f.name); }\n";
    expect(await lines(code)).toEqual([]);
  });

  it('is quiet in test files', async () => {
    expect(await lines(MULTER('cb(null, file.originalname);'), 'test/upload.test.js')).toEqual([]);
  });

  it('keeps the existing multer({ dest }) finding the same with the option on', async () => {
    const code = "const multer = require('multer');\nconst upload = multer({ dest: 'uploads/' });\n";
    const off = (await scan(code, FILE, {})).filter((f) => f.rule_id === RULE);
    const on = (await scan(code)).filter((f) => f.rule_id === RULE);
    expect(off).toHaveLength(1);
    expect(on).toEqual(off);
  });
});
