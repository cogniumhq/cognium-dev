import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'flask-cors-allow-list';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { flaskCorsAllowList: true };
const run = async (code: string, file = 'app/__init__.py') => hits(await analyze(code, file, 'python', on));

const HEAD = [
  'from flask import Flask',
  'from flask_cors import CORS, cross_origin',
  'app = Flask(__name__)',
];
const src = (...lines: string[]) => [...HEAD, ...lines, ''].join('\n');

describe('FlaskCorsAllowListPass (pass 148, CWE-942, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(src('CORS(app)'), 'app/__init__.py', 'python'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    expect(hits(await analyze(src('CORS(app)'), 'app/__init__.py', 'python', { ...on, disabledPasses: [RULE] }))).toHaveLength(0);
  });

  it('reports CORS(app) with no origins, and origins="*"', async () => {
    const bare = await run(src('CORS(app)'));
    expect(bare).toHaveLength(1);
    expect(bare[0].cwe).toBe('CWE-942');
    expect(bare[0].line).toBe(4);
    expect(bare[0].severity).toBe('medium');
    expect(await run(src('CORS(app, origins="*")'))).toHaveLength(1);
    expect(await run(src("CORS(app, origins=['*'])"))).toHaveLength(1);
  });

  it('reports a resources entry with origins "*", high with supports_credentials=True', async () => {
    const h = await run(src('CORS(app, resources={r"/api/*": {"origins": "*"}}, supports_credentials=True)'));
    expect(h).toHaveLength(1);
    expect(h[0].severity).toBe('high');
    expect(h[0].evidence).toMatchObject({ supportsCredentials: true });
  });

  it('reports resources written out with no origins: the default origins is "*"', async () => {
    expect(await run(src('CORS(app, resources=r"/api/*")'))).toHaveLength(1);
    expect(await run(src('CORS(app, resources=[r"/api/*", r"/v2/*"])'))).toHaveLength(1);
    const h = await run(src('CORS(app, resources={r"/api/*": {"supports_credentials": True}}, supports_credentials=True)'));
    expect(h).toHaveLength(1);
    expect(h[0].severity).toBe('high');
    expect(String(h[0].evidence?.reason)).toContain('resources with no origins');
  });

  it('reports "*" anywhere in a list of origins, and follows an alias of CORS', async () => {
    expect(await run(src('CORS(app, origins=["https://a.example.com", "*"])'))).toHaveLength(1);
    expect(await run(src('CORS(app, resources={r"/api/*": {"origins": ["https://a.example.com", "*"]}})'))).toHaveLength(1);
    const alias = ['from flask import Flask', 'from flask_cors import CORS as C', 'app = Flask(__name__)', 'C(app)', ''].join('\n');
    expect(await run(alias)).toHaveLength(1);
  });

  it('reports cross_origin() with no origins on a route', async () => {
    const h = await run(src('@app.route("/data")', '@cross_origin()', 'def data():', '    return "x"'));
    expect(h).toHaveLength(1);
    expect(h[0].evidence).toMatchObject({ call: 'cross_origin(...)' });
  });

  it('is quiet for explicit origins, values it cannot read, and resources without origins', async () => {
    expect(await run(src('CORS(app, origins=["https://app.example.com"])'))).toHaveLength(0);
    expect(await run(src('CORS(app, resources={r"/api/*": {"origins": ["https://a.example.com"]}})'))).toHaveLength(0);
    expect(await run(src('CORS(app, origins=ALLOWED)'))).toHaveLength(0);
    expect(await run(src('CORS(app, origins=os.environ["ORIGINS"].split(","))'))).toHaveLength(0);
    expect(await run(src('CORS(app, **cors_options)'))).toHaveLength(0);
    expect(await run(src('CORS(app, resources=RESOURCES)'))).toHaveLength(0);
    expect(await run(src('CORS(app, resources={r"/api/*": {"origins": ALLOWED}})'))).toHaveLength(0);
  });

  it('is quiet for CORS() with no app (an extension configured later), and reads app=', async () => {
    // app factory: extensions.py makes the object, create_app() calls init_app with the config
    expect(await run(src('cors = CORS()'), 'app/extensions.py')).toHaveLength(0);
    expect(await run(src('cors = CORS(supports_credentials=True)'), 'app/extensions.py')).toHaveLength(0);
    expect(await run(src('CORS(app=app)'))).toHaveLength(1);
    expect(await run(src('@app.route("/d")', '@cross_origin(origins=["https://a.example.com"])', 'def d():', '    return "x"'))).toHaveLength(0);
  });

  it('is quiet when the file sets or loads the CORS configuration', async () => {
    expect(await run(src('app.config["CORS_ORIGINS"] = ["https://a.example.com"]', 'CORS(app)'))).toHaveLength(0);
    expect(await run(src('app.config.from_object("config.Production")', 'CORS(app)'))).toHaveLength(0);
  });

  it('counts only calls that resolve to flask_cors, never strings or comments', async () => {
    const code = [
      'from flask import Flask',
      'app = Flask(__name__)',
      "# CORS(app) would allow every origin; don't.",
      'NOTE = "call CORS(app) first"',
      'def CORS(x):',
      '    return x',
      'CORS(app)',
      '',
    ].join('\n');
    expect(await run(code)).toHaveLength(0);
    // An apostrophe before the call does not hide it.
    expect(await run(src("MSG = \"don't\"", "PAT = r\"'\"", 'CORS(app)'))).toHaveLength(1);
  });

  it('is quiet in tests and other languages', async () => {
    expect(await run(src('CORS(app)'), 'tests/test_app.py')).toHaveLength(0);
    expect(hits(await analyze("const cors = require('cors');\napp.use(cors());\n", 'server.js', 'javascript', on))).toHaveLength(0);
  });
});
