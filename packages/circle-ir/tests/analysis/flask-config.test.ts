/** Flask: debug mode and the session signing key written in the code. */
import { describe, it, expect } from 'vitest';
import { scanSourceConfigIssues } from '../../src/analysis/passes/scan-secrets-pass.js';

const app = (...rows: string[]) => ['from flask import Flask', 'app = Flask(__name__)', ...rows, ''].join('\n');
const hits = (code: string, file = 'web/app.py') => scanSourceConfigIssues(file, code).map(f => [f.line, f.rule_id, f.severity]);

describe('Flask debug mode', () => {
  it.each([
    ['run on the own machine', ['if __name__ == "__main__":', '    app.run(debug=True)'], [4, 'flask-debug-enabled', 'medium']],
    ['run on every address', ['if __name__ == "__main__":', '    app.run(host="0.0.0.0", port=80, debug=True)'], [4, 'flask-debug-enabled', 'high']],
    ['a call over several rows', ['app.run(', '    host="0.0.0.0",', '    debug=True,  # for now', ')'], [3, 'flask-debug-enabled', 'high']],
    ['the attribute', ['app.debug = True'], [3, 'flask-debug-enabled', 'medium']],
    ['the setting', ['app.config["DEBUG"] = True'], [3, 'flask-debug-enabled', 'medium']],
  ])('reports %s', (_name, rows, hit) => {
    expect(hits(app(...rows))).toEqual([hit]);
  });

  it('reports the app of a factory and a Flask-SocketIO server', () => {
    expect(hits('from flask import request\nfrom web import create_app\nweb = create_app()\nweb.run(debug=True)\n')).toEqual([[4, 'flask-debug-enabled', 'medium']]);
    expect(hits('from flask_socketio import SocketIO\nio = SocketIO(app)\nio.run(app, debug=True)\n')).toEqual([[3, 'flask-debug-enabled', 'medium']]);
  });

  it.each([
    ['debug off', ['app.run(debug=False)']],
    ['a value of the environment', ['app.run(debug=os.getenv("DEBUG") == "1")']],
    ['a branch for local work', ['if os.getenv("ENV") == "local":', '    app.run(debug=True)']],
    ['the other branch of a server choice', ['if production:', '    serve(app)', 'else:', '    app.run(debug=True)']],
    ['an argument of an inner call', ['app.run(port=pick(debug=True))']],
    ['a comment', ['# app.run(debug=True)', 'app.run()  # debug=True']],
    ['a docstring', ['"""', 'app.run(debug=True)', '"""']],
    ['a comparison', ['if app.debug == True:', '    pass']],
    ['another object', ['runner = Runner()', 'runner.run(debug=True)']],
  ])('is quiet for %s', (_name, rows) => {
    expect(hits(app(...rows))).toEqual([]);
  });

  it('is quiet in tests and without Flask', () => {
    expect(hits(app('app.run(debug=True)'), 'tests/test_app.py')).toEqual([]);
    expect(hits('app = Engine()\napp.run(debug=True)\n')).toEqual([]);
  });
});

describe('Flask session key', () => {
  it.each([
    ['the attribute', 'app.secret_key = "s3ss10n"'],
    ['the setting', "app.config['SECRET_KEY'] = 'your-secret-key-here'  # change it"],
    ['the fallback of an environment read', 'app.secret_key = os.environ.get("SECRET_KEY", "change-me-now")'],
    ['the other form of a fallback', 'app.secret_key = os.getenv("SECRET_KEY") or "change-me-now"'],
  ])('reports %s', (_name, row) => {
    expect(hits(app(row))).toEqual([[3, 'hardcoded-crypto-key', 'high']]);
  });

  it.each([
    ['random bytes', 'app.secret_key = os.urandom(24)'],
    ['the environment', 'app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]'],
    ['an empty fallback', 'app.secret_key = os.getenv("SECRET_KEY", "")'],
    ['an empty text', 'app.secret_key = ""'],
    ['a text that is filled in', 'app.secret_key = "{}-{}".format(a, b)'],
    ['a comparison', 'app.secret_key == "abcdefgh"'],
  ])('is quiet for %s', (_name, row) => {
    expect(hits(app(row))).toEqual([]);
  });

  it('is quiet under a condition', () => {
    expect(hits(app('if app.testing:', '    app.secret_key = "testing-key"'))).toEqual([]);
  });
});
