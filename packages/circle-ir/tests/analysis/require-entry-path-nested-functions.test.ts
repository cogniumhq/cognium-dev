/**
 * cognium-dev#1753: a function defined inside another function gives the gate
 * two methods whose line ranges hold the same sink. Either one can be the
 * reachable one, so a flow is dropped only when neither is.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import type { SupportedLanguage } from '../../src/types/index.js';

type SourceFile = { filePath: string; language: SupportedLanguage; code: string };

/** `<file>:<sink type>:<sink line>` for each taint flow the scan keeps. */
async function flowsOf(files: SourceFile[], disabledPasses: string[] = []): Promise<string[]> {
  const r = await analyzeProject(files, { disabledPasses });
  return r.files.flatMap((f) => (f.analysis.taint.flows ?? []).map((x) => `${f.file}:${x.sink_type}:${x.sink_line}`));
}

const py = (filePath: string, code: string): SourceFile => ({ filePath, language: 'python', code });
const js = (filePath: string, code: string): SourceFile => ({ filePath, language: 'javascript', code });
const java = (filePath: string, code: string): SourceFile => ({ filePath, language: 'java', code });

const PY_HANDLER_IN_INIT = `import subprocess
from flask import request

def init(app):

    @app.route('/convert', methods=['POST'])
    def convert():
        target = request.form.get('target')
        subprocess.run('convert in.png ' + target, shell=True)
        return 'done'
`;

const PY_HANDLER_AT_MODULE = `import subprocess
from flask import Flask, request
app = Flask(__name__)

@app.route('/convert', methods=['POST'])
def convert():
    target = request.form.get('target')
    subprocess.run('convert in.png ' + target, shell=True)
    return 'done'
`;

/** A route elsewhere, so the scan has an entry point and the gate is active. */
const PY_PING = `from flask import Flask
app = Flask(__name__)

@app.route('/ping')
def ping():
    return 'pong'
`;

const JS_ROUTES = `const express = require('express');
const { archive } = require('./archive');
const app = express();
app.post('/archive', archive);
`;

describe('require-entry-path: functions defined inside functions (#1753)', () => {
  beforeAll(async () => { await initAnalyzer(); });

  describe('Python', () => {
    it('keeps a flow in a route handler defined inside an uncalled function', async () => {
      expect(await flowsOf([py('views.py', PY_HANDLER_IN_INIT)])).toContain('views.py:command_injection:9');
    });

    it('keeps the same flow when the handler is at module level', async () => {
      expect(await flowsOf([py('views.py', PY_HANDLER_AT_MODULE)])).toContain('views.py:command_injection:8');
    });

    it('keeps a flow in a module-level helper called only by the nested handler', async () => {
      const code = `import subprocess
from flask import request

def shell_out(target):
    subprocess.run('convert in.png ' + target, shell=True)

def init(app):

    @app.route('/convert', methods=['POST'])
    def convert():
        shell_out(request.form.get('target'))
        return 'done'
`;
      expect(await flowsOf([py('views.py', code)])).toContain('views.py:command_injection:5');
    });

    it('keeps a flow in an undecorated closure inside a route handler', async () => {
      const code = `import subprocess
from flask import Flask, request
app = Flask(__name__)

@app.route('/convert', methods=['POST'])
def convert():
    def work():
        target = request.form.get('target')
        subprocess.run('convert in.png ' + target, shell=True)
    work()
    return 'done'
`;
      expect(await flowsOf([py('views.py', code)])).toContain('views.py:command_injection:9');
    });

    it('keeps a flow in a decorated closure inside a route handler', async () => {
      // The decorator puts the closure in the IR as a method of its own, and
      // nothing calls it by name.
      const code = `import subprocess
from flask import Flask, request
from tasks import measured
app = Flask(__name__)

@app.route('/convert', methods=['POST'])
def convert():
    target = request.form.get('target')

    @measured
    def work():
        subprocess.run('convert in.png ' + target, shell=True)
    return 'done'
`;
      expect(await flowsOf([py('views.py', code)])).toContain('views.py:command_injection:12');
    });

    it('drops a flow in an undecorated function inside an uncalled function', async () => {
      const files = [py('app.py', PY_PING), py('factory.py', `import subprocess
from flask import request

def build():
    def convert():
        target = request.form.get('target')
        subprocess.run('convert in.png ' + target, shell=True)
        return 'done'
    return convert
`)];
      expect(await flowsOf(files, ['require-entry-path'])).toContain('factory.py:command_injection:7');
      expect(await flowsOf(files)).toEqual([]);
    });
  });

  describe('JavaScript', () => {
    it('keeps a flow in a local function a route handler passes as a callback', async () => {
      const files = [js('routes.js', JS_ROUTES), js('archive.js', `const { exec } = require('child_process');
function archive(req, res) {
  function pack() {
    const name = req.query.name;
    exec('tar cf out.tar ' + name);
  }
  setImmediate(pack);
  res.end();
}
module.exports = { archive };
`)];
      expect(await flowsOf(files)).toContain('archive.js:command_injection:5');
    });

    it('drops a flow in a local function of a function nothing reaches', async () => {
      const files = [
        js('routes.js', JS_ROUTES),
        js('archive.js', 'function archive(req, res) { res.end(); }\nmodule.exports = { archive };\n'),
        js('unused.js', `const { exec } = require('child_process');
function unusedOuter() {
  function unusedInner(req) {
    const name = req.query.name;
    exec('tar cf out.tar ' + name);
  }
  return unusedInner;
}
`),
      ];
      expect(await flowsOf(files, ['require-entry-path'])).toContain('unused.js:command_injection:5');
      expect(await flowsOf(files)).toEqual([]);
    });
  });

  describe('Java', () => {
    it('keeps a flow in a local class of a servlet handler', async () => {
      const code = `import javax.servlet.http.*;
public class Convert extends HttpServlet {
  public void doGet(HttpServletRequest req, HttpServletResponse res) {
    class Job {
      void work() throws java.io.IOException {
        String target = req.getParameter("target");
        Runtime.getRuntime().exec("convert " + target);
      }
    }
  }
}
`;
      expect(await flowsOf([java('Convert.java', code)])).toContain('Convert.java:command_injection:7');
    });

    it('keeps a flow in a servlet declared inside an uncalled factory method', async () => {
      const code = `import javax.servlet.http.*;
public class Servlets {
  HttpServlet convert() {
    class Convert extends HttpServlet {
      public void doGet(HttpServletRequest req, HttpServletResponse res) throws java.io.IOException {
        String target = req.getParameter("target");
        Runtime.getRuntime().exec("convert " + target);
      }
    }
    return new Convert();
  }
}
`;
      expect(await flowsOf([java('Servlets.java', code)])).toContain('Servlets.java:command_injection:7');
    });
  });
});
