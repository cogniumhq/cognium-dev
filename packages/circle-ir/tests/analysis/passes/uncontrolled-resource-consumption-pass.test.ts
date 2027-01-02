import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

describe('UncontrolledResourceConsumptionPass (CWE-400, opt-in)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const cwe400 = (r: Awaited<ReturnType<typeof analyze>>) =>
    (r.findings ?? []).filter((f) => f.rule_id === 'uncontrolled-resource-consumption');

  describe('opt-in gating (off by default)', () => {
    it('emits zero CWE-400 findings when uncontrolledResourceConsumption is omitted', async () => {
      const code = `
const multer = require('multer');
const upload = multer({ dest: 'uploads/' });
app.get('/alloc', (req, res) => {
  const buf = Buffer.alloc(Number(req.query.size));
  res.send(buf);
});
`;
      const r = await analyze(code, 'app.js', 'javascript');
      expect(cwe400(r)).toHaveLength(0);
    });

    it('respects disabledPasses even when uncontrolledResourceConsumption is true', async () => {
      const code = `const upload = multer({ dest: 'uploads/' });`;
      const r = await analyze(code, 'app.js', 'javascript', {
        uncontrolledResourceConsumption: true,
        disabledPasses: ['uncontrolled-resource-consumption'],
      });
      expect(cwe400(r)).toHaveLength(0);
    });
  });

  describe('JavaScript / TypeScript', () => {
    it('positive: flags multer() without limits', async () => {
      const code = `
import multer from 'multer';
const upload = multer({ dest: 'uploads/' });
`;
      const r = await analyze(code, 'upload.ts', 'typescript', { uncontrolledResourceConsumption: true });
      const hits = cwe400(r);
      expect(hits).toHaveLength(1);
      expect(hits[0]!.cwe).toBe('CWE-400');
      expect(hits[0]!.severity).toBe('medium');
    });

    it('positive: flags multer() with fileSize: Infinity', async () => {
      const code = `
const upload = multer({ dest: 'uploads/', limits: { fileSize: Infinity } });
`;
      const r = await analyze(code, 'upload.js', 'javascript', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(1);
    });

    it('negative: quiet when multer() specifies bounded limits', async () => {
      const code = `
const upload = multer({ dest: 'uploads/', limits: { fileSize: 5 * 1024 * 1024 } });
`;
      const r = await analyze(code, 'upload.js', 'javascript', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(0);
    });

    it('positive: flags express.json({ limit: Infinity })', async () => {
      const code = `app.use(express.json({ limit: Infinity }));`;
      const r = await analyze(code, 'server.js', 'javascript', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(1);
    });

    it('negative: quiet for express.json({ limit: "1mb" })', async () => {
      const code = `app.use(express.json({ limit: '1mb' }));`;
      const r = await analyze(code, 'server.js', 'javascript', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(0);
    });

    it('positive: flags Buffer.alloc sized by req.query without bound', async () => {
      const code = `
function handler(req, res) {
  const n = parseInt(req.query.size, 10);
  const buf = Buffer.alloc(n);
  res.send(buf);
}
`;
      const r = await analyze(code, 'alloc.js', 'javascript', { uncontrolledResourceConsumption: true });
      const hits = cwe400(r);
      expect(hits).toHaveLength(1);
      expect(hits[0]!.cwe).toBe('CWE-400');
      expect(hits[0]!.severity).toBe('high');
    });

    it('negative: quiet when Buffer.alloc size is bounded with Math.min or if-guard', async () => {
      const code = `
function handler(req, res) {
  const n = parseInt(req.query.size, 10);
  if (n > 1024) return res.status(400).end();
  const buf = Buffer.alloc(n);
  const buf2 = Buffer.alloc(Math.min(n, 512));
  res.send(buf);
}
`;
      const r = await analyze(code, 'alloc-safe.js', 'javascript', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(0);
    });

    it('negative: quiet for constant Buffer.alloc(1024)', async () => {
      const code = `
function handler(req, res) {
  const buf = Buffer.alloc(1024);
  res.send(buf);
}
`;
      const r = await analyze(code, 'const-alloc.js', 'javascript', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(0);
    });
  });

  describe('Python', () => {
    it('positive: flags Django DATA_UPLOAD_MAX_MEMORY_SIZE = None and Flask MAX_CONTENT_LENGTH = None', async () => {
      const code = `
DATA_UPLOAD_MAX_MEMORY_SIZE = None
app.config['MAX_CONTENT_LENGTH'] = None
`;
      const r = await analyze(code, 'settings.py', 'python', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(2);
    });

    it('negative: quiet when Django and Flask upload limits are numeric', async () => {
      const code = `
DATA_UPLOAD_MAX_MEMORY_SIZE = 2621440
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
`;
      const r = await analyze(code, 'settings.py', 'python', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(0);
    });

    it('positive: flags bytearray sized by request.args without bound', async () => {
      const code = `
def alloc_view():
    n = int(request.args['size'])
    return bytes(bytearray(n))
`;
      const r = await analyze(code, 'views.py', 'python', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(1);
      expect(cwe400(r)[0]!.severity).toBe('high');
    });

    it('negative: quiet when Python allocation is capped with min()', async () => {
      const code = `
def alloc_view():
    n = min(int(request.args['size']), 4096)
    return bytearray(n)
`;
      const r = await analyze(code, 'views.py', 'python', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(0);
    });
  });

  describe('Java', () => {
    it('positive: flags setMaxFileSize(-1) and @MultipartConfig(maxFileSize = -1)', async () => {
      const code = `
@MultipartConfig(maxFileSize = -1)
public class UploadServlet {
    void configure(MultipartConfigFactory f) {
        f.setMaxRequestSize(-1);
    }
}
`;
      const r = await analyze(code, 'UploadServlet.java', 'java', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(2);
    });

    it('positive: flags new byte[n] sized by request.getParameter', async () => {
      const code = `
public class AllocServlet {
    void doGet(HttpServletRequest request) {
        int size = Integer.parseInt(request.getParameter("size"));
        byte[] buf = new byte[size];
    }
}
`;
      const r = await analyze(code, 'AllocServlet.java', 'java', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(1);
      expect(cwe400(r)[0]!.severity).toBe('high');
    });

    it('negative: quiet when Java allocation has an upper-bound check', async () => {
      const code = `
public class SafeServlet {
    void doGet(HttpServletRequest request) {
        int size = Integer.parseInt(request.getParameter("size"));
        if (size > 8192) throw new IllegalArgumentException();
        byte[] buf = new byte[size];
    }
}
`;
      const r = await analyze(code, 'SafeServlet.java', 'java', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(0);
    });
  });

  describe('Go', () => {
    it('positive: flags io.ReadAll(r.Body) in HTTP handler without MaxBytesReader', async () => {
      const code = `
package main
import (
    "io"
    "net/http"
)
func handle(w http.ResponseWriter, r *http.Request) {
    data, _ := io.ReadAll(r.Body)
    w.Write(data)
}
`;
      const r = await analyze(code, 'handler.go', 'go', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(1);
    });

    it('negative: quiet when http.MaxBytesReader bounds r.Body', async () => {
      const code = `
package main
import (
    "io"
    "net/http"
)
func handle(w http.ResponseWriter, r *http.Request) {
    r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
    data, _ := io.ReadAll(r.Body)
    w.Write(data)
}
`;
      const r = await analyze(code, 'handler.go', 'go', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(0);
    });

    it('positive: flags make([]byte, n) from r.URL.Query without bound', async () => {
      const code = `
package main
import (
    "net/http"
    "strconv"
)
func allocHandler(w http.ResponseWriter, r *http.Request) {
    n, _ := strconv.Atoi(r.URL.Query().Get("n"))
    buf := make([]byte, n)
    w.Write(buf)
}
`;
      const r = await analyze(code, 'alloc.go', 'go', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(1);
      expect(cwe400(r)[0]!.severity).toBe('high');
    });

    it('negative: quiet when Go make([]byte, n) has upper-bound guard', async () => {
      const code = `
package main
import (
    "net/http"
    "strconv"
)
func allocHandler(w http.ResponseWriter, r *http.Request) {
    n, _ := strconv.Atoi(r.URL.Query().Get("n"))
    if n > 4096 {
        return
    }
    buf := make([]byte, n)
    w.Write(buf)
}
`;
      const r = await analyze(code, 'alloc.go', 'go', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(0);
    });
  });

  describe('C#', () => {
    it('positive: flags [DisableRequestSizeLimit], MaxRequestBodySize = null, and tainted new byte[n]', async () => {
      const code = `
public class UploadController {
    [DisableRequestSizeLimit]
    public void Upload() {
        options.MaxRequestBodySize = null;
        int n = int.Parse(Request.Query["n"]);
        var buf = new byte[n];
    }
}
`;
      const r = await analyze(code, 'UploadController.cs', 'csharp', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(3);
    });

    it('negative: quiet when C# size limit is bounded and allocation is clamped', async () => {
      const code = `
public class SafeController {
    [RequestSizeLimit(10485760)]
    public void Upload() {
        options.MaxRequestBodySize = 10485760;
        int n = int.Parse(Request.Query["n"]);
        if (n > 4096) return;
        var buf = new byte[n];
    }
}
`;
      const r = await analyze(code, 'SafeController.cs', 'csharp', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(0);
    });
  });

  describe('edge cases and precision guards', () => {
    it('positive: tracks destructured req.query inside Express arrow callback', async () => {
      const code = `
app.get('/alloc', (req, res) => {
  const { size } = req.query;
  const buf = Buffer.alloc(Number(size));
  res.send(buf);
});
`;
      const r = await analyze(code, 'route.js', 'javascript', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(1);
    });

    it('positive: lower-bound check (n > 0) does NOT suppress unbounded allocation', async () => {
      const code = `
function handler(req, res) {
  const n = parseInt(req.query.size, 10);
  if (n > 0) {
    const buf = Buffer.alloc(n);
    res.send(buf);
  }
}
`;
      const r = await analyze(code, 'lower-bound.js', 'javascript', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(1);
    });

    it('negative: quiet on Buffer.alloc(req.body.length), multer(opts), and fileSize: 0.5 * 1024 * 1024', async () => {
      const code = `
const upload1 = multer(opts);
const upload2 = multer({ ...baseConfig });
const upload3 = multer({ dest: 'u/', limits: { fileSize: 0.5 * 1024 * 1024 } });
function handler(req, res) {
  const buf = Buffer.alloc(req.body.length);
  res.send(buf);
}
`;
      const r = await analyze(code, 'safe-js.js', 'javascript', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(0);
    });

    it('negative: quiet on Python bytes(x, "utf-8") and Go io.ReadAll(resp.Body)', async () => {
      const py = `
def view():
    return bytes(request.form['x'], 'utf-8')
`;
      const go = `
package main
import (
    "io"
    "net/http"
)
func handle(w http.ResponseWriter, r *http.Request) {
    resp, _ := http.Get("https://example.com")
    data, _ := io.ReadAll(resp.Body)
    w.Write(data)
}
`;
      const rPy = await analyze(py, 'view.py', 'python', { uncontrolledResourceConsumption: true });
      const rGo = await analyze(go, 'proxy.go', 'go', { uncontrolledResourceConsumption: true });
      expect(cwe400(rPy)).toHaveLength(0);
      expect(cwe400(rGo)).toHaveLength(0);
    });

    it('positive & negative: C# combined [HttpPost, DisableRequestSizeLimit] and Math.Min clamp', async () => {
      const pos = `
public class C {
    [HttpPost, DisableRequestSizeLimit]
    public void Post() {}
}
`;
      const neg = `
public class C {
    public void Get() {
        int n = int.Parse(Request.Query["n"]);
        var buf = new byte[Math.Min(n, 4096)];
    }
}
`;
      const rPos = await analyze(pos, 'C.cs', 'csharp', { uncontrolledResourceConsumption: true });
      const rNeg = await analyze(neg, 'C2.cs', 'csharp', { uncontrolledResourceConsumption: true });
      expect(cwe400(rPos)).toHaveLength(1);
      expect(cwe400(rNeg)).toHaveLength(0);
    });

    it('negative: two-function same-name variable does not leak taint across functions (both orders)', async () => {
      const orderA = `
function makePad(size) {
  return Buffer.alloc(size);
}
function handler(req, res) {
  const size = parseInt(req.query.size, 10);
  if (size > 1024) return res.status(400).end();
  res.send(Buffer.alloc(size));
}
`;
      const orderB = `
function handler(req, res) {
  const size = parseInt(req.query.size, 10);
  if (size > 1024) return res.status(400).end();
  res.send(Buffer.alloc(size));
}
function makePad(size) {
  return Buffer.alloc(size);
}
`;
      const rA = await analyze(orderA, 'a.js', 'javascript', { uncontrolledResourceConsumption: true });
      const rB = await analyze(orderB, 'b.js', 'javascript', { uncontrolledResourceConsumption: true });
      expect(cwe400(rA)).toHaveLength(0);
      expect(cwe400(rB)).toHaveLength(0);
    });

    it('positive: flags inline router.post("/x", multer().single("f"))', async () => {
      const code = `router.post('/upload', multer().single('file'), handler);`;
      const r = await analyze(code, 'inline.js', 'javascript', { uncontrolledResourceConsumption: true });
      expect(cwe400(r)).toHaveLength(1);
    });
  });

  const FILES: Record<string, string> = { javascript: 'a.js', typescript: 'a.ts', tsx: 'a.tsx', python: 'a.py', java: 'A.java', go: 'a.go', csharp: 'A.cs' };
  /** Wraps the statements in a handler; line 1 is the first line of `body`. */
  const WRAP: Record<string, [string, string]> = {
    javascript: ["app.get('/', (req, res) => {\n", '\n});'],
    typescript: ["app.get('/', (req: Request, res: Response) => {\n", '\n});'],
    java: ['class A {\nvoid d(HttpServletRequest request, int limit) {\n', '\n}\n}'],
    csharp: ['class A : Controller {\npublic void D(int limit) {\n', '\n}\n}'],
    go: ['package main\nfunc h(w http.ResponseWriter, r *http.Request) {\n', '\n}\n'],
  };
  async function hits(language: string, body: string): Promise<string[]> {
    const [before, after] = WRAP[language] ?? ['', '\n'];
    const first = before.split('\n').length - 1;
    const r = await analyze(before + body + after, FILES[language]!, language as 'javascript', { uncontrolledResourceConsumption: true });
    return cwe400(r).map((f) => `${f.line - first}:${f.severity}`);
  }
  const JS = 'const n = Number(req.query.n);\n';
  const PY = "def v():\n  n = int(request.args['n'])\n";
  const JAVA = 'int n = Integer.parseInt(request.getParameter("n"));\n';
  const CS = 'int n = int.Parse(Request.Query["n"]);\n';
  const GO = 'n, _ := strconv.Atoi(r.FormValue("n"))\n';

  describe('allocations: reported', () => {
    it.each<[string, string, string, string[]]>([
      ['a minimum is no cap', 'javascript', `${JS}if (n < 16) return;\nBuffer.alloc(n);`, ['3:high']],
      ['raising to a minimum is no cap', 'javascript', `let ${JS.slice(6)}if (n < MIN) n = MIN;\nBuffer.alloc(n);`, ['3:high']],
      ['Math.max is no cap', 'javascript', `${JS}Buffer.alloc(Math.max(n, 16));`, ['2:high']],
      ['a Math.min of other names', 'javascript', `${JS}const k = Math.min(a, b);\nBuffer.alloc(n);`, ['3:high']],
      ['an integer test is no cap', 'javascript', `${JS}if (!Number.isInteger(n) || n < 0) return;\nBuffer.alloc(n);`, ['3:high']],
      ['the request value itself', 'javascript', 'Buffer.alloc(req.body.size);', ['1:high']],
      ['repeat', 'javascript', `${JS}res.send('x'.repeat(n));`, ['2:high']],
      ['a typed array', 'typescript', `${JS}const a = new Uint8Array(n * 4);`, ['2:high']],
      ['a default is no cap', 'javascript', 'const n = parseInt(req.query.n, 10) || 10;\nnew Array(n);', ['2:high']],
      ['a cap in a branch that goes on', 'javascript', `${JS}if (n > 100) { warn(); }\nBuffer.alloc(n);`, ['3:high']],
      ['one of several handlers', 'javascript', `if (x) { ${JS}Buffer.alloc(n); } else { const n = 5; Buffer.alloc(n); }`, ['2:high']],
      ['a minimum is no cap', 'python', `${PY}  if n < 10:\n    return\n  return bytearray(n)`, ['5:high']],
      ['a list times n', 'python', `${PY}  return [0] * n`, ['3:high']],
      ['bytes times n', 'python', "def v():\n  n = request.args.get('n', 1, type=int)\n  return b'x' * n", ['3:high']],
      ['a minimum is no cap', 'java', `${JAVA}if (n < 10) return;\nbyte[] b = new byte[n];`, ['3:high']],
      ['ByteBuffer', 'java', `${JAVA}ByteBuffer.allocate(n * 2);`, ['2:high']],
      ['a minimum is no cap', 'csharp', `${CS}if (n < 10) return;\nvar b = new byte[n];`, ['3:high']],
      ['TryParse', 'csharp', 'if (!int.TryParse(Request.Query["n"], out var n)) return;\nvar b = new byte[n];', ['2:high']],
      ['a minimum is no cap', 'go', `${GO}if n < 10 { return }\nb := make([]byte, n)`, ['3:high']],
      ['32 bits are still large', 'go', 'n, _ := strconv.ParseInt(r.FormValue("n"), 10, 32)\nb := make([]byte, n)', ['2:high']],
    ])('%s (%s)', async (_name, language, body, expected) => {
      expect(await hits(language, body)).toEqual(expected);
    });

    it('a bound Spring parameter', async () => {
      const code = 'class A {\n@GetMapping("/a")\nbyte[] a(@RequestParam int n) {\nreturn new byte[n];\n}\n}';
      expect(cwe400(await analyze(code, 'A.java', 'java', { uncontrolledResourceConsumption: true })).map((f) => f.line)).toEqual([4]);
    });
  });

  describe('allocations: quiet', () => {
    it.each<[string, string, string]>([
      ['another value under the same name', 'javascript', `let ${JS.slice(6)}n = 16;\nBuffer.alloc(n);`],
      ['a cap', 'javascript', `${JS}if (!(n > 0 && n <= 4096)) return;\nBuffer.alloc(n);`],
      ['a cap by a name', 'javascript', `${JS}if (n > MAX) throw new Error();\nBuffer.alloc(n);`],
      ['a cap on the request value', 'javascript', 'if (req.query.n > 100) return;\nBuffer.alloc(Number(req.query.n));'],
      ['a cap in a conditional', 'javascript', `${JS}Buffer.alloc(n > 100 ? 100 : n);`],
      ['a clamp', 'javascript', `${JS}Buffer.alloc(_.clamp(n, 1, 100));`],
      ['a helper that checks it', 'javascript', `${JS}if (!validSize(n)) return;\nBuffer.alloc(n);`],
      ['a switch of known values', 'javascript', `${JS}switch (n) { case 1: case 2: Buffer.alloc(n); }`],
      ['a switch with a default that leaves', 'javascript', `${JS}switch (n) { case 1: break; case 2: break; default: return; }\nBuffer.alloc(n);`],
      ['the length of received data', 'javascript', 'const n = req.body.data.length;\nBuffer.alloc(n);'],
      ['received data in a typed array', 'javascript', 'new Uint8Array(req.body.data);'],
      ['a comment and a string', 'javascript', `${JS}// Buffer.alloc(n)\nlog('Buffer.alloc(n)');`],
      ['a price times n', 'python', "def v():\n  n = int(request.args['n'])\n  return prices[0] * n"],
      ['a cap', 'python', `${PY}  if not 0 < n <= 100:\n    abort(400)\n  return [0] * n`],
      ['a cap in elif', 'python', `${PY}  if n < 0:\n    n = 0\n  elif n > 100:\n    n = 100\n  return bytearray(n)`],
      ['one of known values', 'python', `${PY}  if n not in (1, 2, 4):\n    return\n  return bytearray(n)`],
      ['a cap that raises', 'python', `${PY}  if n > 100:\n    raise ValueError()\n  return bytearray(n)`],
      ['an assertion', 'python', `${PY}  assert n < 100\n  return bytearray(n)`],
      ['a cap', 'java', `${JAVA}if (n < 0 || n > limit) { throw new IllegalArgumentException(); }\nbyte[] b = new byte[n];`],
      ['Math.min', 'java', `${JAVA}byte[] b = new byte[Math.min(n, 4096)];`],
      ['a precondition', 'java', `${JAVA}Preconditions.checkArgument(n <= 4096);\nbyte[] b = new byte[n];`],
      ['a small type', 'java', 'short n = Short.parseShort(request.getParameter("n"));\nbyte[] b = new byte[n];'],
      ['a cap after TryParse', 'csharp', 'if (!int.TryParse(Request.Query["n"], out var n) || n > 4096) return;\nvar b = new byte[n];'],
      ['a pattern', 'csharp', `${CS}if (n is < 0 or > 4096) return;\nvar b = new byte[n];`],
      ['Math.Clamp', 'csharp', `${CS}var b = new byte[Math.Clamp(n, 0, 4096)];`],
      ['a conversion that loses bits', 'go', `${GO}x := int32(n)\nuse(x)`],
      ['the size of an uploaded file', 'javascript', 'Buffer.alloc(req.body.file.size);'],
      ['a cap', 'go', `${GO}if n < 0 || n > 4096 { return }\nb := make([]byte, n)`],
      ['16 bits', 'go', 'n, _ := strconv.ParseUint(r.FormValue("n"), 10, 16)\nb := make([]byte, n)'],
    ])('%s (%s)', async (_name, language, body) => {
      expect(await hits(language, body)).toEqual([]);
    });

    it('a parameter with a bound', async () => {
      const code = 'class A {\n@GetMapping("/a")\nbyte[] a(@RequestParam @Max(100) int n) {\nreturn new byte[n];\n}\n}';
      expect(cwe400(await analyze(code, 'A.java', 'java', { uncontrolledResourceConsumption: true }))).toHaveLength(0);
    });
  });

  describe('limits', () => {
    it.each<[string, string, string, string[]]>([
      ['a comment after the call', 'tsx', "multer({ dest: 'u' }); // no limits here", ['1:medium']],
      ['a comment in the call', 'javascript', "multer({ dest: 'u' /* TODO: add limits */ });", ['1:medium']],
      ['limits without a file size', 'javascript', 'multer({ limits: { files: 5 } });', ['1:medium']],
      ['the body of a request read whole', 'go', 'b, _ := io.ReadAll(r.Body)', ['1:medium']],
      ['a limit in one branch only', 'go', 'if x { r.Body = http.MaxBytesReader(w, r.Body, 10); b, _ := io.ReadAll(r.Body); return }\nb, _ := ioutil.ReadAll(r.Body)', ['2:medium']],
      ['a setting by keyword', 'python', 'app.config.update(MAX_CONTENT_LENGTH=None)', ['1:medium']],
    ])('reported: %s', async (_name, language, body, expected) => {
      expect(await hits(language, body)).toEqual(expected);
    });

    it.each<[string, string, string]>([
      ['a string', 'javascript', "log('use multer() here');"],
      ['limits by a name', 'javascript', 'multer({ limits }); multer({ limits: LIMITS }); multer({ limits: { ...base } });'],
      ['a method called multer', 'javascript', 'x.multer();'],
      ['io.LimitReader', 'go', 'b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))'],
      ['a comment', 'python', '# MAX_CONTENT_LENGTH = None\nx = "DATA_UPLOAD_MAX_MEMORY_SIZE = None"'],
      ['a limit', 'java', 'f.setMaxFileSize(1024);'],
    ])('quiet: %s', async (_name, language, body) => {
      expect(await hits(language, body)).toEqual([]);
    });

    it('quiet: a Go server wrapped in http.MaxBytesHandler', async () => {
      const code = 'package main\nfunc h(w http.ResponseWriter, r *http.Request) {\nb, _ := io.ReadAll(r.Body)\n}\nfunc main() { http.ListenAndServe(":80", http.MaxBytesHandler(mux, 1<<20)) }\n';
      expect(cwe400(await analyze(code, 'a.go', 'go', { uncontrolledResourceConsumption: true }))).toHaveLength(0);
    });

    it('quiet: a test file', async () => {
      expect(cwe400(await analyze('multer();', 'tests/a.test.js', 'javascript', { uncontrolledResourceConsumption: true }))).toHaveLength(0);
    });
  });

  it('reads a handler of many allocations once', async () => {
    const code = (k: number): string => `app.get('/', (req, res) => {\n${JS}${'use(Buffer.alloc(n));\n'.repeat(k)}});\n`;
    const cpu = async (k: number, on: boolean): Promise<number> => {
      const start = process.cpuUsage();
      await analyze(code(k), 'a.js', 'javascript', { uncontrolledResourceConsumption: on });
      const { user, system } = process.cpuUsage(start);
      return (user + system) / 1000;
    };
    await cpu(200, true);
    const added = (await cpu(4000, true)) - (await cpu(4000, false));
    expect(added).toBeLessThan(1500);
  }, 60_000);
});
