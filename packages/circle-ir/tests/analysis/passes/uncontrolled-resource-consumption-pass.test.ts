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
});
