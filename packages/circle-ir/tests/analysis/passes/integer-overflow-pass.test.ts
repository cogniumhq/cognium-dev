import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

describe('IntegerOverflowPass (CWE-190, Go and Rust, opt-in)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const cwe190 = (r: Awaited<ReturnType<typeof analyze>>) =>
    (r.findings ?? []).filter((f) => f.rule_id === 'integer-overflow');

  describe('opt-in gating (off by default)', () => {
    it('emits zero CWE-190 findings when integerOverflow is omitted', async () => {
      const code = `
package main
import (
    "net/http"
    "strconv"
)
func handle(w http.ResponseWriter, r *http.Request) {
    n, _ := strconv.Atoi(r.URL.Query().Get("n"))
    buf := make([]byte, n*1024)
    w.Write(buf)
}
`;
      const r = await analyze(code, 'handler.go', 'go');
      expect(cwe190(r)).toHaveLength(0);
    });

    it('respects disabledPasses even when integerOverflow is true', async () => {
      const code = `
package main
import (
    "net/http"
    "strconv"
)
func handle(w http.ResponseWriter, r *http.Request) {
    n, _ := strconv.Atoi(r.URL.Query().Get("n"))
    buf := make([]byte, n*1024)
    w.Write(buf)
}
`;
      const r = await analyze(code, 'handler.go', 'go', {
        integerOverflow: true,
        disabledPasses: ['integer-overflow'],
      });
      expect(cwe190(r)).toHaveLength(0);
    });
  });

  describe('Go', () => {
    it('positive: flags unchecked tainted multiplication inside make([]byte, n*stride)', async () => {
      const code = `
package main
import (
    "net/http"
    "strconv"
)
func alloc(w http.ResponseWriter, r *http.Request) {
    count, _ := strconv.Atoi(r.URL.Query().Get("count"))
    buf := make([]byte, count*4096)
    w.Write(buf)
}
`;
      const r = await analyze(code, 'alloc.go', 'go', { integerOverflow: true });
      const hits = cwe190(r);
      expect(hits).toHaveLength(1);
      expect(hits[0]!.cwe).toBe('CWE-190');
      expect(hits[0]!.severity).toBe('high');
    });

    it('positive: flags tainted arithmetic assigned to a local before make([]byte, total)', async () => {
      const code = `
package main
import (
    "net/http"
    "strconv"
)
func alloc(w http.ResponseWriter, r *http.Request) {
    count, _ := strconv.Atoi(r.FormValue("count"))
    total := count * 16
    buf := make([]byte, total)
    w.Write(buf)
}
`;
      const r = await analyze(code, 'alloc2.go', 'go', { integerOverflow: true });
      expect(cwe190(r)).toHaveLength(1);
      expect(cwe190(r)[0]!.severity).toBe('high');
    });

    it('negative: quiet when Go allocation arithmetic has an upper-bound check', async () => {
      const code = `
package main
import (
    "net/http"
    "strconv"
)
func allocSafe(w http.ResponseWriter, r *http.Request) {
    count, _ := strconv.Atoi(r.URL.Query().Get("count"))
    if count < 0 || count > 1000 {
        return
    }
    buf := make([]byte, count*16)
    w.Write(buf)
}
`;
      const r = await analyze(code, 'safe.go', 'go', { integerOverflow: true });
      expect(cwe190(r)).toHaveLength(0);
    });

    it('positive: flags unchecked narrowing conversion int32(n) on tainted input', async () => {
      const code = `
package main
import (
    "net/http"
    "strconv"
)
func narrow(w http.ResponseWriter, r *http.Request) {
    n, _ := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
    small := int32(n)
    _ = small
}
`;
      const r = await analyze(code, 'narrow.go', 'go', { integerOverflow: true });
      const hits = cwe190(r);
      expect(hits).toHaveLength(1);
      expect(hits[0]!.cwe).toBe('CWE-190');
      expect(hits[0]!.severity).toBe('medium');
    });

    it('negative: quiet when narrowing conversion is guarded by math.MaxInt32', async () => {
      const code = `
package main
import (
    "math"
    "net/http"
    "strconv"
)
func narrowSafe(w http.ResponseWriter, r *http.Request) {
    n, _ := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
    if n < 0 || n > math.MaxInt32 {
        return
    }
    small := int32(n)
    _ = small
}
`;
      const r = await analyze(code, 'narrow-safe.go', 'go', { integerOverflow: true });
      expect(cwe190(r)).toHaveLength(0);
    });

    it('negative: same-name variable does not leak taint across functions', async () => {
      const code = `
package main
import (
    "net/http"
    "strconv"
)
func helper(n int) []byte {
    return make([]byte, n*4)
}
func handle(w http.ResponseWriter, r *http.Request) {
    n, _ := strconv.Atoi(r.URL.Query().Get("n"))
    if n > 100 {
        return
    }
    w.Write(helper(n))
}
`;
      const r = await analyze(code, 'two-fn.go', 'go', { integerOverflow: true });
      expect(cwe190(r)).toHaveLength(0);
    });
  });

  describe('Rust', () => {
    it('positive: flags unchecked multiplication in Vec::with_capacity from Query(count)', async () => {
      const code = `
fn handler(Query(count): Query<usize>) -> Vec<u8> {
    let total = count * 1024;
    Vec::with_capacity(total)
}
`;
      const r = await analyze(code, 'handler.rs', 'rust', { integerOverflow: true });
      const hits = cwe190(r);
      expect(hits).toHaveLength(1);
      expect(hits[0]!.cwe).toBe('CWE-190');
      expect(hits[0]!.severity).toBe('high');
    });

    it('negative: quiet when Rust uses checked_mul before Vec::with_capacity', async () => {
      const code = `
fn handler(Query(count): Query<usize>) -> Option<Vec<u8>> {
    let total = count.checked_mul(1024)?;
    Some(Vec::with_capacity(total))
}
`;
      const r = await analyze(code, 'safe.rs', 'rust', { integerOverflow: true });
      expect(cwe190(r)).toHaveLength(0);
    });

    it('positive: flags unchecked narrowing `as u32` cast on tainted input', async () => {
      const code = `
fn handler(Path(raw): Path<i64>) -> u32 {
    let val = raw as u32;
    val
}
`;
      const r = await analyze(code, 'cast.rs', 'rust', { integerOverflow: true });
      const hits = cwe190(r);
      expect(hits).toHaveLength(1);
      expect(hits[0]!.cwe).toBe('CWE-190');
      expect(hits[0]!.severity).toBe('medium');
    });

    it('negative: quiet when Rust uses u32::try_from or bounds check', async () => {
      const code = `
fn handler(Path(raw): Path<i64>) -> Result<u32, std::num::TryFromIntError> {
    u32::try_from(raw)
}
`;
      const r = await analyze(code, 'cast-safe.rs', 'rust', { integerOverflow: true });
      expect(cwe190(r)).toHaveLength(0);
    });
  });
});
