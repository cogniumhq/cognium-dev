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

  /** `line:severity` of each finding; line 1 is the first line of `body`. */
  async function goHits(body: string, params = 'w http.ResponseWriter, r *http.Request'): Promise<string[]> {
    const head = `package main\nconst maxItems = 1000\nfunc h(${params}) {\n`;
    const r = await analyze(`${head}${body}\n}\n`, 'h.go', 'go', { integerOverflow: true });
    return cwe190(r).map((f) => `${f.line - 3}:${f.severity}`);
  }
  async function rustHits(body: string, params = 'Query(n): Query<usize>', items = ''): Promise<string[]> {
    const head = `const MAX: usize = 1000; ${items}\nfn h(${params}) -> Result<Vec<u8>, E> {\n`;
    const r = await analyze(`${head}${body}\n}\n`, 'h.rs', 'rust', { integerOverflow: true });
    return cwe190(r).map((f) => `${f.line - 2}:${f.severity}`);
  }

  const ATOI = 'n, err := strconv.Atoi(r.FormValue("n"))\n';
  const I64 = 'n, _ := strconv.ParseInt(r.FormValue("n"), 10, 64)\n';

  describe('Go: reported', () => {
    it.each<[string, string, string[]]>([
      ['a minimum is no cap', `${ATOI}if n < 10 { return }\nbuf := make([]byte, n*8)`, ['3:high']],
      ['raising to a minimum is no cap', `${ATOI}if n < minSize { n = minSize }\nbuf := make([]byte, n*8)`, ['3:high']],
      ['max() is no cap', `${ATOI}n = max(n, 16)\nbuf := make([]byte, n*8)`, ['3:high']],
      ['a min() kept in another name', `${ATOI}m := min(n, 10)\nbuf := make([]byte, n*8)\nuse(m)`, ['3:high']],
      ['a cap on another name', `${ATOI}if k > 100 { return }\nbuf := make([]byte, n*8)`, ['3:high']],
      ['a cap in a branch that goes on', `${ATOI}if n > 100 { warn() }\nbuf := make([]byte, n*8)`, ['3:high']],
      ['the capacity argument', `${ATOI}buf := make([]byte, 0, n*8)`, ['2:high']],
      ['a shift', `${ATOI}buf := make([]byte, n<<10)`, ['2:high']],
      ['a sum', `${ATOI}buf := make([]byte, n+1)`, ['2:high']],
      ['a product over rows', `${ATOI}buf := make([]byte,\n  n*8,\n)`, ['2:high']],
      ['n *= 8', `${ATOI}n *= 8\nbuf := make([]byte, n)`, ['3:high']],
      ['a name for the text first', 's := r.URL.Query().Get("n")\nn, _ := strconv.Atoi(strings.TrimSpace(s))\nbuf := make([]byte, n*8)', ['3:high']],
      ['32 bits multiplied as 32 bits', 'n, _ := strconv.ParseInt(r.FormValue("n"), 10, 32)\nbuf := make([]byte, int32(n)*8)', ['2:high']],
      ['a negative number to unsigned', `${ATOI}if n > 100 { return }\nx := uint32(n)`, ['3:medium']],
      ['one past the type', `${I64}if n < 0 || n > 256 { return }\nx := uint8(n)`, ['3:medium']],
      ['64 bits to 32 in an argument', `${I64}save(ctx, int32(n))`, ['2:medium']],
      ['inside a function literal', `${I64}go func() { save(int32(n)) }()`, ['2:medium']],
      ['a loop that stops too late', `${ATOI}for n < 100 { n *= 2 }\nbuf := make([]byte, n*8)`, ['3:high']],
      ['a number the check does not name', `${ATOI}ok := k < 100\nif !ok { return }\nbuf := make([]byte, n*8)`, ['4:high']],
      ['inside a loop', `${ATOI}for i := 0; i < 3; i++ {\nbuf := make([]byte, n*8)\n}`, ['3:high']],
      ['a cap in one case only', `${I64}switch {\ncase n > 100:\nlog.Print("big")\n}\nx := int32(n)`, ['6:medium']],
    ])('%s', async (_name, body, expected) => {
      expect(await goHits(body)).toEqual(expected);
    });

    it.each<[string, string, string]>([
      ['gin', 'c *gin.Context', 'n, _ := strconv.Atoi(c.Query("n"))\nbuf := make([]byte, n*8)'],
      ['echo', 'c echo.Context', 'n, _ := strconv.Atoi(c.QueryParam("n"))\nbuf := make([]byte, n*8)'],
      ['gorilla', 'w http.ResponseWriter, req *http.Request', 'n, _ := strconv.Atoi(mux.Vars(req)["n"])\nbuf := make([]byte, n*8)'],
    ])('a %s handler', async (_name, params, body) => {
      expect(await goHits(body, params)).toEqual(['2:high']);
    });
  });

  describe('Go: quiet', () => {
    it.each<[string, string]>([
      ['the bit size is the range check', 'n, _ := strconv.ParseInt(r.FormValue("n"), 10, 32)\nx := int32(n)'],
      ['the bit size, unsigned', 'n, _ := strconv.ParseUint(r.FormValue("n"), 10, 8)\nx := uint8(n)'],
      ['32 bits fit a 64-bit product', 'n, _ := strconv.ParseInt(r.FormValue("n"), 10, 32)\nbuf := make([]byte, n*8)'],
      ['the length of a text', 's := r.FormValue("s")\nx := uint32(len(s))'],
      ['joined texts', 's := r.FormValue("s")\nt := s + "x"\nbuf := make([]byte, len(t))'],
      ['a pointer is no product', `${ATOI}q := lookup(&n, *p)\nbuf := make([]byte, q)`],
      ['a cap in an else branch', `${ATOI}if n <= 1000 { buf := make([]byte, n*8) } else { return }`],
      ['a cap before &&', `${I64}if n >= 0 && n <= math.MaxInt32 && use(int32(n)) { return }`],
      ['lowering to a cap', `${ATOI}if n > maxItems { n = maxItems }\nbuf := make([]byte, n*8)`],
      ['lowering to a cap by a name', `${ATOI}if n > s.limit { n = s.limit }\nbuf := make([]byte, n*8)`],
      ['min()', `${ATOI}n = min(n, 1000)\nbuf := make([]byte, n*8)`],
      ['a cap through a conversion', `${ATOI}if int64(n) > 1000 { return }\nbuf := make([]byte, n*8)`],
      ['a cap in a switch', `${ATOI}switch {\ncase n > 1000:\nreturn\n}\nbuf := make([]byte, n*8)`],
      ['a case of known values', `${ATOI}switch n {\ncase 1, 2, 4:\nbuf := make([]byte, n*8)\n}`],
      ['a cap in a loop', `for {\n${ATOI}if n > 1000 { continue }\nbuf := make([]byte, n*8)\n}`],
      ['a call that checks it', `${ATOI}if err := validate(n); err != nil { return }\nbuf := make([]byte, n*8)`],
      ['a call that answers yes or no', `${ATOI}if !allowed(n) { return }\nbuf := make([]byte, n*8)`],
      ['a helper that limits it', `${ATOI}m := clampSize(n)\nbuf := make([]byte, m*8)`],
      ['a cap on the product', `${ATOI}t := n * 8\nif t > 4096 || t < 0 { return }\nbuf := make([]byte, t)`],
      ['a check kept in a name', `${ATOI}ok := n >= 0 && n < limit\nif !ok { return }\nbuf := make([]byte, n*8)`],
      ['halved until it is small', `${ATOI}for n > 100 { n /= 2 }\nbuf := make([]byte, n*8)`],
      ['two capped numbers', `${ATOI}m, _ := strconv.Atoi(r.FormValue("m"))\nif n > 1000 || m > 1000 { return }\nbuf := make([]byte, n*m)`],
      ['a page size with defaults', `${ATOI}if n <= 0 { n = 20 }\nif n > 100 { n = 100 }\nitems := make([]Item, 0, n+1)`],
      ['a 64-bit key', `${ATOI}load(uint64(n))`],
      ['a remainder', `${I64}x := int32(n % 100)`],
      ['a mask', `${I64}x := uint8(n & 0xff)`],
      ['one byte of a number', `${I64}b[0] = uint8(n >> 8)`],
      ['a size with no arithmetic', `${ATOI}buf := make([]byte, n)`],
      ['a map', `${ATOI}m := make(map[string]int, n*2)`],
      ['another value under the same name', `${ATOI}n = 5\nbuf := make([]byte, n*8)`],
      ['a name of an inner block', `n := 5\nif ok {\n${ATOI}use(n)\n}\nbuf := make([]byte, n*8)`],
      ['a comment and a string', `${ATOI}// make([]byte, n*8)\nlog.Print("make([]byte, n*8)")`],
      ['no request', 'n, _ := strconv.Atoi(os.Args[1])\nbuf := make([]byte, n*8)'],
    ])('%s', async (_name, body) => {
      expect(await goHits(body)).toEqual([]);
    });

    it('a test file', async () => {
      const code = `package main\nfunc h(w http.ResponseWriter, r *http.Request) {\n${ATOI}buf := make([]byte, n*8)\n}\n`;
      expect(cwe190(await analyze(code, 'h_test.go', 'go', { integerOverflow: true }))).toHaveLength(0);
    });
  });

  describe('Rust: reported', () => {
    it.each<[string, string, string[], string?, string?]>([
      ['a minimum is no cap', 'if n < 10 { return Err(E); }\nOk(Vec::with_capacity(n * 8))', ['2:high']],
      ['raising to a minimum is no cap', 'let n = n.max(16);\nOk(Vec::with_capacity(n * 8))', ['2:high']],
      ['vec!', 'let v = vec![0u8; n * 8];\nOk(v)', ['1:high']],
      ['a field in vec!', 'let v = vec![0u8; p.count as usize * 8];\nOk(v)', ['1:high'], 'Query(p): Query<P>', 'struct P { count: u64 }'],
      ['32 bits multiplied as 32 bits', 'let t = n * 1024;\nOk(Vec::with_capacity(t as usize))', ['2:high'], 'Path(n): Path<u32>'],
      ['a field of an extractor struct', 'Ok(Vec::with_capacity(q.count * 8))', ['1:high'], 'q: web::Query<P>', 'struct P { count: usize }'],
      ['a struct pattern', 'Ok(Vec::with_capacity(count * 8))', ['1:high'], 'Query(P { count, .. }): Query<P>', 'struct P { count: usize }'],
      ['one of a tuple', 'let x = b as u32;\nlet y = a as u64;', ['1:medium'], 'Path((a, b)): Path<(u32, u64)>'],
      ['a parsed text', 'let n: usize = params.get("n").unwrap().parse().unwrap();\nOk(Vec::with_capacity(n * 8))', ['2:high'], 'Query(params): Query<HashMap<String, String>>'],
      ['parsed in a closure', 'let n = params.get("n").and_then(|v| v.parse::<usize>().ok()).unwrap_or(10);\nOk(Vec::with_capacity(n * 8))', ['2:high'], 'Query(params): Query<HashMap<String, String>>'],
      ['parsed in a match', 'let n = match s.parse::<u64>() {\nOk(v) => v,\nErr(_) => return Err(E),\n};\nlet x = n as u16;', ['5:medium'], 'Path(s): Path<String>'],
      ['if let', 'if let Some(k) = p.count { let x = k as u8; }', ['1:medium'], 'Query(p): Query<P>', 'struct P { count: Option<u32> }'],
      ['a signed number to usize', 'let x = n as usize;', ['1:medium'], 'Path(n): Path<i64>'],
    ])('%s', async (_name, body, expected, params, items) => {
      expect(await rustHits(body, params, items)).toEqual(expected);
    });
  });

  describe('Rust: quiet', () => {
    it.each<[string, string, string?, string?]>([
      ['u8 as usize widens', 'let x = n as usize;', 'Query(n): Query<u8>'],
      ['u32 as usize widens', 'let x = n as usize;', 'Path(n): Path<u32>'],
      ['32 bits fit a 64-bit product', 'Ok(Vec::with_capacity(n as usize * 1024))', 'Path(n): Path<u32>'],
      ['a cap', 'if n > MAX { return Err(E); }\nOk(Vec::with_capacity(n * 8))'],
      ['a cap on a field', 'if p.count > 100 { return Err(E); }\nOk(Vec::with_capacity(p.count * 8))', 'Query(p): Query<P>', 'struct P { count: usize }'],
      ['min', 'Ok(Vec::with_capacity(n.min(MAX) * 8))'],
      ['cmp::min', 'Ok(Vec::with_capacity(std::cmp::min(n, 100) * 8))'],
      ['clamp', 'let n = n.clamp(1, 100);\nOk(Vec::with_capacity(n * 8))'],
      ['a cap in an if expression', 'let m = if n > 100 { 100 } else { n };\nOk(Vec::with_capacity(m * 8))'],
      ['a cap in filter', 'let n = params.get("n").and_then(|v| v.parse::<usize>().ok()).filter(|n| *n <= 100).unwrap_or(10);\nOk(Vec::with_capacity(n * 8))', 'Query(params): Query<HashMap<String, String>>'],
      ['a cap in a match guard', 'match n {\nk if k > 100 => return Err(E),\n_ => {}\n}\nOk(Vec::with_capacity(n * 8))'],
      ['a range in a match', 'match n {\n0..=100 => Ok(Vec::with_capacity(n * 8)),\n_ => Err(E),\n}'],
      ['assert!', 'assert!(n <= 100, "n < {}", 100);\nOk(Vec::with_capacity(n * 8))'],
      ['a check with ?', 'validate(n)?;\nOk(Vec::with_capacity(n * 8))'],
      ['a test of checked_mul', 'if n.checked_mul(8).is_none() { return Err(E); }\nOk(Vec::with_capacity(n * 8))'],
      ['a cap in a let chain', 'if let Some(k) = p.count && k < 100 { let v = vec![0u8; k as usize * 8]; }', 'Query(p): Query<P>', 'struct P { count: Option<u64> }'],
      ['halved until it is small', 'let mut n = n;\nwhile n > 100 { n /= 2; }\nOk(Vec::with_capacity(n * 8))'],
      ['saturating_mul', 'Ok(Vec::with_capacity(n.saturating_mul(8)))'],
      ['try_from', 'let x = u32::try_from(n).map_err(|_| E)?;\nOk(Vec::with_capacity(x as usize * 8))'],
      ['a bound of the type', 'if n > u32::MAX as u64 { return Err(E); }\nlet x = n as u32;', 'Path(n): Path<u64>'],
      ['a parameter that is no extractor', 'Ok(Vec::with_capacity(n * 8))', 'n: usize'],
    ])('%s', async (_name, body, params, items) => {
      expect(await rustHits(body, params, items)).toEqual([]);
    });
  });

  it('reads a handler of many allocations once', async () => {
    const handler = (k: number): string =>
      `package main\nfunc h(w http.ResponseWriter, r *http.Request) {\n${ATOI}${'use(make([]byte, n*8))\n'.repeat(k)}}\n`;
    const cpu = async (k: number, on: boolean): Promise<number> => {
      const start = process.cpuUsage();
      await analyze(handler(k), 'h.go', 'go', { integerOverflow: on });
      const { user, system } = process.cpuUsage(start);
      return (user + system) / 1000;
    };
    await cpu(200, true);
    const added = (await cpu(4000, true)) - (await cpu(4000, false));
    expect(added).toBeLessThan(1500);
  }, 60_000);
});
