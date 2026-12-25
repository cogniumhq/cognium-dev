// C# analyze() throughput (cognium-dev#1719): per-file CPU time over every
// `.cs` file under the given directories, in path order, one process.
//
//   CIRCLE_IR=$PWD/packages/circle-ir/dist/index.js node bench/csharp-throughput.mjs <dir>...
//
// CPU time is process.cpuUsage() around each analyze() call, so other load on
// the machine inflates it far less than wall time. Set WARMUP=n to analyze the
// first n files without counting them (JIT warm-up); the default counts all.
import { readFileSync, readdirSync, statSync } from 'fs';
import { join } from 'path';

const { initAnalyzer, analyze } = await import(process.env.CIRCLE_IR);
const WARMUP = Number(process.env.WARMUP ?? 0);

function walk(d, out = []) {
  for (const e of readdirSync(d).sort()) {
    const p = join(d, e);
    if (statSync(p).isDirectory()) {
      if (!['node_modules', '.git', 'bin', 'obj'].includes(e)) walk(p, out);
    } else if (p.endsWith('.cs')) out.push(p);
  }
  return out;
}

const files = process.argv.slice(2).flatMap(d => walk(d));
await initAnalyzer();
const rows = [];
for (const [i, f] of files.entries()) {
  const src = readFileSync(f, 'utf8');
  const c0 = process.cpuUsage();
  await analyze(src, f, 'csharp');
  const c = process.cpuUsage(c0);
  if (i >= WARMUP) rows.push({ f, loc: src.split('\n').length, ms: (c.user + c.system) / 1000 });
}

const ms = rows.map(r => r.ms).sort((a, b) => a - b);
const totalMs = ms.reduce((a, b) => a + b, 0);
const loc = rows.reduce((a, r) => a + r.loc, 0);
const pct = p => ms[Math.min(ms.length - 1, Math.floor(p * ms.length))] ?? 0;
console.log(JSON.stringify({
  files: rows.length,
  loc,
  cpuSeconds: +(totalMs / 1000).toFixed(1),
  msPerFile: { mean: +(totalMs / rows.length).toFixed(0), median: +pct(0.5).toFixed(0), p95: +pct(0.95).toFixed(0) },
  locPerCpuSecond: Math.round(loc / (totalMs / 1000)),
  slowest: [...rows].sort((a, b) => b.ms - a.ms).slice(0, 5).map(r => ({ file: r.f, loc: r.loc, ms: Math.round(r.ms) })),
}, null, 2));
