/**
 * cognium-dev #1645 slice S2 — bash LLM05 model-output parameter sources.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

describe('Bash LLM05 model-output parameter sources (#1645 S2)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('model_output from $1 reaches eval (code_injection)', async () => {
    const code = `#!/bin/bash
run_generated() {
  local model_output="$1"
  eval "$model_output"
}`;
    const result = await analyze(code, 'llm05_output_to_eval.sh', 'bash');
    expect(result.taint.sources.some(s => s.type === 'network_input' && s.variable === 'model_output')).toBe(true);
    expect(result.taint.flows?.some(f => f.sink_type === 'code_injection')).toBe(true);
  });

  it('clause from $1 reaches sqlite3 interpolation (sql_injection)', async () => {
    const code = `#!/bin/bash
search() {
  local clause="$1"
  sqlite3 app.db "SELECT * FROM items WHERE \${clause}"
}`;
    const result = await analyze(code, 'llm05_output_to_sql.sh', 'bash');
    expect(result.taint.sources.some(s => s.type === 'network_input' && s.variable === 'clause')).toBe(true);
    expect(result.taint.flows?.some(f => f.sink_type === 'sql_injection')).toBe(true);
  });

  it('safe mirror (printf only) stays clean', async () => {
    const code = `#!/bin/bash
run_generated_safe() {
  local model_output="$1"
  printf '%s\\n' "$model_output"
}`;
    const result = await analyze(code, 'safe_llm05_output_to_eval.sh', 'bash');
    expect(result.taint.flows?.length ?? 0).toBe(0);
  });
});