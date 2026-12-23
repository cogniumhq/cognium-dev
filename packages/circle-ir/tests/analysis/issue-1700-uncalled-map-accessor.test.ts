/**
 * cognium-dev#1700 — a `plugin_param` on an uncalled accessor (`Map.get` in `get()`)
 * must not flow to a sink reached only via another method's parameter (`findTagClass(tag)`).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const YAML_READER_SHAPE = `import java.util.*;
public class YamlReader {
  private Map anchors = new HashMap();
  public Object get(String alias) {
    return anchors.get(alias);
  }
  private Class findTagClass(String tag, ClassLoader cl) throws Exception {
    return Class.forName(tag, true, cl);
  }
  void chooseType(String tag) throws Exception {
    findTagClass(tag, getClass().getClassLoader());
  }
}`;

describe('#1700 uncalled Map accessor is not linked to helper sink', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('drops plugin_param flow from get() to Class.forName when get() is never called', async () => {
    const r = await analyze(YAML_READER_SHAPE, 'YamlReader.java', 'java');
    const getMethod = r.types.flatMap(t => t.methods).find(m => m.name === 'get');
    const findMethod = r.types.flatMap(t => t.methods).find(m => m.name === 'findTagClass');
    expect(getMethod).toBeDefined();
    expect(findMethod).toBeDefined();
    const accessorSourceLine = (r.taint.sources ?? []).find(
      s => s.type === 'plugin_param' && s.line >= getMethod!.start_line && s.line <= getMethod!.end_line,
    )?.line;
    expect(accessorSourceLine).toBeGreaterThan(0);
    const sinkLine = (r.taint.sinks ?? []).find(
      s => s.type === 'code_injection' && s.line >= findMethod!.start_line && s.line <= findMethod!.end_line,
    )?.line;
    expect(sinkLine).toBeGreaterThan(0);
    const spurious = (r.taint.flows ?? []).filter(
      f => f.source_type === 'plugin_param' && f.source_line === accessorSourceLine && f.sink_line === sinkLine,
    );
    expect(spurious).toHaveLength(0);
  });
});