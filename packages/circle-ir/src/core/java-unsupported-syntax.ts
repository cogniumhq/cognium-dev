/**
 * Java language features not covered by the bundled tree-sitter grammar (#1307).
 * Callers get `parse_status.state: 'unsupported'` with a concrete reason.
 */

/** Java 25 module import (`import module java.base;`). */
const IMPORT_MODULE = /^\s*import\s+module\s+[\w.]+\s*;/m;

function javaTypeNames(code: string): Set<string> {
  const names = new Set<string>();
  const re = /(?:public\s+)?(?:class|record|enum|interface)\s+(\w+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) names.add(m[1]);
  return names;
}

/**
 * Flexible constructor bodies (statements before an explicit `super(...)` or
 * `this(...)`). The bundled grammar reports these as partial parse errors.
 */
function constructorBodyAfterBrace(code: string, openBrace: number): string {
  let depth = 1;
  let i = openBrace + 1;
  while (i < code.length && depth > 0) {
    const ch = code[i];
    if (ch === '{') depth++;
    else if (ch === '}') depth--;
    i++;
  }
  if (depth !== 0) return '';
  return code.slice(openBrace + 1, i - 1);
}

function hasFlexibleConstructorBody(code: string): boolean {
  const typeNames = javaTypeNames(code);
  if (typeNames.size === 0) return false;

  for (const name of typeNames) {
    const re = new RegExp(String.raw`\b${name}\s*\([^)]*\)\s*\{`, 'g');
    let m: RegExpExecArray | null;
    while ((m = re.exec(code)) !== null) {
      const openBrace = m.index + m[0].length - 1;
      const body = constructorBodyAfterBrace(code, openBrace);
      const superMatch = body.match(/\b(?:super|this)\s*\(/);
      if (!superMatch || superMatch.index === undefined) continue;

      const before = body.slice(0, superMatch.index);
      if (!before.trim()) continue;

      if (/\b(?:if|for|while|switch|throw|return|try)\b/.test(before)) {
        return true;
      }
    }
  }
  return false;
}

export function detectJavaUnsupportedSyntax(code: string): string | null {
  if (IMPORT_MODULE.test(code)) {
    return 'Java module import (import module) is not supported by the bundled grammar';
  }
  if (hasFlexibleConstructorBody(code)) {
    return 'flexible constructor body (statements before an explicit constructor call) is not supported by the bundled grammar';
  }
  return null;
}