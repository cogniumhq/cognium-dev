/**
 * Java language features not covered by the bundled tree-sitter grammar (#1307).
 * Callers get `parse_status.state: 'unsupported'` with a concrete reason.
 */

/** Java 25 module import (`import module java.base;`). Linear per-line scan (regex-lint). */
function hasJavaModuleImport(code: string): boolean {
  for (const line of code.split('\n')) {
    let j = 0;
    while (j < line.length && (line[j] === ' ' || line[j] === '\t')) j++;
    if (!line.startsWith('import module ', j)) continue;
    j += 'import module '.length;
    while (j < line.length) {
      const ch = line[j]!;
      if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch === '_' || ch === '.') {
        j++;
        continue;
      }
      break;
    }
    while (j < line.length && (line[j] === ' ' || line[j] === '\t')) j++;
    if (line[j] === ';') return true;
  }
  return false;
}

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

/** Index of `{` opening a constructor body for `typeName`, or null. Linear scan (regex-lint). */
function findConstructorOpenBrace(code: string, typeName: string, fromIndex: number): number | null {
  let i = fromIndex;
  while (i < code.length) {
    const idx = code.indexOf(typeName, i);
    if (idx === -1) return null;
    if (idx > 0 && /\w/.test(code[idx - 1]!)) {
      i = idx + typeName.length;
      continue;
    }
    let j = idx + typeName.length;
    while (j < code.length && /\s/.test(code[j]!)) j++;
    if (code[j] !== '(') {
      i = idx + 1;
      continue;
    }
    j++;
    let depth = 1;
    while (j < code.length && depth > 0) {
      const ch = code[j]!;
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      j++;
    }
    if (depth !== 0) {
      i = idx + 1;
      continue;
    }
    while (j < code.length && /\s/.test(code[j]!)) j++;
    if (code[j] === '{') return j;
    i = idx + 1;
  }
  return null;
}

function hasFlexibleConstructorBody(code: string): boolean {
  const typeNames = javaTypeNames(code);
  if (typeNames.size === 0) return false;

  for (const name of typeNames) {
    let searchFrom = 0;
    for (;;) {
      const openBrace = findConstructorOpenBrace(code, name, searchFrom);
      if (openBrace === null) break;
      const body = constructorBodyAfterBrace(code, openBrace);
      const superMatch = body.match(/\b(?:super|this)\s*\(/);
      if (superMatch?.index !== undefined) {
        const before = body.slice(0, superMatch.index);
        if (before.trim() && /\b(?:if|for|while|switch|throw|return|try)\b/.test(before)) {
          return true;
        }
      }
      searchFrom = openBrace + 1;
    }
  }
  return false;
}

export function detectJavaUnsupportedSyntax(code: string): string | null {
  if (hasJavaModuleImport(code)) {
    return 'Java module import (import module) is not supported by the bundled grammar';
  }
  if (hasFlexibleConstructorBody(code)) {
    return 'flexible constructor body (statements before an explicit constructor call) is not supported by the bundled grammar';
  }
  return null;
}