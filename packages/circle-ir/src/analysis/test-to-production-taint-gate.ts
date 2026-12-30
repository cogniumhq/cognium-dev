/**
 * cognium-dev #1187 — JS/TS, Python, Java and Go project scans: drop cross-file taint paths
 * whose attacker source lives in a test/spec file but whose sink is in production code.
 */
import type { SourceType, TaintPath } from '../types/index.js';
import { pythonCodeOnly } from './python-imported-name.js';

/**
 * Test-file naming for JS/TS only (issue acceptance: `*.test.*`, `*.spec.*`, `__tests__/`).
 * #1311: React Native / Expo platform tests (`*.test.ios.ts`, `*.spec.native.tsx`, …) and
 * Jest manual mocks under `__mocks__/`.
 */
const JS_TS_TEST_FILE =
  /(?:\.(?:test|spec)(?:\.(?:ios|android|native|web|windows|macos))?\.[cm]?[jt]sx?$)|(?:(?:^|\/)__(?:tests|mocks)__\/)/i;

/** What pytest and unittest collect by name. A folder called `tests` alone may hold application code. */
const PYTHON_TEST_FILE = /(?:^|\/)(?:test_[^/]*|[^/]*_test|conftest)\.py$/;

const PYTHON_TEST_IMPORT = /^\s*(?:import|from)\s+(?:pytest|unittest|django\.test|rest_framework\.test|(?:fastapi|starlette)\.testclient)\b/;
const PYTHON_MOCK_IMPORT = /^\s*(?:from\s+unittest\s+import\s+mock\b|(?:import|from)\s+unittest\.mock\b)/;
const PYTHON_TEST_FUNCTION = /^\s*(?:async\s+)?def\s+test/;
/** A handler: `@app.route(…)`, `def test_mail(request)`. */
const PYTHON_HANDLER = /^\s*(?:@[\w.]+\.(?:route|api_route|get|post|put|patch|delete)\s*\(|(?:async\s+)?def\s+\w+\(\s*(?:self\s*,\s*)?request\b)/;
/** `from flask import request`, `import flask`: a file that answers requests, or helps to. */
const PYTHON_READS_REQUEST = /^\s*(?:from|import)\s+(?:flask|quart|django|fastapi|starlette|aiohttp|tornado|bottle|sanic|pyramid|falcon)\b/;

const PYTHON_ASKS_SERVER = /^\s*(?:from|import)\s+(?:requests|httpx)\b/;
const PYTHON_REQUEST_NAME = /\b(?:request|req)\b/;

/** What a script reads by itself. Every other source can come from a visitor. */
const SCRIPT_SOURCES: ReadonlySet<SourceType> = new Set<SourceType>(['io_input', 'env_input', 'env_var', 'cli_arg', 'file_input', 'config_param']);

/**
 * The test tree of Maven and Gradle (`src/test/java`, `src/integrationTest/kotlin`),
 * which is compiled apart and never packaged, and the `_test.go` files `go build` leaves out.
 */
const JVM_GO_TEST_FILE = /(?:^|\/)src\/(?:test|it|\w+Test|testFixtures)\/(?:java|kotlin|groovy|scala)\/|_test\.go$/;

const JS_TS_FILE = /\.(?:[cm]?[jt]sx?)$/i;

function normPath(file: string): string {
  return file.replace(/\\/g, '/');
}

export function isJsTsFilePath(file: string): boolean {
  return JS_TS_FILE.test(normPath(file));
}

export function isJsTsTestFilePath(file: string): boolean {
  const p = normPath(file);
  return isJsTsFilePath(p) && JS_TS_TEST_FILE.test(p);
}

export function isPythonTestFilePath(file: string): boolean {
  return PYTHON_TEST_FILE.test(normPath(file));
}

/**
 * Does a file with a test's name hold tests? `test_mail.py` can also be the
 * page that sends a test mail, with a handler called `test_mail`. So what a
 * visitor sends counts as made up only where a test library is imported; for
 * what a script reads itself, a function called `test…` is enough.
 */
function holdsPythonTests(lines: readonly string[], source: SourceType): boolean {
  const imports = lines.filter((l) => PYTHON_TEST_IMPORT.test(l));
  if (imports.some((l) => !PYTHON_MOCK_IMPORT.test(l))) return true;
  if (lines.some((l) => PYTHON_HANDLER.test(l))) return false;
  const web = lines.some((l) => PYTHON_READS_REQUEST.test(l));
  const testFunction = lines.some((l) => PYTHON_TEST_FUNCTION.test(l));
  if (imports.length > 0 && testFunction && !web) return true;
  const noRequest = !web && !lines.some((l) => PYTHON_REQUEST_NAME.test(l));
  // `requests.get(…).json()` has the type of a request body: the answer a load test gets.
  const answer = noRequest && lines.some((l) => PYTHON_ASKS_SERVER.test(l));
  // An uploaded file (`request.files["f"]`) has the type of a file the script opens.
  return (answer || (SCRIPT_SOURCES.has(source) && (source !== 'file_input' || noRequest)))
    && (testFunction || !web);
}

/**
 * Removes cross-file paths from test-only sources into production sinks.
 * Production→production and test→test paths are preserved.
 */
export function dropTestToProductionTaintPaths(paths: TaintPath[], linesOf: ReadonlyMap<string, readonly string[]> = new Map()): TaintPath[] {
  const known = new Map<string, boolean>();
  const isTest = (file: string, source: SourceType): boolean => {
    const key = `${source} ${file}`;
    let test = known.get(key);
    if (test === undefined) {
      const lines = linesOf.get(file);
      test = isJsTsTestFilePath(file)
        || JVM_GO_TEST_FILE.test(normPath(file))
        || (isPythonTestFilePath(file) && (!lines || /(?:^|[\\/])conftest\.py$/.test(file) || holdsPythonTests(pythonCodeOnly(lines.join('\n')).split('\n'), source)));
      known.set(key, test);
    }
    return test;
  };
  return paths.filter(tp => !tp.path_exists || !isTest(tp.source.file, tp.source.type) || isTest(tp.sink.file, tp.source.type));
}
