/**
 * Python (#2152): which parameters of a function does an argument hold the
 * text of?
 *
 *   def find(table, name):
 *       query = f"SELECT * FROM users WHERE name = '{name}'"
 *       cur.execute(query)
 *
 * Python has no definitions and uses in the data-flow graph, so the text of
 * the function is followed (see `PythonDerivedArguments`): through locals,
 * f-strings and methods that change a text, up to a sanitizer for the sink, a
 * number, or a check that rejects the value.
 */

import type { MethodInfo, TaintSanitizer } from '../types/index.js';
import { PythonDerivedArguments } from './python-derived-arguments.js';
import { PY_IDENTIFIER, pythonSanitizerNamesFor } from './python-derived-names.js';

/** The object itself and the request: what is read from a request is a source of its own. */
const NO_TEXT = /^(?:self|cls|request|req|info)$/;

/** `<int:id>` in a route: the value can only be a number (or a UUID, `<uuid_str:id>` with a converter of the project). */
export function isPythonNumberInRoute(method: MethodInfo, parameter: string): boolean {
  if (!PY_IDENTIFIER.test(parameter)) return false;
  const converter = new RegExp(`<(?:int|float|\\w{0,20}uuid\\w{0,20})(?:\\([^()]{0,80}\\))?:\\s{0,4}${parameter}>`);
  const routes = method.annotations.filter(a => new RegExp(`<(?:[^<>]*:\\s{0,4})?${parameter}>`).test(a));
  return routes.length > 0 && routes.every(a => converter.test(a));
}

export class PythonParameterValues {
  /** One reading per sink type (each has its own sanitizers) and place in the parameter list. */
  private readonly readings = new Map<string, PythonDerivedArguments>();

  constructor(private readonly code: string, private readonly sanitizers: readonly TaintSanitizer[]) {}

  /** Those of `parameters` whose text `expression`, an argument of a call on `line`, holds. */
  heldIn(
    expression: string, line: number, sinkType: string, method: MethodInfo, parameters: Iterable<string>,
  ): string[] {
    const held: string[] = [];
    for (const parameter of parameters) {
      if (NO_TEXT.test(parameter) || !PY_IDENTIFIER.test(parameter)) continue;
      const position = method.parameters.findIndex(p => p.name === parameter);
      const seeds = new Map([[parameter, method.start_line]]);
      if (this.reading(sinkType, position).holdsIn(method.start_line, line, seeds, expression)) held.push(parameter);
    }
    return held;
  }

  /** Is the parameter a number, cleaned for the sink or checked when it gets to `line`? */
  isCleaned(parameter: string, line: number, sinkType: string, method: MethodInfo): boolean {
    const position = method.parameters.findIndex(p => p.name === parameter);
    return position >= 0
      && this.reading(sinkType, position).isCleaned(method.start_line, line, new Map([[parameter, method.start_line]]), parameter);
  }

  private reading(sinkType: string, position: number): PythonDerivedArguments {
    const key = `${sinkType} ${position}`;
    let reading = this.readings.get(key);
    if (!reading) {
      const cleaned = pythonSanitizerNamesFor({ taint: { sources: [], sinks: [], sanitizers: [...this.sanitizers] } }, sinkType);
      this.readings.set(key, reading = new PythonDerivedArguments(this.code, cleaned));
    }
    return reading;
  }
}
