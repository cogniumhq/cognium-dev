/**
 * String-literal masking for name scans over source text (Python, JS/TS, …).
 * C# has its own literal grammar: see `csharp-string-mask.ts`.
 */

/**
 * Keep only the f-string interpolation expression: cut before a top-level
 * `!conversion` or `:format_spec` (Python replacement_field grammar). A `!`
 * followed by `=` is the `!=` operator and is not a cut point. Depth
 * tracks `()[]{}`; string literals are skipped so a `:` inside a subscript
 * key does not truncate the expression.
 */
function pythonFStringNestedFields(body: string): string {
  // Format-spec / conversion tails only: a `{` here always opens a nested
  // replacement field (Python 3.12+). Do NOT treat `{{` / `}}` as literal-brace
  // escapes — `f"{label:{{fmt}}}"` parses as a nested FormattedValue whose
  // expression is the set `{fmt}`. The top-level f-string skip stays in
  // braceExprs so a literal `f"{{fmt}}"` still does not credit `fmt`. Each
  // nested `{…}` is itself an expression (and may carry its own conversion /
  // format-spec), so recurse through pythonFStringExprOnly.
  let acc = '';
  for (let j = 0; j < body.length; ) {
    if (body[j] === '{') {
      j++;
      let depth = 1;
      let inner = '';
      while (j < body.length && depth > 0) {
        if (body[j] === '{') depth++;
        else if (body[j] === '}') {
          depth--;
          if (depth === 0) break;
        }
        inner += body[j];
        j++;
      }
      j++;
      acc += ' ' + pythonFStringExprOnly(inner) + ' ';
      continue;
    }
    j++;
  }
  return acc;
}

/**
 * Keep the expression part of an f-string replacement field; drop literal
 * conversion / format-spec text, but retain nested `{…}` fields from the
 * discarded tail (format specs may contain nested replacement fields).
 */
export function pythonFStringExprOnly(inner: string): string {
  let depth = 0;
  let i = 0;
  while (i < inner.length) {
    const ch = inner[i];
    if (ch === '"' || ch === "'") {
      const triple = inner.startsWith(ch.repeat(3), i);
      const delim = triple ? ch.repeat(3) : ch;
      i += delim.length;
      while (i < inner.length && !inner.startsWith(delim, i)) {
        if (inner[i] === '\\') { i += 2; continue; }
        i++;
      }
      i += delim.length;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') { depth++; i++; continue; }
    if (ch === ')' || ch === ']' || ch === '}') { depth--; i++; continue; }
    if (depth === 0 && ch === '!') {
      // `!=` is the comparison operator, not a `!conversion`; keep scanning.
      let j = i + 1;
      while (j < inner.length && (inner[j] === ' ' || inner[j] === '\t')) j++;
      if (inner[j] === '=') { i = j + 1; continue; }
      const expr = inner.slice(0, i);
      const nested = pythonFStringNestedFields(inner.slice(i + 1));
      return nested ? expr + nested : expr;
    }
    if (depth === 0 && ch === ':') {
      const expr = inner.slice(0, i);
      const nested = pythonFStringNestedFields(inner.slice(i + 1));
      return nested ? expr + nested : expr;
    }
    i++;
  }
  return inner;
}

/**
 * Blank the *text* of string literals in a sink-argument expression before it
 * is tokenised into identifiers, while preserving interpolated expressions.
 *
 * cognium-dev#353 — `detectExpressionScanFlows` tokenises the raw argument
 * text and trusts a bare identifier match as proof that the source variable
 * occurs in that argument. A literal's contents are text, not identifiers, so
 *
 *   log.info("actor=%s", x)     // arg 0 is the literal "actor=%s"
 *
 * tokenised to `['actor', 's']` and reported a flow for a variable that is
 * never passed to the sink. Format strings routinely name the field they
 * interpolate, and those are exactly the names the corresponding variables
 * have, so this fires on ordinary logging code. Worse, it re-attributes a
 * sanitized flow to the raw source: `safe = strip(actor); log.info("actor=%s",
 * safe)` reports against `actor`, so a correct CWE-117 defence still shows a
 * finding.
 *
 * Interpolations must survive, because there the identifier IS a real use:
 *
 *   log.info(f"actor={actor}")      // python f-string   — keep `actor`
 *   console.log(`actor=${actor}`)   // JS template       — keep `actor`
 *
 * Concatenation, `%` and `.format()` shapes are unaffected either way: the
 * identifier sits outside the quotes in all of them.
 *
 * Interpolation bodies are masked recursively, so a quoted subscript inside
 * one (`f"{d['actor']}"`) does not smuggle the literal back in.
 *
 * LANGUAGE SCOPE — this is applied to Python, JS/TS and Java, and the caller
 * gates it (`MASKABLE_STRING_LANGUAGES`). In those, a plain quoted string
 * cannot interpolate, so blanking its text is sound. Java was added for
 * cognium-dev#915: `write("Parameter value: " + bar)` tokenised `value` and
 * linked an unrelated tainted loop local of that name to the sink (OWASP
 * BenchmarkTest01439). Java `"…"`, text blocks and char literals never
 * interpolate. Elsewhere it is
 * not, and the suite proved it: Bash double quotes DO interpolate, so
 *
 *   mapfile -t lines
 *   eval "${lines[0]}"
 *
 * would lose `lines` and drop a true positive (`bash-read-sources.test.ts`).
 * Rust inline format captures (`format!("{x}")`) are the same hazard. C#
 * interpolated strings (`$"{x}"`) were too; C# now has its own masker that
 * knows their syntax (`csharp-string-mask.ts`, #1718).
 *
 * Exported for direct testing — the edge cases here (triple quotes, `{{`
 * escapes, nested braces, string prefixes) are far cheaper to cover against
 * the function than through full analysis.
 */
export function maskStringLiteralsForTokenScan(expr: string): string {
  let out = '';
  let i = 0;

  /** Collect `{...}` interpolation bodies from an f-string body. */
  const braceExprs = (body: string): string => {
    let acc = '';
    for (let j = 0; j < body.length; ) {
      if (body[j] === '{' && body[j + 1] === '{') { j += 2; continue; }
      if (body[j] === '}' && body[j + 1] === '}') { j += 2; continue; }
      if (body[j] === '{') {
        j++;
        let depth = 1;
        let inner = '';
        while (j < body.length && depth > 0) {
          if (body[j] === '{') depth++;
          else if (body[j] === '}') {
            depth--;
            if (depth === 0) break;
          }
          inner += body[j];
          j++;
        }
        j++;
        acc += ' ' + maskStringLiteralsForTokenScan(pythonFStringExprOnly(inner)) + ' ';
        continue;
      }
      j++;
    }
    return acc;
  };

  while (i < expr.length) {
    const ch = expr[i];

    // JS/TS template literal — keep `${...}` bodies, drop the rest.
    if (ch === '`') {
      i++;
      let acc = '';
      while (i < expr.length && expr[i] !== '`') {
        if (expr[i] === '\\') { i += 2; continue; }
        if (expr[i] === '$' && expr[i + 1] === '{') {
          i += 2;
          let depth = 1;
          let inner = '';
          while (i < expr.length && depth > 0) {
            if (expr[i] === '{') depth++;
            else if (expr[i] === '}') {
              depth--;
              if (depth === 0) break;
            }
            inner += expr[i];
            i++;
          }
          i++;
          acc += ' ' + maskStringLiteralsForTokenScan(inner) + ' ';
          continue;
        }
        i++;
      }
      i++;
      out += ' ' + acc + ' ';
      continue;
    }

    if (ch === '"' || ch === "'") {
      // A Python string prefix already sits in `out`; an `f` in it means the
      // literal interpolates. Drop the prefix so it cannot become a token.
      const pm = /[A-Za-z_][A-Za-z0-9_]*$/.exec(out);
      const prefix = pm ? pm[0] : '';
      const isPrefix = prefix.length > 0 && /^[rRbBuUfF]+$/.test(prefix);
      const isF = isPrefix && /[fF]/.test(prefix);
      if (isPrefix) out = out.slice(0, out.length - prefix.length) + ' ';

      const triple = expr.startsWith(ch.repeat(3), i);
      const delim = triple ? ch.repeat(3) : ch;
      i += delim.length;
      let body = '';
      while (i < expr.length && !expr.startsWith(delim, i)) {
        if (expr[i] === '\\') { body += ' '; i += 2; continue; }
        body += expr[i];
        i++;
      }
      i += delim.length;
      out += isF ? ' ' + braceExprs(body) + ' ' : ' ';
      continue;
    }

    out += ch;
    i++;
  }

  return out;
}
