/** Items by their line, in their first order: a look-up per flow or call must not read the whole list. */
export function groupByLine<T extends { line: number }>(items: readonly T[]): Map<number, T[]> {
  const out = new Map<number, T[]>();
  for (const item of items) {
    const at = out.get(item.line);
    if (at) at.push(item);
    else out.set(item.line, [item]);
  }
  return out;
}
