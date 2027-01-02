/**
 * Values of the integer range walk (`integer-overflow`, CWE-190).
 *
 * Only what comes from a request is followed. A name the walk does not know is
 * trusted, so everything it cannot read makes it quiet, never loud.
 */

export interface IntType {
  width: number;
  signed: boolean;
}

/** An integer chosen by the caller of the service. */
export interface IntValue extends IntType {
  kind: 'int';
  /** log2 of (largest value + 1). The value fits a type when this is at most the type's capacity. */
  bits: number;
  nonNegative: boolean;
  /** Came out of `*`, `+` or `<<` that may have gone past the type. */
  wraps: boolean;
}

export type Value =
  | IntValue
  /** A number written in the source. */
  | { kind: 'const'; value: number }
  /** Text from the request. */
  | { kind: 'text' }
  /** A map of request texts (`url.Values`, `HashMap<String, String>`). */
  | { kind: 'texts' }
  /** Something request values are read from; `name` picks the accessors. */
  | { kind: 'handle'; name: string }
  /** A struct of the file filled from the request. */
  | { kind: 'record'; type: string }
  | { kind: 'tuple'; items: Array<Value | undefined> }
  /** Text parsed to a number whose type is not written at the call. */
  | { kind: 'number' }
  /** Result of a call that was handed these tracked names: a test of it counts as their check. */
  | { kind: 'check'; keys: string[] }
  /** Was tracked, and is bounded by something the walk cannot read. */
  | { kind: 'trusted' };

export const TEXT: Value = { kind: 'text' };
export const TEXTS: Value = { kind: 'texts' };
export const TRUSTED: Value = { kind: 'trusted' };
/** What a trusted number of unknown size is taken to need in a sum or product. */
const USUAL_BITS = 31;

/** Largest `bits` the type can hold. */
export function capacity(type: IntType): number {
  return type.signed ? type.width - 1 : type.width;
}

/** Any value of the type. */
export function fullRange(type: IntType): IntValue {
  return { kind: 'int', width: type.width, signed: type.signed, bits: capacity(type), nonNegative: !type.signed, wraps: false };
}

export function constant(value: number): Value {
  return { kind: 'const', value };
}

function constBits(value: number): number {
  return Math.log2(Math.abs(value) + 1);
}

/** The value with its size checked against its type: past the type, it may have wrapped. */
function settle(type: IntValue, bits: number, nonNegative: boolean, wraps: boolean): IntValue {
  const cap = capacity(type);
  const over = bits > cap;
  return {
    kind: 'int', width: type.width, signed: type.signed,
    bits: Math.min(bits, cap),
    nonNegative: !type.signed || (nonNegative && !over),
    wraps: wraps || over,
  };
}

interface Operand {
  /** log2 of (largest value + 1). */
  bits: number;
  /** log2 of the largest value, for products. */
  factor: number;
  nonNegative: boolean;
  wraps: boolean;
  written?: number;
}

function operand(v: Value | undefined): Operand {
  if (v?.kind === 'int') return { bits: v.bits, factor: v.bits, nonNegative: v.nonNegative, wraps: v.wraps };
  if (v?.kind === 'const') {
    return {
      bits: constBits(v.value), factor: Math.log2(Math.max(1, Math.abs(v.value))),
      nonNegative: v.value >= 0, wraps: false, written: v.value,
    };
  }
  return { bits: USUAL_BITS, factor: USUAL_BITS, nonNegative: true, wraps: false };
}

function sumBits(a: Operand, b: Operand): number {
  if (a.written === 0) return b.bits;
  if (b.written === 0) return a.bits;
  const high = Math.max(a.bits, b.bits);
  const sum = Math.log2(2 ** a.bits + 2 ** Math.min(b.bits, b.factor));
  // `MaxInt64 + 1` is past the type although a double cannot show the one.
  return sum > high ? sum : high + 1e-9;
}

/** Bits after an operator; undefined: the result is not followed. */
const BINARY_BITS: Record<string, (a: Operand, b: Operand) => number | undefined> = {
  '*': (a, b) => a.factor + b.factor,
  '+': sumBits,
  '-': (a, b) => Math.max(a.bits, b.bits),
  '/': (a, b) => (b.written !== undefined ? Math.max(0, a.bits - b.factor) : a.bits),
  '%': (a, b) => (b.written !== undefined ? Math.min(a.bits, b.factor) : undefined),
  '&': (a, b) => (a.written !== undefined || b.written !== undefined ? Math.min(a.bits, b.bits) : undefined),
  '|': (a, b) => Math.max(a.bits, b.bits),
  '^': (a, b) => Math.max(a.bits, b.bits),
  '<<': (a, b) => a.bits + (b.written ?? 2 ** Math.min(b.bits, 10)),
  '>>': (a, b) => (b.written !== undefined ? Math.max(0, a.bits - b.written) : a.bits),
};

const FOLD: Record<string, (a: number, b: number) => number> = {
  '*': (a, b) => a * b,
  '+': (a, b) => a + b,
  '-': (a, b) => a - b,
  '/': (a, b) => Math.trunc(a / b),
  '<<': (a, b) => a * 2 ** b,
};

/** `a op b`. Text stays text under `+`; two numbers of the source are computed. */
export function binary(op: string, a: Value | undefined, b: Value | undefined): Value | undefined {
  if (a?.kind === 'const' && b?.kind === 'const') {
    const value = FOLD[op]?.(a.value, b.value);
    return value === undefined || !Number.isFinite(value) ? undefined : constant(value);
  }
  if (a?.kind === 'text' || b?.kind === 'text') return op === '+' ? TEXT : undefined;
  const typed = a?.kind === 'int' ? a : b?.kind === 'int' ? b : undefined;
  if (!typed) return undefined;
  const left = operand(a);
  const right = operand(b);
  const bits = BINARY_BITS[op]?.(left, right);
  if (bits === undefined) return TRUSTED;
  const masked = op === '&' && (left.written ?? right.written ?? -1) >= 0;
  const nonNegative = masked || (op !== '-' && left.nonNegative && right.nonNegative);
  return settle(typed, bits, nonNegative, left.wraps || right.wraps);
}

/** `value` converted to `type`, and whether the conversion can change the number. */
export function convert(v: IntValue, type: IntType): { value: IntValue; loses: boolean } {
  const cap = capacity(type);
  const signLost = !type.signed && !v.nonNegative;
  const loses = v.bits > cap || signLost;
  return {
    loses,
    value: {
      kind: 'int', width: type.width, signed: type.signed,
      bits: signLost ? cap : Math.min(v.bits, cap),
      nonNegative: !type.signed || (v.nonNegative && !loses),
      wraps: v.wraps,
    },
  };
}

/** `v` known to be at most (`upper`) or at least (`lower`) `bound`. */
export function bounded(v: IntValue, side: 'upper' | 'lower', bound: Value | undefined, strict: boolean): Value {
  if (side === 'lower') {
    const nonNegative = bound?.kind === 'const' ? bound.value >= (strict ? -1 : 0) : bound?.kind === 'int' ? bound.nonNegative : true;
    return nonNegative ? { ...v, nonNegative: true } : v;
  }
  if (bound?.kind === 'int') return { ...v, bits: Math.min(v.bits, bound.bits) };
  if (bound?.kind !== 'const') return TRUSTED;
  const max = Math.max(0, strict ? bound.value - 1 : bound.value);
  // A cap on the result of a sum or product counts as its check.
  return { ...v, bits: Math.min(v.bits, Math.log2(max + 1)), wraps: false };
}

function joinNumbers(a: IntValue, b: Value | undefined): IntValue {
  if (b?.kind !== 'int' && b?.kind !== 'const') return a;
  const o = operand(b);
  return { ...a, bits: Math.max(a.bits, o.bits), nonNegative: a.nonNegative && o.nonNegative, wraps: a.wraps || o.wraps };
}

/** What a name may hold after two branches. */
export function joinValues(a: Value | undefined, b: Value | undefined): Value | undefined {
  if (a === b) return a;
  if (a?.kind === 'int') return joinNumbers(a, b);
  if (b?.kind === 'int') return joinNumbers(b, a);
  if (a?.kind === 'const' && b?.kind === 'const') {
    return a.value === b.value ? a : undefined;
  }
  const known = (v: Value | undefined): boolean => v !== undefined && v.kind !== 'trusted' && v.kind !== 'const';
  if (known(a)) return a;
  return known(b) ? b : TRUSTED;
}
