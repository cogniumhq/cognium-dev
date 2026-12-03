/**
 * Coverage for the same-file argument-type resolver (#256).
 *
 * The resolver backs two sink-shape gates (Jackson `safe_if_class_literal_at`
 * and Stage-11 `PROCESS_BUILDER_ARGV_FORM_RE`): a null return keeps the
 * existing default-dangerous behavior (sink fires), so every branch here
 * guards a fail-open vs fail-closed decision, not dead code.
 */

import { describe, it, expect } from 'vitest';
import {
  resolveIdentifierType,
  resolveCallReturnType,
  isBoundedClassType,
  isArgvContainerType,
} from '../../src/analysis/arg-type-resolver.js';
import type { TypeInfo } from '../../src/types/index.js';

function method(
  name: string,
  params: Array<{ name: string; type: string | null }> = [],
  returnType: string | null = null,
) {
  return {
    name,
    return_type: returnType,
    parameters: params.map((p) => ({ name: p.name, type: p.type, annotations: [] as string[] })),
    annotations: [] as string[],
    modifiers: ['public'],
    start_line: 1,
    end_line: 10,
  };
}

function type(
  name: string,
  methods: ReturnType<typeof method>[] = [],
  fields: Array<{ name: string; type: string | null }> = [],
): TypeInfo {
  return {
    name,
    kind: 'class',
    package: null,
    extends: null,
    implements: [],
    annotations: [],
    methods,
    fields: fields.map((f) => ({
      name: f.name,
      type: f.type,
      modifiers: ['private'],
      annotations: [] as string[],
    })),
    start_line: 1,
    end_line: 100,
  };
}

describe('resolveIdentifierType', () => {
  const types = [
    type(
      'Reader',
      [method('readValue', [{ name: 'templateClass', type: 'Class<T>' }], 'Object')],
      [{ name: 'defaultClass', type: 'Class<Foo>' }],
    ),
  ];

  it('resolves a method parameter on the enclosing type', () => {
    expect(resolveIdentifierType('templateClass', 'readValue', types)).toBe('Class<T>');
  });

  it('resolves a field on the enclosing type', () => {
    expect(resolveIdentifierType('defaultClass', 'readValue', types)).toBe('Class<Foo>');
  });

  it('prefers the parameter over a same-named field', () => {
    const shadowed = [
      type('Svc', [method('run', [{ name: 'cmd', type: 'List<String>' }], 'void')], [
        { name: 'cmd', type: 'String' },
      ]),
    ];
    expect(resolveIdentifierType('cmd', 'run', shadowed)).toBe('List<String>');
  });

  it('returns null for an empty name', () => {
    expect(resolveIdentifierType('', 'readValue', types)).toBeNull();
  });

  it('returns null when the identifier is unknown in the enclosing type', () => {
    expect(resolveIdentifierType('missing', 'readValue', types)).toBeNull();
  });

  it('skips sibling methods when scanning the enclosing type', () => {
    // `other` is a parameter of `unrelated`, not of the `readValue` scope:
    // covers the `m.name !== callInMethod` continue branch.
    const withSibling = [
      type('Reader', [
        method('readValue', [{ name: 'templateClass', type: 'Class<T>' }], 'Object'),
        method('unrelated', [{ name: 'other', type: 'String' }], 'void'),
      ]),
    ];
    expect(resolveIdentifierType('other', 'readValue', withSibling)).toBeNull();
  });

  it('falls back to all types when there is no enclosing method', () => {
    expect(resolveIdentifierType('templateClass', null, types)).toBe('Class<T>');
    expect(resolveIdentifierType('defaultClass', undefined, types)).toBe('Class<Foo>');
    expect(resolveIdentifierType('missing', null, types)).toBeNull();
  });

  it('falls back to all types on a method-name collision miss', () => {
    // `other` names a parameter in Helper but no method is named `unknownScope`.
    const multi = [
      type('Main', [method('main', [], 'void')]),
      type('Helper', [method('build', [{ name: 'other', type: 'String' }], 'String')]),
    ];
    expect(resolveIdentifierType('other', 'unknownScope', multi)).toBe('String');
  });

  it('returns null when nothing in the file declares the identifier', () => {
    expect(resolveIdentifierType('nope', 'unknownScope', types)).toBeNull();
  });
});

describe('resolveCallReturnType', () => {
  const types = [
    type('Launcher', [method('main', [], 'void'), method('buildCommand', [], 'List<String>')]),
    type('Helper', [method('staticBuild', [], 'String[]')], []),
  ];

  it('resolves a callee on the enclosing type', () => {
    expect(resolveCallReturnType('buildCommand', 'main', types)).toBe('List<String>');
  });

  it('resolves a static callee on another type via the file fallback', () => {
    expect(resolveCallReturnType('staticBuild', 'main', types)).toBe('String[]');
  });

  it('returns null for an empty callee name', () => {
    expect(resolveCallReturnType('', 'main', types)).toBeNull();
  });

  it('returns null when no enclosing type matches and no type declares the callee', () => {
    expect(resolveCallReturnType('missing', 'noSuchMethod', types)).toBeNull();
  });

  it('skips overloads without a return type and takes the first typed one', () => {
    // `caller` lives on O, so O is the enclosing type: the untyped `make`
    // overload is skipped and the typed one wins.
    const overloaded = [
      type('O', [
        method('caller', [], 'void'),
        { ...method('make', [], null) },
        { ...method('make', [], 'String') },
      ]),
    ];
    expect(resolveCallReturnType('make', 'caller', overloaded)).toBe('String');
  });

  it('falls back to other types when the enclosing type lacks the callee', () => {
    const types = [
      type('Main', [method('main', [], 'void')]),
      type('Helper', [method('staticBuild', [], 'String[]')]),
    ];
    expect(resolveCallReturnType('staticBuild', 'main', types)).toBe('String[]');
  });
});

describe('isBoundedClassType', () => {
  it('accepts the generic, bounded, qualified, and raw Class forms', () => {
    expect(isBoundedClassType('Class')).toBe(true);
    expect(isBoundedClassType('Class<T>')).toBe(true);
    expect(isBoundedClassType('Class<Foo>')).toBe(true);
    expect(isBoundedClassType('Class<? extends JsonTemplate>')).toBe(true);
    expect(isBoundedClassType('java.lang.Class<Foo>')).toBe(true);
    expect(isBoundedClassType('  Class<Foo>  ')).toBe(true);
  });

  it('rejects null, empty, and non-Class types', () => {
    expect(isBoundedClassType(null)).toBe(false);
    expect(isBoundedClassType('')).toBe(false);
    expect(isBoundedClassType('String')).toBe(false);
    expect(isBoundedClassType('Class.forName(x)')).toBe(false);
    expect(isBoundedClassType('ClassFoo')).toBe(false);
  });
});

describe('isArgvContainerType', () => {
  it('accepts String arrays, varargs, and String containers', () => {
    expect(isArgvContainerType('String[]')).toBe(true);
    expect(isArgvContainerType('String ...')).toBe(true);
    expect(isArgvContainerType('List<String>')).toBe(true);
    expect(isArgvContainerType('ArrayList<String>')).toBe(true);
    expect(isArgvContainerType('LinkedList<String>')).toBe(true);
    expect(isArgvContainerType('Collection<String>')).toBe(true);
    expect(isArgvContainerType('Iterable<CharSequence>')).toBe(true);
    expect(isArgvContainerType('Deque<String>')).toBe(true);
    expect(isArgvContainerType('Queue<String>')).toBe(true);
    expect(isArgvContainerType('java.util.List<String>')).toBe(true);
    expect(isArgvContainerType('java.lang.String[]')).toBe(true);
  });

  it('rejects null, bare, Object-parameterized, and unrelated types', () => {
    expect(isArgvContainerType(null)).toBe(false);
    expect(isArgvContainerType('')).toBe(false);
    expect(isArgvContainerType('List')).toBe(false);
    expect(isArgvContainerType('List<Object>')).toBe(false);
    expect(isArgvContainerType('Collection<?>')).toBe(false);
    expect(isArgvContainerType('String')).toBe(false);
    expect(isArgvContainerType('ProcessBuilder')).toBe(false);
  });
});
